// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <fstream>
#include <iterator>
#include <set>
#include <sstream>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "airbender_policy.hpp"
#include "driver.hpp"
#include "gpu_pool.hpp"
#include "hex.hpp"
#include "http.hpp"
#include "guest_input.hpp"
#include "range_plan.hpp"
#include "subprocess.hpp"
#include "zstd_codec.hpp"

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

constexpr uint64_t kA = 24301127;  // e2e range

std::string sha_hex(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return to_hex(h);
}

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// No assertion: worker threads call it.
fs::path samples() {
    const char* env = std::getenv("ROLLUP_SAMPLES_DIR");
    return env != nullptr && *env != '\0' ? env : ROLLUP_SAMPLES_DIR;
}

void require_samples() {
    if (!fs::is_directory(samples()))
        SKIP("Chiado samples absent: set -DZILK_ROLLUP_SAMPLES_DIR=<dir> or env ROLLUP_SAMPLES_DIR (not in the repo)");
}

fs::path fresh(const std::string& name) {
    require_samples();
    const fs::path d = fs::path(ROLLUP_SERVICE_TMP) / name;
    fs::remove_all(d);
    fs::create_directories(d);
    return d;
}

struct Reply {
    int status = 0;
    std::string body;
    json j() const { return json::parse(body, nullptr, false); }
};

int connect_to(uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

int connect_checked(uint16_t port) {
    const int fd = connect_to(port);
    REQUIRE(fd >= 0);
    return fd;
}

// Status 0 on failure; threads call it, so no assertions.
Reply raw(uint16_t port, const std::string& req) {
    const int fd = connect_to(port);
    if (fd < 0) return {};
    for (size_t off = 0; off < req.size();) {
        const ssize_t n = ::send(fd, req.data() + off, req.size() - off, MSG_NOSIGNAL);
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    std::string resp;
    char buf[65536];
    // A keep-alive reply ends at its Content-Length, not at EOF.
    for (ssize_t n; (n = ::recv(fd, buf, sizeof buf, 0)) > 0;) {
        resp.append(buf, static_cast<size_t>(n));
        const auto he = resp.find("\r\n\r\n");
        const auto cl = resp.find("Content-Length: ");
        if (he != std::string::npos && cl != std::string::npos && cl < he &&
            resp.size() >= he + 4 + std::stoull(resp.substr(cl + 16)))
            break;
    }
    ::close(fd);
    Reply r;
    const auto sp = resp.find(' ');
    if (sp == std::string::npos || resp.size() < sp + 4) return r;
    r.status = std::stoi(resp.substr(sp + 1, 3));
    const auto he = resp.find("\r\n\r\n");
    r.body = he == std::string::npos ? "" : resp.substr(he + 4);
    return r;
}

Reply http(uint16_t port, const std::string& method, const std::string& target, const std::string& body = "",
           const std::string& type = "application/json") {
    return raw(port, method + " " + target + " HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(port) +
                         "\r\nContent-Type: " + type + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" +
                         body);
}

fs::path script(const fs::path& dir, const std::string& name, const std::string& body) {
    const fs::path p = dir / name;
    std::ofstream(p) << "#!/bin/sh\n" << body << "\n";
    chmod(p.c_str(), 0755);
    return p;
}

// Fake toolchain keys and env, as e2e_anvil.sh.
struct Fixture {
    fs::path dir;
    std::string elf_sha;
    explicit Fixture(const std::string& name) : dir(fresh(name)) {
        std::ofstream(dir / "guest.elf") << "fake guest elf";
        std::ofstream(dir / "gnosis.toml") << "n-publics-agg = 64\n";
        elf_sha = sha_hex("fake guest elf");
        const json keys = {{"zisk", "1.4.0-alpha"},          {"hash", "blake3"},
                           {"guestElfSha256", elf_sha},       {"programVK", elf_sha},
                           {"rootC", sha_hex("z6m-fake-rootc")}, {"recurserVK", sha_hex("z6m-fake-recurser")}};
        std::ofstream(dir / "keys.json") << keys.dump();
        fs::create_directories(dir / "zisk_home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk");
        std::ofstream(dir / "zisk_home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json") << "{}";
        setenv("ZISK_HOME", (dir / "zisk_home").c_str(), 1);
        setenv("Z6M_FAKE_ZISK_EXEC",
               (std::string(ROLLUP_FAKE_GUEST) + " " + kFakeGuestFlag +
                " --mfbd {input} --witness-json {dir}/witness.json --out {out} --chain-id 10200")
                   .c_str(),
               1);
        unsetenv("Z6M_FAKE_ZISK_SLEEP_MS");
        unsetenv("ZISK_VERSION");
    }
    ~Fixture() {
        unsetenv("Z6M_FAKE_ZISK_EXEC");
        unsetenv("ZISK_HOME");
        unsetenv("Z6M_FAKE_ZISK_SLEEP_MS");
    }
    // Logs CUDA env; <dir>/slow delays prove.
    fs::path wrapper() const {
        return script(dir, "zisk.sh",
                      "echo \"cuda=$CUDA_VISIBLE_DEVICES order=$CUDA_DEVICE_ORDER\" >&2\necho $$ >> '" +
                          (dir / "pids").string() + "'\n[ -f '" + (dir / "slow").string() +
                          "' ] && [ \"$1\" = prove ] && export Z6M_FAKE_ZISK_SLEEP_MS=8000\nexec " +
                          std::string(ROLLUP_FAKE_ZISK) + " \"$@\"");
    }
    // One block per proof unless the test gives its own batching flags.
    std::vector<std::string> server_args(const fs::path& jobs, const std::string& zisk = ROLLUP_FAKE_ZISK,
                                         const std::vector<std::string>& extra = {"--max-blocks-per-proof", "1"}) const {
        std::vector<std::string> a = {"--listen", "127.0.0.1:0", "--jobs-dir", jobs.string(), "--guest-cmd", ROLLUP_FAKE_GUEST, "--allow-fake-guest",
                "--zisk-cli", zisk, "--zisk-dev-cli", zisk, "--zisk-host", zisk,
                "--guest-elf", (dir / "guest.elf").string(), "--aggregation-toml", (dir / "gnosis.toml").string(),
                "--keys-json", (dir / "keys.json").string()};
        a.insert(a.end(), extra.begin(), extra.end());
        return a;
    }
};

int run_server_exit(const std::vector<std::string>& args) {
    std::string cmd = std::string("'") + ROLLUP_PROVE_SERVER + "' ";
    for (const auto& x : args) cmd += "'" + x + "' ";
    return WEXITSTATUS(std::system((cmd + ">/dev/null 2>&1").c_str()));
}

std::pair<int, std::string> run_server_out(const std::vector<std::string>& args, const fs::path& out) {
    std::string cmd = std::string("'") + ROLLUP_PROVE_SERVER + "' ";
    for (const auto& x : args) cmd += "'" + x + "' ";
    const int rc = WEXITSTATUS(std::system((cmd + ">'" + out.string() + "' 2>&1").c_str()));
    return {rc, slurp(out)};
}

struct Server {
    pid_t pid = -1;
    uint16_t port = 0;
    fs::path out;

    Server(const std::vector<std::string>& args, const fs::path& log_dir) : out(log_dir / "server.out") {
        fs::create_directories(log_dir);
        std::vector<std::string> a = {ROLLUP_PROVE_SERVER};
        a.insert(a.end(), args.begin(), args.end());
        // Held until the child drops Catch's handlers.
        sigset_t all, saved;
        sigfillset(&all);
        sigprocmask(SIG_BLOCK, &all, &saved);
        pid = fork();
        if (pid != 0) sigprocmask(SIG_SETMASK, &saved, nullptr);
        REQUIRE(pid >= 0);
        if (pid == 0) {
            // Catch's crash handlers must not report the child.
            for (int sig : {SIGSEGV, SIGABRT, SIGILL, SIGFPE, SIGBUS, SIGTERM, SIGINT}) std::signal(sig, SIG_DFL);
            sigset_t none;
            sigemptyset(&none);
            sigprocmask(SIG_SETMASK, &none, nullptr);
            const int o = open(out.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            const int e = open((log_dir / "server.err").c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
            dup2(o, 1);
            dup2(e, 2);
            std::vector<char*> c;
            for (auto& s : a) c.push_back(s.data());
            c.push_back(nullptr);
            execv(c[0], c.data());
            _exit(127);
        }
        for (int i = 0; i < 200 && port == 0; ++i) {
            const std::string text = slurp(out);
            const auto at = text.find("listening on ");
            const auto colon = at == std::string::npos ? at : text.find(':', at);
            if (colon != std::string::npos && text.find('\n', colon) != std::string::npos)
                port = static_cast<uint16_t>(std::stoi(text.substr(colon + 1)));
            else std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        INFO(slurp(log_dir / "server.err"));
        REQUIRE(port != 0);
    }
    int stop() {
        if (pid < 0) return -1;
        kill(pid, SIGTERM);
        int st = 0;
        waitpid(pid, &st, 0);
        pid = -1;
        return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    }
    ~Server() { stop(); }

    Reply block(uint64_t n, const std::string& elf_sha, uint64_t sample = 0) const {
        return http(port, "POST", "/v1/block?chainId=10200&block=" + std::to_string(n) + "&elfSha256=" + elf_sha,
                    slurp(samples() / std::to_string(sample ? sample : n) / "witness.mfbd"), "application/octet-stream");
    }
    std::string post_block(uint64_t n, const std::string& elf_sha, int want = 202) const {
        const Reply r = block(n, elf_sha);
        INFO(r.body);
        REQUIRE(r.status == want);
        return r.j()["jobId"];
    }
    std::string post(const std::string& path, const json& body) const {
        const Reply r = http(port, "POST", path, body.dump());
        INFO(r.body);
        REQUIRE((r.status == 202 || r.status == 200));
        return r.j()["jobId"];
    }
    json job(const std::string& id) const { return http(port, "GET", "/v1/jobs/" + id).j(); }
    json wait(const std::string& id, const std::string& want = "done") const {
        json j;
        for (int i = 0; i < 600; ++i) {
            j = job(id);
            if (j["state"] == "done" || j["state"] == "failed") break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        INFO(j.dump(2));
        REQUIRE(j["state"] == want);
        return j;
    }
    void wait_stage(const std::string& id, const std::string& stage) const {
        for (int i = 0; i < 200 && job(id)["stage"] != stage; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        REQUIRE(job(id)["stage"] == stage);
    }
    json verify(const std::string& id) const {
        const std::string v = post("/v1/verify", {{"job", id}});
        wait(v);
        return http(port, "GET", "/v1/jobs/" + v + "/result").j();
    }
};

// Zombies count too.
size_t children_of(pid_t pid) {
    size_t n = 0;
    std::error_code ec;
    for (fs::directory_iterator it("/proc", ec), end; !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        if (name.empty() || name.find_first_not_of("0123456789") != std::string::npos) continue;
        const std::string stat = slurp(it->path() / "stat");
        const auto rp = stat.rfind(')');
        if (rp == std::string::npos) continue;
        std::istringstream in(stat.substr(rp + 2));
        std::string state;
        long ppid = 0;
        in >> state >> ppid;
        n += ppid == pid;
    }
    return n;
}

bool alive(pid_t pid) { return kill(pid, 0) == 0 || errno == EPERM; }

size_t count_of(const std::string& text, const std::string& what) {
    size_t n = 0;
    for (size_t p = text.find(what); p != std::string::npos; p = text.find(what, p + 1)) ++n;
    return n;
}

}  // namespace

TEST_CASE("prove server: block proofs, fold, wrap match the local driver", "[prove_server]") {
    Fixture fx("flow");
    Server s(fx.server_args(fx.dir / "jobs"), fx.dir / "srv");

    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["tool"] == "fake");
    CHECK(h["zisk"] == "1.4.0-alpha");
    CHECK(h["expectedZiskVersion"] == "1.4.0-alpha");
    CHECK_FALSE(h.contains("warning"));
    CHECK(h["gpuResident"] == false);
    CHECK(h["workers"] == 1);
    REQUIRE(h["provers"].size() == 1);
    CHECK(h["provers"][0]["name"] == "zisk");
    CHECK(h["provers"][0]["tool"] == "fake");
    CHECK(h["provers"][0]["real"] == false);
    CHECK(h["provers"][0]["keysFingerprint"] == h["keysFingerprint"]);
    CHECK(h["provers"][0]["gpuResident"] == false);
    CHECK(h["guestElfSha256"] == fx.elf_sha);
    CHECK(h["keys"]["recurserVK"] == sha_hex("z6m-fake-recurser"));
    CHECK(h["queue"]["queued"] == 0);

    const std::string la = s.post_block(kA, fx.elf_sha), lb = s.post_block(kA + 1, fx.elf_sha);
    const json ja = s.wait(la);
    s.wait(lb);
    CHECK(ja["kind"] == "block");
    CHECK(ja["from"] == kA - 1);
    CHECK(ja["to"] == kA);
    CHECK(ja["tool"] == "fake");
    CHECK(ja["prover"] == "zisk");
    CHECK(ja["real"] == false);
    CHECK(ja["proofBytes"].get<uint64_t>() > 0);
    for (const char* st : {"queue", "executeWait", "execute", "prove", "inspect"}) CHECK(ja["stageMs"].contains(st));
    CHECK(ja["gpu"].is_null());
    CHECK(children_of(s.pid) == 0);

    // Resubmit proves nothing.
    const fs::path prove_log = fx.dir / "jobs" / la / "work" / "zisk" / ("prove_block-" + std::to_string(kA) + ".log");
    const std::string log_before = slurp(prove_log);
    CHECK(s.post_block(kA, fx.elf_sha, 200) == la);
    CHECK(slurp(prove_log) == log_before);
    CHECK(s.job(la)["startedAt"] == ja["startedAt"]);

    const std::string f = s.post("/v1/fold", {{"a", la}, {"b", lb}});
    const json jf = s.wait(f);
    CHECK(jf["from"] == kA - 1);
    CHECK(jf["to"] == kA + 1);
    CHECK(jf["stageMs"].contains("aggregate"));
    const std::string w = s.post("/v1/wrap", {{"job", f}});
    s.wait(w);

    const json block_result = http(s.port, "GET", "/v1/jobs/" + la + "/result").j();
    CHECK(block_result["kind"] == "block");
    CHECK(block_result["programVk"] == fx.elf_sha);
    CHECK(block_result["isAggregate"] == false);
    CHECK(block_result["prover"] == "zisk");
    CHECK(block_result["real"] == false);
    CHECK(block_result.contains("hardwareId"));
    const Reply block_proof = http(s.port, "GET", "/v1/jobs/" + la + "/proof");
    CHECK(block_proof.status == 200);
    CHECK(block_proof.body.starts_with("Z6M-FAKE-ZISK-PROOF-V1"));
    CHECK(block_result["proofSha256"] == sha_hex(block_proof.body));
    CHECK(s.job(la)["proofSha256"] == sha_hex(block_proof.body));
    const json wr = http(s.port, "GET", "/v1/jobs/" + w + "/result").j();
    REQUIRE(wr.contains("calldata"));
    const Reply wrap_proof = http(s.port, "GET", "/v1/jobs/" + w + "/proof");
    CHECK(wrap_proof.body.find("kind=pilfflonk") != std::string::npos);
    CHECK(wr["calldata"]["wrapperId"] == "pilfflonk");
    CHECK(wr["calldata"]["proof"].size() == 211);
    CHECK(wr["proofSha256"] == sha_hex(wrap_proof.body));
    for (const auto& id : {la, f, w}) {
        const json v = s.verify(id);
        CHECK(v["kind"] == "verify");
        CHECK(v["job"] == id);
        CHECK(v["ok"] == true);
    }
    const std::string v1 = s.post("/v1/verify", {{"job", la}});
    CHECK(s.post("/v1/verify", {{"job", la}}) == v1);
    CHECK(http(s.port, "GET", "/v1/jobs/" + v1 + "/proof").status == 404);
    CHECK(children_of(s.pid) == 0);

    // Local-mode driver, same range.
    const fs::path store = fx.dir / "driver_store";
    std::vector<std::string> args = {"--chain", "chiado", "--from", std::to_string(kA), "--to", std::to_string(kA + 1),
                                     "--backend", "zisk", "--store", store.string(), "--witness-dir", samples().string(),
                                     "--guest-cmd", ROLLUP_FAKE_GUEST, "--allow-fake-guest", "--keys-json",
                                     (fx.dir / "keys.json").string(), "--zisk-cli", ROLLUP_FAKE_ZISK, "--zisk-dev-cli",
                                     ROLLUP_FAKE_ZISK, "--zisk-host", ROLLUP_FAKE_ZISK, "--guest-elf",
                                     (fx.dir / "guest.elf").string(), "--aggregation-toml", (fx.dir / "gnosis.toml").string()};
    std::ostringstream o, e;
    const int code = run_cli(args, o, e);
    INFO(e.str());
    REQUIRE(code == 0);
    const json local = json::parse(slurp(store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 1)) /
                                         "calldata.json"));
    for (const char* k : {"publicValues", "proof", "isAggregate", "backend", "wrapperId"}) CHECK(wr["calldata"][k] == local[k]);
    CHECK(s.stop() == 128 + SIGTERM);
}

TEST_CASE("prove server: verify job fails on a tampered proof", "[prove_server]") {
    Fixture fx("tamper");
    Server s(fx.server_args(fx.dir / "jobs"), fx.dir / "srv");
    const std::string la = s.post_block(kA, fx.elf_sha);
    s.wait(la);
    const fs::path blob = fx.dir / "jobs" / la / "out" / "10200" / "zisk" / "block" /
                          (std::to_string(kA - 1) + "-" + std::to_string(kA) + ".bin");
    const std::string good = slurp(blob);
    std::string text = good;
    const auto at = text.find("publics=0x");
    REQUIRE(at != std::string::npos);
    text[at + 12] = text[at + 12] == '0' ? '1' : '0';
    std::ofstream(blob, std::ios::trunc) << text;
    const json v = s.verify(la);
    CHECK(v["ok"] == false);
    CHECK(v["error"].get<std::string>().size() > 0);
    // A failed verify reruns on resubmit.
    std::ofstream(blob, std::ios::trunc) << good;
    const json again = s.verify(la);
    CHECK(again["jobId"] == v["jobId"]);
    CHECK(again["ok"] == true);
    CHECK(again["error"].is_null());
}

TEST_CASE("prove server: refuses bad requests", "[prove_server]") {
    Fixture fx("refuse");
    auto args = fx.server_args(fx.dir / "jobs");
    args.insert(args.end(), {"--max-body-mib", "1"});
    Server s(args, fx.dir / "srv");
    const std::string mfbd = slurp(samples() / std::to_string(kA) / "witness.mfbd");
    auto post_block = [&](const std::string& q, const std::string& body) {
        return http(s.port, "POST", "/v1/block?" + q, body, "application/octet-stream");
    };
    const std::string ok_q = "chainId=10200&block=" + std::to_string(kA);
    CHECK(post_block(ok_q + "&elfSha256=0x" + std::string(64, '0'), mfbd).status == 400);
    CHECK(post_block(ok_q, mfbd).status == 400);
    CHECK(post_block("chainId=1&block=" + std::to_string(kA) + "&elfSha256=" + fx.elf_sha, mfbd).status == 400);
    CHECK(post_block(ok_q + "&elfSha256=" + fx.elf_sha, "not an mfbd bundle at all").status == 400);
    CHECK(http(s.port, "POST", "/v1/block?" + ok_q + "&elfSha256=" + fx.elf_sha, mfbd, "text/plain").status == 415);
    const std::string la = s.post_block(kA, fx.elf_sha), lc = s.post_block(kA + 2, fx.elf_sha);
    CHECK(http(s.port, "POST", "/v1/fold", json{{"a", la}, {"b", lc}}.dump()).status == 400);
    CHECK(http(s.port, "POST", "/v1/fold", json{{"a", la}, {"b", std::string(64, 'a')}}.dump()).status == 400);
    CHECK(http(s.port, "POST", "/v1/wrap", json{{"job", la}}.dump(), "text/plain").status == 415);
    CHECK(http(s.port, "POST", "/v1/verify", json{{"job", la}}.dump(), "application/x-www-form-urlencoded").status == 415);
    CHECK(http(s.port, "GET", "/v1/jobs/" + std::string(64, 'a')).status == 404);
    CHECK(http(s.port, "GET", "/v1/jobs/%2e%2e/result").status == 404);
    CHECK(http(s.port, "GET", "/v1/jobs/../../etc/passwd").status == 404);
    CHECK(http(s.port, "GET", "/v1/block").status == 405);

    const std::string host = "Host: 127.0.0.1\r\n";
    auto req = [&](const std::string& headers) { return raw(s.port, "POST /v1/fold HTTP/1.1\r\n" + headers + "\r\n"); };
    CHECK(req(host + "Content-Type: application/json\r\nContent-Length: 70000\r\n").status == 413);
    CHECK(req(host + "Content-Type: application/octet-stream\r\nContent-Length: -5\r\n").status == 400);
    CHECK(req(host + "Content-Length: abc\r\n").status == 400);
    CHECK(req(host + "Content-Length: 2\r\nContent-Length: 2\r\n").status == 400);
    CHECK(req(host + "Transfer-Encoding: chunked\r\n").status == 501);
    CHECK(req(host).status == 411);
    CHECK(req("Host: evil.example:8080\r\nContent-Length: 0\r\n").status == 400);
    CHECK(req("Host: 127.0.0.1.evil.example\r\nContent-Length: 0\r\n").status == 400);
    CHECK(req("Content-Length: 0\r\n").status == 400);
    CHECK(req(host + "Host: localhost\r\nContent-Length: 0\r\n").status == 400);
    CHECK(raw(s.port, "GET /v1/health HTTP/1.1\r\nHost: localhost:9999\r\n\r\n").status == 200);
    CHECK(raw(s.port, "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").status == 200);
    CHECK(raw(s.port, "POST /v1/block?" + ok_q + "&elfSha256=" + fx.elf_sha +
                          " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/octet-stream\r\nContent-Length: " +
                          std::to_string(2u << 20) + "\r\n\r\n")
              .status == 413);
    CHECK(raw(s.port, "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Flood: " + std::string(70000, 'x') + "\r\n\r\n").status ==
          413);
    CHECK(raw(s.port, "garbage\r\n\r\n").status == 400);
    s.wait(la);
    s.wait(lc);
}

TEST_CASE("prove server: a stalled client gets 408 and does not block SIGTERM", "[prove_server]") {
    Fixture fx("stall");
    Server s(fx.server_args(fx.dir / "jobs"), fx.dir / "srv");
    const auto t0 = std::chrono::steady_clock::now();
    const Reply r = raw(s.port, "GET /v1/health HTTP/1.1\r\n");
    CHECK(r.status == 408);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(15));
    const auto t2 = std::chrono::steady_clock::now();
    const Reply slow = raw(s.port, "POST /v1/block?chainId=10200 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: "
                                   "application/octet-stream\r\nContent-Length: 4194304\r\n\r\n" +
                                       std::string(1024, 'x'));
    CHECK(slow.status == 408);
    CHECK(slow.body.find("256 KiB/s") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - t2 < std::chrono::seconds(14));
    std::vector<int> fds;
    for (int i = 0; i < 12; ++i) {
        fds.push_back(connect_checked(s.port));
        ::send(fds.back(), "GET /v1/health HTTP/1.1\r\n", 25, MSG_NOSIGNAL);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    const auto t1 = std::chrono::steady_clock::now();
    CHECK(s.stop() == 128 + SIGTERM);
    CHECK(std::chrono::steady_clock::now() - t1 < std::chrono::seconds(3));
    for (int fd : fds) ::close(fd);
}

TEST_CASE("prove server: listen and GPU flags", "[prove_server]") {
    Fixture fx("flags");
    for (const char* host : {"0.0.0.0:0", "10.1.2.3:0", "[::]:0", "::1:0", "127.1:0", "localhost.x:0"}) {
        auto args = fx.server_args(fx.dir / "jobs");
        args[1] = host;
        INFO(host);
        CHECK(run_server_exit(args) == 2);
    }
    auto gpus_only = fx.server_args(fx.dir / "jobs");
    gpus_only.insert(gpus_only.end(), {"--gpus", "0,1"});
    CHECK(run_server_exit(gpus_only) == 2);
    for (const char* f : {"--prover-url", "--prover-poll-ms", "--prover-max-proof-mib"}) {
        auto args = fx.server_args(fx.dir / "jobs");
        args.insert(args.end(), {f, "1"});
        const auto [rc, out] = run_server_out(args, fx.dir / "remote_flag.out");
        CHECK(rc == 2);
        CHECK(out.find(std::string("unknown or incomplete argument '") + f + "'") != std::string::npos);
    }
    for (const char* host : {"localhost:0", "127.0.0.2:0"}) {
        auto args = fx.server_args(fx.dir / "jobs");
        args[1] = host;
        Server s(args, fx.dir / "srv_ok");
        CHECK(s.port != 0);
        if (std::string_view(host).starts_with("localhost")) CHECK(http(s.port, "GET", "/v1/health").status == 200);
    }
    CHECK(is_loopback_host("127.0.0.1"));
    CHECK(is_loopback_host("127.255.0.9"));
    CHECK(is_loopback_host("localhost"));
    for (const char* h : {"::1", "127.1", "localhost.x", "0.0.0.0", "128.0.0.1", "", "0x7f.0.0.1"}) CHECK_FALSE(is_loopback_host(h));
    for (const char* h : {"127.0.0.1", "127.0.0.1:8080", "localhost", "LOCALHOST:1"}) CHECK(is_local_host_header(h));
    for (const char* h : {"127.0.0.2", "evil.example", "localhost:", "localhost:x", "localhost.evil:80", "[::1]:80", ""})
        CHECK_FALSE(is_local_host_header(h));
}

TEST_CASE("prove server: ZisK version in health", "[prove_server]") {
    Fixture fx("version");
    for (const char* v : {"1.4.1", "1.3.2-alpha", "1.4", "1.4.0"}) {
        auto args = fx.server_args(fx.dir / "jobs");
        args.insert(args.end(), {"--zisk-version", v});
        INFO(v);
        CHECK(run_server_exit(args) == 2);
    }
    setenv("ZISK_VERSION", "1.3.2-alpha", 1);
    {
        Server env(fx.server_args(fx.dir / "jobs"), fx.dir / "srv_env");
        CHECK(http(env.port, "GET", "/v1/health").j()["expectedZiskVersion"] == "1.4.0-alpha");
        CHECK(slurp(fx.dir / "srv_env" / "server.err").find("warning: env ZISK_VERSION=1.3.2-alpha ignored; keys.json says 1.4.0-alpha") !=
              std::string::npos);
    }
    unsetenv("ZISK_VERSION");
    auto args = fx.server_args(fx.dir / "jobs");
    args.insert(args.end(), {"--zisk-version", "1.4.0-alpha"});
    Server s(args, fx.dir / "srv2");
    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["expectedZiskVersion"] == "1.4.0-alpha");
    CHECK_FALSE(h.contains("warning"));
}

TEST_CASE("prove server: two GPU workers prove two block proofs concurrently", "[prove_server]") {
    Fixture fx("gpus");
    setenv("Z6M_FAKE_ZISK_SLEEP_MS", "1500", 1);
    auto args = fx.server_args(fx.dir / "jobs", fx.wrapper().string());
    args.insert(args.end(), {"--gpus", "0,1", "--gpu"});
    Server s(args, fx.dir / "srv");
    CHECK(http(s.port, "GET", "/v1/health").j()["workers"] == 2);
    const std::string la = s.post_block(kA, fx.elf_sha), lb = s.post_block(kA + 1, fx.elf_sha);
    const json ja = s.wait(la), jb = s.wait(lb);
    CHECK(std::set<int>{ja["gpu"].get<int>(), jb["gpu"].get<int>()} == std::set<int>{0, 1});
    CHECK(ja["startedAt"].get<std::string>() < jb["endedAt"].get<std::string>());
    CHECK(jb["startedAt"].get<std::string>() < ja["endedAt"].get<std::string>());
    for (const json* j : {&ja, &jb}) {
        const fs::path zdir = fx.dir / "jobs" / (*j)["jobId"].get<std::string>() / "work" / "zisk";
        const std::string want = "cuda=" + std::to_string((*j)["gpu"].get<int>()) + " order=PCI_BUS_ID";
        size_t logs = 0;
        for (const auto& e : fs::directory_iterator(zdir)) {
            if (e.path().extension() != ".log" || e.path().filename().string().starts_with("version")) continue;
            const std::string log = slurp(e.path());
            INFO(e.path().string());
            CHECK(count_of(log, "cuda=") == count_of(log, want));
            logs += count_of(log, want);
        }
        CHECK(logs >= 2);
    }
    const std::string v = s.post("/v1/verify", {{"job", la}});
    const json jv = s.wait(v);
    const std::string vlog = slurp(fx.dir / "jobs" / v / "work" / "zisk" /
                                   ("verify-block-" + std::to_string(kA - 1) + "-" + std::to_string(kA) + ".log"));
    CHECK(vlog.find("cuda=" + std::to_string(jv["gpu"].get<int>())) != std::string::npos);
    CHECK(children_of(s.pid) == 0);
}

TEST_CASE("prove server: live GPU fields in health from the stats command", "[prove_server]") {
    Fixture fx("gpu_stats");
    const std::vector<std::string> keys = {"utilizationPct", "memUsedMiB", "temperatureC", "powerW"};
    auto gpu_args = [&](const std::string& cmd) {
        auto a = fx.server_args(fx.dir / "jobs");
        a.insert(a.end(), {"--gpus", "0,1", "--gpu", "--gpu-stats-cmd", cmd});
        return a;
    };
    auto sampled = [&](const Server& s) {
        json g;
        for (int i = 0; i < 100; ++i) {
            g = http(s.port, "GET", "/v1/health").j()["gpus"];
            if (!g[0]["utilizationPct"].is_null()) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return g;
    };
    auto empty = fx.server_args(fx.dir / "jobs");
    empty.insert(empty.end(), {"--gpu-stats-cmd", " "});
    CHECK(run_server_exit(empty) == 2);
    {
        const fs::path smi = script(fx.dir, "smi.sh", "echo '0, 37, 1234, 55, 210.50'\necho '1, [N/A], 0, 40, [N/A]'");
        Server s(gpu_args(smi.string() + " --query"), fx.dir / "srv");
        const json g = sampled(s);
        INFO(g.dump());
        REQUIRE(g.size() == 2);
        CHECK(g[0]["utilizationPct"] == 37);
        CHECK(g[0]["memUsedMiB"] == 1234);
        CHECK(g[0]["temperatureC"] == 55);
        CHECK(g[0]["powerW"].get<double>() == 210.5);
        CHECK(g[1]["utilizationPct"].is_null());
        CHECK(g[1]["memUsedMiB"] == 0);
        CHECK(g[1]["temperatureC"] == 40);
        CHECK(g[1]["powerW"].is_null());
    }
    // Missing or failing command: fields present, null.
    for (const std::string& cmd : {(fx.dir / "no-such-smi").string(), script(fx.dir, "bad.sh", "echo '0, 1, 2, 3, 4'; exit 1").string()}) {
        INFO(cmd);
        Server s(gpu_args(cmd), fx.dir / ("srv_" + fs::path(cmd).stem().string()));
        const fs::path ran = fx.dir / "jobs" / ".server" / "gpu_stats.log";
        for (int i = 0; i < 100 && slurp(ran).find(cmd) == std::string::npos; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        REQUIRE(slurp(ran).find(cmd) != std::string::npos);
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        const Reply h = http(s.port, "GET", "/v1/health");
        INFO(h.status << " " << h.body);
        REQUIRE(h.status == 200);
        const json g = h.j()["gpus"];
        REQUIRE(g.size() == 2);
        for (const auto& e : g)
            for (const auto& k : keys) {
                CHECK(e.contains(k));
                CHECK(e[k].is_null());
            }
    }
}

TEST_CASE("prove server: job dependencies and concurrent submits", "[prove_server]") {
    Fixture fx("deps");
    std::ofstream(fx.dir / "slow") << "1";
    Server s(fx.server_args(fx.dir / "jobs", fx.wrapper().string()), fx.dir / "srv");

    // Two identical concurrent submits.
    std::string id1, id2;
    std::thread t1([&] { id1 = s.block(kA, fx.elf_sha).j()["jobId"]; });
    std::thread t2([&] { id2 = s.block(kA, fx.elf_sha).j()["jobId"]; });
    t1.join();
    t2.join();
    CHECK(id1 == id2);
    const std::string la = id1;
    s.wait_stage(la, "prove");

    // Inputs not done yet: jobs wait.
    const std::string lb = s.post_block(kA + 1, fx.elf_sha);
    const std::string f = s.post("/v1/fold", {{"a", la}, {"b", lb}});
    const std::string w = s.post("/v1/wrap", {{"job", f}});
    CHECK(s.job(f)["state"] == "queued");
    CHECK(s.job(w)["state"] == "queued");
    fs::remove(fx.dir / "slow");
    s.wait(la);
    s.wait(w);
    const std::string prove_log = slurp(fx.dir / "jobs" / la / "work" / "zisk" / ("prove_block-" + std::to_string(kA) + ".log"));
    CHECK(count_of(prove_log, "$ ") == 1);

    // Wrong-block block proof fails its fold.
    const Reply bad = s.block(kA + 2, fx.elf_sha, kA + 5);
    REQUIRE(bad.status == 202);
    const std::string lbad = bad.j()["jobId"];
    const std::string fbad = s.post("/v1/fold", {{"a", lb}, {"b", lbad}});
    const json jbad = s.wait(lbad, "failed");
    const json jf = s.wait(fbad, "failed");
    CHECK(jf["error"] == "input job " + lbad + " failed: " + jbad["error"].get<std::string>());
    // One stderr line per job end.
    const std::string log = slurp(fx.dir / "srv" / "server.err");
    INFO(log);
    const std::string bad_line = "z6m_prove_server: job " + lbad.substr(0, 16) + " zisk block blocks=" + std::to_string(kA + 2) + " failed total_ms=";
    CHECK(count_of(log, bad_line) == 1);
    const auto at = log.find(bad_line);
    REQUIRE(at != std::string::npos);
    const std::string line = log.substr(at, log.find('\n', at) - at);
    CHECK(line.find(" stage_ms=") != std::string::npos);
    CHECK(line.ends_with(" error: " + jbad["error"].get<std::string>()));
    CHECK(count_of(log, "z6m_prove_server: job " + la.substr(0, 16) + " zisk block blocks=" + std::to_string(kA) + " done total_ms=") == 1);
    CHECK(count_of(log, "z6m_prove_server: job " + w.substr(0, 16) + " zisk wrap blocks=" + std::to_string(kA) + "-" + std::to_string(kA + 1) + " done") == 1);
    const Reply again = http(s.port, "POST", "/v1/fold", json{{"a", lb}, {"b", lbad}}.dump());
    CHECK(again.status == 202);
    CHECK(again.j()["jobId"] == fbad);
    s.wait(fbad, "failed");
    CHECK(children_of(s.pid) == 0);
}

TEST_CASE("prove server: SIGTERM, restart, stale keys and corrupt meta", "[prove_server]") {
    Fixture fx("restart");
    const fs::path jobs = fx.dir / "jobs";
    const std::string zisk = fx.wrapper().string();
    std::string done_id, slow_id, queued_id;
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv1");
        done_id = s.post_block(kA, fx.elf_sha);
        s.wait(done_id);
        std::ofstream(fx.dir / "slow") << "1";
        slow_id = s.post_block(kA + 1, fx.elf_sha);
        queued_id = s.post_block(kA + 2, fx.elf_sha);
        s.wait_stage(slow_id, "prove");
        CHECK(s.job(queued_id)["state"] == "queued");
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(s.stop() == 128 + SIGTERM);
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(10));
    }
    fs::remove(fx.dir / "slow");
    std::istringstream pids(slurp(fx.dir / "pids"));
    for (pid_t p; pids >> p;) CHECK_FALSE(alive(p));
    json m = json::parse(slurp(jobs / slow_id / "meta.json"));
    CHECK(m["state"] == "failed");
    CHECK(m["error"] == "server stopped");

    // Crash leftovers.
    m["state"] = "running";
    m["error"] = nullptr;
    std::ofstream(jobs / slow_id / "meta.json", std::ios::trunc) << m.dump();
    const std::string corrupt(64, 'c');
    fs::create_directories(jobs / corrupt);
    std::ofstream(jobs / corrupt / "meta.json") << "{not json";
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv2");
        const json slow = s.job(slow_id);
        CHECK(slow["state"] == "failed");
        CHECK(slow["error"] == "server restarted");
        CHECK(s.job(corrupt)["state"] == "failed");
        CHECK(s.job(corrupt)["error"] == "meta.json missing or corrupt");
        CHECK(http(s.port, "POST", "/v1/wrap", json{{"job", corrupt}}.dump()).status == 400);
        CHECK(s.job(done_id)["state"] == "done");
        CHECK(http(s.port, "GET", "/v1/jobs/" + done_id + "/result").status == 200);
        s.wait(queued_id);
        CHECK(s.post_block(kA + 1, fx.elf_sha) == slow_id);
        s.wait(slow_id);
    }
    CHECK(slurp(fx.dir / "srv2" / "server.err").find(corrupt) != std::string::npos);

    // Changed keys make done jobs stale.
    std::ofstream(fx.dir / "gnosis.toml", std::ios::app) << "# changed\n";
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv3");
        CHECK(s.job(done_id)["state"] == "failed");
        CHECK(s.job(done_id)["error"] == "stale: server keys changed");
        CHECK(s.post_block(kA, fx.elf_sha) == done_id);
        s.wait(done_id);
    }
    // So does a changed pilfflonk verkey.
    std::ofstream(fx.dir / "zisk_home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json", std::ios::trunc) << "{\"k\":1}";
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv4");
        CHECK(s.job(done_id)["error"] == "stale: server keys changed");
        CHECK(s.post_block(kA, fx.elf_sha) == done_id);
        s.wait(done_id);
    }
    // A different guest executor makes fake done jobs stale.
    {
        auto args = fx.server_args(jobs, zisk);
        args.erase(std::find(args.begin(), args.end(), "--allow-fake-guest"));
        Server s(args, fx.dir / "srv5");
        CHECK(s.job(done_id)["error"] == "stale: server keys changed");
    }
    // A real tool never reuses a fake job.
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv6");
        CHECK(s.post_block(kA, fx.elf_sha) == done_id);
        CHECK(s.wait(done_id)["tool"] == "fake");
    }
    const std::string real = script(fx.dir, "real.sh",
                                    "[ \"$1\" = --version ] && { echo 'cargo-zisk 1.4.0-alpha [gpu] (64a1f16)'; exit 0; }\nexec " +
                                        zisk + " \"$@\"").string();
    Server s(fx.server_args(jobs, real), fx.dir / "srv7");
    CHECK(http(s.port, "GET", "/v1/health").j()["provers"][0]["real"] == true);
    CHECK(s.job(done_id)["state"] == "failed");
    CHECK(s.job(done_id)["error"] == "stale: server keys changed");
}

TEST_CASE("prove server: --prover NAME:GPUS and the prover parameter", "[prove_server]") {
    Fixture fx("provers");
    auto with = [&](std::vector<std::string> extra) {
        auto args = fx.server_args(fx.dir / "jobs", fx.wrapper().string());
        args.insert(args.end(), extra.begin(), extra.end());
        return args;
    };
    CHECK(run_server_exit(with({"--prover", "zisk:0", "--prover", "airbender:1"})) == 2);
    CHECK(run_server_exit(with({"--prover", "zisk:0", "--gpus", "0", "--gpu"})) == 2);
    CHECK(run_server_exit(with({"--prover", "foo:1"})) == 2);
    CHECK(run_server_exit(with({"--prover", "zisk:0:x"})) == 2);
    CHECK(run_server_exit(with({"--prover", "zisk:0", "--prover", "zisk:1"})) == 2);
    const auto [ab_rc, ab_out] = run_server_out(with({"--prover", "airbender:1"}), fx.dir / "airbender.out");
    CHECK(ab_rc == 2);
    CHECK(ab_out.find("--prover airbender needs --airbender-bin") != std::string::npos);
    {
        Server s(with({"--prover", "zisk"}), fx.dir / "srv1");
        const json h = http(s.port, "GET", "/v1/health").j();
        CHECK(h["provers"][0]["gpus"] == json::array({0}));
        CHECK(h["workers"] == 1);
        const std::string la = s.post_block(kA, fx.elf_sha);
        CHECK(s.wait(la)["gpu"] == 0);
        CHECK(slurp(fx.dir / "jobs" / la / "work" / "zisk" / ("prove_block-" + std::to_string(kA) + ".log"))
                  .find("cuda=0 order=PCI_BUS_ID") != std::string::npos);
    }
    Server s(with({"--prover", "zisk:0,1"}), fx.dir / "srv2");
    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["workers"] == 2);
    CHECK(h["provers"][0]["gpus"] == json::array({0, 1}));
    const std::string q = "/v1/block?chainId=10200&block=" + std::to_string(kA) + "&elfSha256=" + fx.elf_sha;
    const std::string mfbd = slurp(samples() / std::to_string(kA) / "witness.mfbd");
    const Reply ab = http(s.port, "POST", q + "&prover=airbender", mfbd, "application/octet-stream");
    CHECK(ab.status == 400);
    CHECK(ab.j()["error"] == "prover 'airbender' is not served here (see /v1/health provers)");
    const Reply z = http(s.port, "POST", q + "&prover=zisk", mfbd, "application/octet-stream");
    REQUIRE((z.status == 200 || z.status == 202));
    const std::string id = z.j()["jobId"];
    CHECK(s.post_block(kA, fx.elf_sha, 200) == id);
    const json j = s.wait(id);
    CHECK(j["prover"] == "zisk");
    json meta = json::parse(slurp(fx.dir / "jobs" / id / "meta.json"));
    CHECK(meta["prover"] == "zisk");
    CHECK(h["provers"][0]["keys"]["programVK"] == h["keys"]["programVK"]);
    CHECK(h["provers"][0]["guestElfSha256"] == fx.elf_sha);
    REQUIRE(s.stop() == 128 + SIGTERM);
    // A queued job of a prover this restart does not serve.
    const std::string ab_id = std::string(64, 'a');
    meta["jobId"] = ab_id;
    meta["prover"] = "airbender";
    meta["state"] = "queued";
    fs::create_directories(fx.dir / "jobs" / ab_id);
    std::ofstream(fx.dir / "jobs" / ab_id / "meta.json") << meta.dump();
    // Two finished airbender block proofs, adjacent: only the unserved-prover check refuses their fold.
    const std::string ab1 = std::string(64, 'b'), ab2 = std::string(64, 'c');
    for (const auto& [jid, from] : {std::pair{ab1, kA - 1}, std::pair{ab2, kA}}) {
        json m = meta;
        m["jobId"] = jid;
        m["state"] = "done";
        m["from"] = from;
        m["to"] = from + 1;
        fs::create_directories(fx.dir / "jobs" / jid);
        std::ofstream(fx.dir / "jobs" / jid / "meta.json") << m.dump();
    }
    Server s3(with({"--prover", "zisk:0"}), fx.dir / "srv3");
    const Reply ab_fold = http(s3.port, "POST", "/v1/fold", json{{"a", ab1}, {"b", ab2}}.dump());
    CHECK(ab_fold.status == 400);
    CHECK(ab_fold.j()["error"] == "prover 'airbender' of job " + ab1 + " is not served here");
    const json abj = s3.wait(ab_id, "failed");
    CHECK(abj["error"] == "prover 'airbender' is not served after the restart");
    const Reply mixed = http(s3.port, "POST", "/v1/fold", json{{"a", id}, {"b", ab_id}}.dump());
    CHECK(mixed.status == 400);
    CHECK(mixed.j()["error"] == "fold inputs come from different provers");
    const Reply wrap_ab = http(s3.port, "POST", "/v1/wrap", json{{"job", ab_id}}.dump());
    CHECK(wrap_ab.status == 400);
    CHECK(wrap_ab.j()["error"] == "prover 'airbender' of job " + ab_id + " is not served here");
}

TEST_CASE("prove server: airbender serves block proofs only", "[prove_server][airbender]") {
    Fixture fx("airbender");
    std::ofstream(fx.dir / "guest.bin") << "guest";
    std::ofstream(fx.dir / "vk.bin") << "vk";
    const std::string guest_sha = sha_hex("guest");
    const fs::path ablog = fx.dir / "ab.log";
    fs::create_directories(fx.dir / "hashes");
    for (const uint64_t n : {kA, kA + 1})
        std::ofstream(fx.dir / "hashes" / std::to_string(n))
            << json::parse(slurp(samples() / std::to_string(n) / "block.json"))["result"]["hash"].get<std::string>();
    std::vector<std::string> args = {"--listen", "127.0.0.1:0", "--jobs-dir", (fx.dir / "jobs").string(), "--guest-cmd", ROLLUP_FAKE_GUEST,
                                     "--allow-fake-guest", "--prover", "airbender:0", "--airbender-bin", ROLLUP_FAKE_AIRBENDER,
                                     "--airbender-guest", (fx.dir / "guest").string(), "--airbender-vk", (fx.dir / "vk.bin").string(),
                                     "--airbender-env", "FAKE_AB_LOG=" + ablog.string(), "--airbender-env", "FAKE_AB_HASH_DIR=" + (fx.dir / "hashes").string(),
                                     "--airbender-idle-s", "1"};
    CHECK(run_server_exit({"--listen", "127.0.0.1:0", "--jobs-dir", (fx.dir / "j2").string(), "--guest-cmd", ROLLUP_FAKE_GUEST,
                           "--allow-fake-guest", "--prover", "airbender:0", "--airbender-bin", ROLLUP_FAKE_AIRBENDER}) == 2);
    Server s(args, fx.dir / "srv");
    const json h = http(s.port, "GET", "/v1/health").j();
    REQUIRE(h["provers"].size() == 1);
    CHECK(h["provers"][0]["name"] == "airbender");
    CHECK(h["provers"][0]["real"] == true);
    CHECK(h["provers"][0]["gpus"] == json::array({0}));
    CHECK(h["provers"][0]["guestElfSha256"] == guest_sha);
    CHECK(h["provers"][0]["gpuResident"] == false);
    const std::string q = "/v1/block?chainId=10200&block=" + std::to_string(kA) + "&elfSha256=";
    const std::string mfbd = slurp(samples() / std::to_string(kA) / "witness.mfbd");
    CHECK(http(s.port, "POST", q + fx.elf_sha + "&prover=airbender", mfbd, "application/octet-stream").status == 400);
    const Reply r = http(s.port, "POST", q + guest_sha + "&prover=airbender", mfbd, "application/octet-stream");
    REQUIRE(r.status == 202);
    const std::string id = r.j()["jobId"];
    const json j = s.wait(id);
    CHECK(j["prover"] == "airbender");
    CHECK(j["resident"] == true);
    CHECK(j["proveMs"] == 11);
    CHECK(j["proofBytes"] == 2048);
    CHECK(j["gpu"] == 0);
    CHECK(j["real"] == false);  // the guest executor is the fake one
    const json res = http(s.port, "GET", "/v1/jobs/" + id + "/result").j();
    CHECK(res["prover"] == "airbender");
    CHECK(res["verified"] == true);
    CHECK(res["blockHash"].get<std::string>().size() == 66);
    CHECK(http(s.port, "GET", "/v1/jobs/" + id + "/proof").body.size() == 2048);
    CHECK(http(s.port, "GET", "/v1/health").j()["provers"][0]["gpuResident"] == true);
    const std::string next = std::to_string(kA + 1);
    const Reply r2 = http(s.port, "POST", "/v1/block?chainId=10200&block=" + next + "&elfSha256=" + guest_sha + "&prover=airbender",
                          slurp(samples() / next / "witness.mfbd"), "application/octet-stream");
    REQUIRE(r2.status == 202);
    const std::string id2 = r2.j()["jobId"];
    s.wait(id2);
    const std::string fold = s.post("/v1/fold", {{"a", id}, {"b", id2}});
    CHECK(s.wait(fold, "failed")["error"] == "airbender produces block proofs only");
    const std::string wrap = s.post("/v1/wrap", {{"job", id}});
    CHECK(s.wait(wrap, "failed")["error"] == "airbender produces block proofs only");
    const Reply range = http(s.port, "POST", "/v1/range",
                             json{{"chainId", 10200}, {"first", kA}, {"size", 2}, {"elfSha256", guest_sha}, {"prover", "airbender"}, {"keysFingerprint", "x"}}.dump());
    CHECK(range.status == 400);
    CHECK(range.j()["error"].get<std::string>().find("block proofs only") != std::string::npos);
    for (int i = 0; i < 100 && http(s.port, "GET", "/v1/health").j()["provers"][0]["gpuResident"] == true; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(http(s.port, "GET", "/v1/health").j()["provers"][0]["gpuResident"] == false);
    const std::string log = slurp(ablog);
    CHECK(count_of(log, "start pid=") == 1);
    CHECK(log.find("cuda=0 order=PCI_BUS_ID") != std::string::npos);
    CHECK(s.stop() == 128 + SIGTERM);
}

TEST_CASE("prove server: --gpu alone pins zisk to GPU 0", "[prove_server]") {
    Fixture fx("gpu_alone");
    auto args = fx.server_args(fx.dir / "jobs", fx.wrapper().string());
    args.push_back("--gpu");
    Server s(args, fx.dir / "srv");
    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["provers"][0]["gpus"] == json::array({0}));
    const std::string la = s.post_block(kA, fx.elf_sha);
    CHECK(s.wait(la)["gpu"] == 0);
    CHECK(slurp(fx.dir / "jobs" / la / "work" / "zisk" / ("prove_block-" + std::to_string(kA) + ".log"))
              .find("cuda=0 order=PCI_BUS_ID") != std::string::npos);
}

TEST_CASE("prove server: resident prover per worker, idle stop, no leftovers", "[prove_server][resident]") {
    Fixture fx("resident");
    auto args = fx.server_args(fx.dir / "jobs");
    args.insert(args.end(), {"--prover", "zisk:0", "--zisk-resident", ROLLUP_FAKE_ZISK, "--zisk-resident-idle-s", "2"});
    Server s(args, fx.dir / "srv");
    CHECK(http(s.port, "GET", "/v1/health").j()["provers"][0]["gpuResident"] == false);
    const std::string la = s.post_block(kA, fx.elf_sha), lb = s.post_block(kA + 1, fx.elf_sha);
    const json ja = s.wait(la);
    s.wait(lb);
    CHECK(ja["resident"] == true);
    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["provers"][0]["gpuResident"] == true);
    CHECK(h["gpuResident"] == true);
    const pid_t rp = h["provers"][0]["residentPid"].get<pid_t>();
    CHECK(alive(rp));
    const std::string resident_log = slurp(fx.dir / "jobs" / ".server" / "zisk" / "resident-gpu0.log");
    CHECK(count_of(resident_log, "FAKE ZISK") == 1);
    const std::string f = s.post("/v1/fold", {{"a", la}, {"b", lb}});
    CHECK(s.wait(f)["resident"] == true);
    for (int i = 0; i < 100 && http(s.port, "GET", "/v1/health").j()["provers"][0]["gpuResident"] == true; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const json idle = http(s.port, "GET", "/v1/health").j();
    CHECK(idle["provers"][0]["gpuResident"] == false);
    CHECK(idle["provers"][0]["residentPid"].is_null());
    CHECK_FALSE(alive(rp));
    const std::string w = s.post("/v1/wrap", {{"job", f}});
    CHECK(s.wait(w)["resident"] == true);
    const pid_t again = http(s.port, "GET", "/v1/health").j()["provers"][0]["residentPid"].get<pid_t>();
    CHECK(again != rp);
    CHECK(s.stop() == 128 + SIGTERM);
    CHECK_FALSE(alive(again));
}

namespace {

// Reads one reply that ends at its Content-Length; status 0 on EOF.
Reply read_reply(int fd, std::string* head_out = nullptr) {
    std::string resp;
    char buf[65536];
    Reply r;
    for (;;) {
        const auto he = resp.find("\r\n\r\n");
        const auto cl = resp.find("Content-Length: ");
        if (he != std::string::npos && cl != std::string::npos && cl < he && resp.size() >= he + 4 + std::stoull(resp.substr(cl + 16))) {
            r.status = std::stoi(resp.substr(resp.find(' ') + 1, 3));
            r.body = resp.substr(he + 4);
            if (head_out) *head_out = resp.substr(0, he);
            return r;
        }
        const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
        if (n <= 0) return r;
        resp.append(buf, static_cast<size_t>(n));
    }
}

void send_text(int fd, const std::string& s) {
    for (size_t off = 0; off < s.size();) {
        const ssize_t n = ::send(fd, s.data() + off, s.size() - off, MSG_NOSIGNAL);
        if (n <= 0) return;
        off += static_cast<size_t>(n);
    }
}

}  // namespace

TEST_CASE("prove server: keep-alive, long polls, upload timers and zstd bodies", "[prove_server][transfer]") {
    Fixture fx("transfer");
    Server s(fx.server_args(fx.dir / "jobs", fx.wrapper().string()), fx.dir / "srv");
    const std::string get = "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    {
        const int fd = connect_checked(s.port);
        std::string head;
        send_text(fd, get);
        const Reply a = read_reply(fd, &head);
        CHECK(a.status == 200);
        CHECK(head.find("Connection: keep-alive") != std::string::npos);
        const json h = a.j();
        CHECK(h["longPoll"]["maxWaitS"] == 30);
        CHECK(h["encodings"] == (zstd_available() ? json::array({"zstd"}) : json::array()));
        send_text(fd, get);
        CHECK(read_reply(fd).status == 200);  // same connection
        send_text(fd, "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        CHECK(read_reply(fd, &head).status == 200);
        CHECK(head.find("Connection: close") != std::string::npos);
        char c;
        CHECK(::recv(fd, &c, 1, 0) == 0);
        ::close(fd);
    }
    {
        const int fd = connect_checked(s.port);
        std::string head;
        for (int i = 0; i < 100; ++i) {
            send_text(fd, get);
            REQUIRE(read_reply(fd, &head).status == 200);
        }
        CHECK(head.find("Connection: close") != std::string::npos);  // the 100th
        ::close(fd);
    }
    {
        // An idle keep-alive connection yields its handler to a waiting one.
        std::vector<int> idle;
        for (int i = 0; i < 32; ++i) {
            idle.push_back(connect_checked(s.port));
            send_text(idle.back(), get);
            REQUIRE(read_reply(idle.back()).status == 200);
        }
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(http(s.port, "GET", "/v1/health").status == 200);
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
        for (int fd : idle) ::close(fd);
    }
    // Long poll: returns at the timeout while the job runs, at once when it ends.
    std::ofstream(fx.dir / "slow") << "1";
    const std::string mfbd = slurp(samples() / std::to_string(kA) / "witness.mfbd");
    const std::string q = "/v1/block?chainId=10200&block=" + std::to_string(kA) + "&elfSha256=" + fx.elf_sha;
    const Reply posted = http(s.port, "POST", q, mfbd, "application/octet-stream");
    REQUIRE(posted.status == 202);
    const std::string id = posted.j()["jobId"];
    s.wait_stage(id, "prove");
    auto t0 = std::chrono::steady_clock::now();
    json st = http(s.port, "GET", "/v1/jobs/" + id + "?wait=1").j();
    CHECK(st["state"] == "running");
    CHECK(std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(900));
    t0 = std::chrono::steady_clock::now();
    st = http(s.port, "GET", "/v1/jobs/" + id + "?wait=30").j();
    CHECK(st["state"] == "done");
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(25));
    REQUIRE(st["endedAgoMs"].is_number_unsigned());
    CHECK(st["endedAgoMs"].get<uint64_t>() < 1000);
    CHECK(st["serverUploadMs"].is_number_unsigned());
    CHECK(st["uploadBytes"] == mfbd.size());
    CHECK(http(s.port, "GET", "/v1/jobs/" + id + "?wait=x").status == 400);
    fs::remove(fx.dir / "slow");
    // zstd: the job id is over the decompressed body.
    auto post_encoded = [&](const std::string& body, const std::string& enc) {
        const int fd = connect_checked(s.port);
        send_text(fd, "POST " + q + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/octet-stream\r\n"
                      "Content-Encoding: " + enc + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
        const Reply r = read_reply(fd);
        ::close(fd);
        return r;
    };
    if (zstd_available()) {
        const Reply z = post_encoded(zstd_compress(mfbd).value(), "zstd");
        INFO(z.body);
        CHECK(z.status == 200);
        CHECK(z.j()["jobId"] == id);
        const Reply ratio = post_encoded(zstd_compress(std::string(size_t{64} << 20, '\0')).value(), "zstd");
        CHECK(ratio.status == 400);
        CHECK(ratio.body.find("ratio over 8x") != std::string::npos);
        CHECK(post_encoded("not zstd", "zstd").status == 400);
    } else {
        CHECK(post_encoded(mfbd, "zstd").status == 415);
    }
    CHECK(post_encoded(mfbd, "gzip").status == 415);
}

TEST_CASE("prove server: long polls past the cap get 503", "[prove_server][transfer]") {
    Fixture fx("longpoll_cap");
    Server s(fx.server_args(fx.dir / "jobs", fx.wrapper().string()), fx.dir / "srv");
    std::ofstream(fx.dir / "slow") << "1";
    const std::string id = s.post_block(kA, fx.elf_sha);
    s.wait_stage(id, "prove");
    std::vector<int> held;
    for (int i = 0; i < 16; ++i) {
        held.push_back(connect_checked(s.port));
        send_text(held.back(), "GET /v1/jobs/" + id + "?wait=30 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    const auto t0 = std::chrono::steady_clock::now();
    const Reply over = http(s.port, "GET", "/v1/jobs/" + id + "?wait=30");
    CHECK(over.status == 503);
    CHECK(over.body.find("too many long polls") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
    CHECK(http(s.port, "GET", "/v1/jobs/" + id).status == 200);  // a plain poll still answers
    for (int fd : held) CHECK(read_reply(fd).status == 200);  // released when the job ends
    for (int fd : held) ::close(fd);
    fs::remove(fx.dir / "slow");
    CHECK(s.stop() == 128 + SIGTERM);
}

TEST_CASE("http: a kept connection with a request waiting is served before it yields", "[transfer]") {
    HttpServer srv(
        "127.0.0.1", 0, [](const std::string&) { return size_t{1024}; },
        [](const HttpRequest& r) {
            if (r.path == "/slow") std::this_thread::sleep_for(std::chrono::milliseconds(400));
            return HttpResponse{200, "application/json", "{\"path\":\"" + r.path + "\"}"};
        },
        1, KeepAlive{std::chrono::milliseconds(5000), 100});
    REQUIRE(srv.start().has_value());
    const int a = connect_checked(srv.port());
    send_text(a, "GET /slow HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const int b = connect_checked(srv.port());  // waits for the one handler
    send_text(b, "GET /b HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    send_text(a, "GET /again HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    // Replies may share one read.
    auto bodies = [](int fd, size_t want) {
        std::string buf, out;
        char tmp[4096];
        for (size_t got = 0; got < want;) {
            const auto he = buf.find("\r\n\r\n"), cl = buf.find("Content-Length: ");
            if (he != std::string::npos && cl != std::string::npos && cl < he) {
                const size_t len = std::stoull(buf.substr(cl + 16));
                if (buf.size() >= he + 4 + len) {
                    out += buf.substr(he + 4, len);
                    buf.erase(0, he + 4 + len);
                    ++got;
                    continue;
                }
            }
            const ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));
        }
        return out;
    };
    CHECK(bodies(a, 2) == "{\"path\":\"/slow\"}{\"path\":\"/again\"}");
    CHECK(bodies(b, 1) == "{\"path\":\"/b\"}");
    ::close(a);
    ::close(b);
    srv.stop();
}

TEST_CASE("zstd codec: round trip and caps", "[transfer]") {
    if (!zstd_available()) {
        CHECK_FALSE(zstd_compress("x").has_value());
        return;
    }
    const std::string text(100000, 'a');
    auto z = zstd_compress(text);
    REQUIRE(z.has_value());
    CHECK(zstd_decompress(*z, 1 << 20, 10000).value() == text);
    CHECK_FALSE(zstd_decompress(*z, 1000, 10000).has_value());
    CHECK_FALSE(zstd_decompress(*z, 1 << 20, 50).has_value());
}

namespace {

// Rewrites a zstd frame header: content size, or none when nullopt.
std::string reframe(std::string f, std::optional<uint64_t> size) {
    const auto fhd = static_cast<uint8_t>(f[4]);
    const unsigned flag = fhd >> 6, did = fhd & 3u;
    const bool single = (fhd & 0x20) != 0;
    const size_t pos = size_t{5} + (single ? 0u : 1u) + (did == 0 ? 0u : did == 1 ? 1u : did == 2 ? 2u : 4u);
    const size_t len = flag == 0 ? (single ? 1 : 0) : flag == 1 ? 2 : flag == 2 ? 4 : 8;
    REQUIRE(len >= 4);
    if (size) {
        for (size_t i = 0; i < len; ++i) f[pos + i] = static_cast<char>((*size >> (8 * i)) & 0xff);
        return f;
    }
    f.erase(pos, len);
    f[4] = static_cast<char>(fhd & 0x1f);
    if (single) f.insert(size_t{5}, size_t{1}, static_cast<char>(7 << 3));  // 128 KiB window
    return f;
}

}  // namespace

TEST_CASE("zstd codec: edge frames are refused", "[transfer]") {
    if (!zstd_available()) return;
    auto dec = [](const std::string& x, size_t cap = size_t{1} << 20) { return zstd_decompress(x, cap, 1000000); };
    const std::string text(100000, 'a');
    const std::string z = zstd_compress(text).value();
    REQUIRE(dec(z).value() == text);
    CHECK_FALSE(dec(z + zstd_compress("b").value()).has_value());  // multi-frame
    CHECK_FALSE(dec(reframe(z, 400000)).has_value());               // header claims more
    CHECK_FALSE(dec(reframe(z, 1000)).has_value());                 // header claims less
    CHECK_FALSE(dec(reframe(z, 0)).has_value());
    CHECK(dec(reframe(z, std::nullopt)).error().message.find("content size") != std::string::npos);
    const std::string skippable("\x50\x2a\x4d\x18\x04\x00\x00\x00skip", 12);
    CHECK_FALSE(dec(skippable + z).has_value());
    CHECK_FALSE(dec(z.substr(0, z.size() / 2)).has_value());  // truncated
    CHECK(dec(z, 50000).error().message.find("over the cap") != std::string::npos);
    CHECK(zstd_decompress(z).error().message.find("ratio") != std::string::npos);
}

namespace {

std::string block_hash(uint64_t n) { return json::parse(slurp(samples() / std::to_string(n) / "block.json"))["result"]["hash"]; }

struct RangeClient {
    const Server& s;
    std::string id;
    std::string open(uint64_t first, uint64_t size, const std::string& elf_sha) {
        const json h = http(s.port, "GET", "/v1/health").j();
        const Reply r = http(s.port, "POST", "/v1/range",
                             json{{"chainId", 10200}, {"first", first}, {"size", size}, {"elfSha256", elf_sha},
                                  {"keysFingerprint", h["provers"][0]["keysFingerprint"]}, {"prover", "zisk"}}
                                 .dump());
        INFO(r.body);
        REQUIRE((r.status == 202 || r.status == 200));
        id = r.j()["rangeId"];
        return id;
    }
    Reply put(uint64_t n, uint64_t sample = 0, const std::string& hash = "") const {
        const uint64_t from = sample ? sample : n;
        return raw(s.port, "PUT /v1/range/" + id + "/block/" + std::to_string(n) + " HTTP/1.1\r\nHost: 127.0.0.1\r\n" +
                               "Content-Type: application/octet-stream\r\nX-Block-Hash: " + (hash.empty() ? block_hash(from) : hash) +
                               "\r\nContent-Length: " +
                               std::to_string(slurp(samples() / std::to_string(from) / "witness.mfbd").size()) + "\r\n\r\n" +
                               slurp(samples() / std::to_string(from) / "witness.mfbd"));
    }
    json status() const { return http(s.port, "GET", "/v1/range/" + id).j(); }
    json wait(const std::string& want, int tries = 1200) const {
        json j;
        for (int i = 0; i < tries; ++i) {
            j = status();
            if (j["state"] == want || j["state"] == "failed" || j["state"] == "dropped") break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        INFO(j.dump(2));
        REQUIRE(j["state"] == want);
        return j;
    }
};

std::vector<std::string> range_driver_args(const Fixture& fx, const fs::path& store, uint64_t a, uint64_t b, uint16_t port) {
    return {"--chain", "chiado", "--from", std::to_string(a), "--to", std::to_string(b), "--backend", "zisk", "--store", store.string(),
            "--witness-dir", samples().string(), "--guest-cmd", ROLLUP_FAKE_GUEST, "--allow-fake-guest", "--keys-json",
            (fx.dir / "keys.json").string(), "--zisk-host", ROLLUP_FAKE_ZISK, "--guest-elf", (fx.dir / "guest.elf").string(),
            "--prover-url", "http://127.0.0.1:" + std::to_string(port), "--prover-poll-ms", "50", "--range-job"};
}

std::vector<json> events_of(const fs::path& store) {
    std::vector<json> v;
    std::istringstream in(slurp(store / "events.jsonl"));
    for (std::string line; std::getline(in, line);)
        if (auto j = json::parse(line, nullptr, false); j.is_object()) v.push_back(j);
    return v;
}

// Worker start order of the range's jobs: L<i> blocks, F<lo>-<hi> folds.
std::string started_order(const json& st) {
    const uint64_t first = st["first"].get<uint64_t>();
    std::vector<std::pair<std::string, std::string>> v;
    for (const auto& b : st["blocks"])
        if (b.contains("startedAt") && b["startedAt"].is_string())
            v.emplace_back(b["startedAt"].get<std::string>(), "L" + std::to_string(b["block"].get<uint64_t>() - first));
    for (const auto& f : st["folds"])
        if (f.contains("startedAt") && f["startedAt"].is_string())
            v.emplace_back(f["startedAt"].get<std::string>(), "F" + std::to_string(f["anchor"].get<uint64_t>() + 1 - first) + "-" +
                                                                 std::to_string(f["terminal"].get<uint64_t>() - first));
    std::stable_sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    std::string s;
    for (const auto& [t, name] : v) s += (s.empty() ? "" : ",") + name;
    return s;
}

std::vector<json> range_events(const fs::path& store, const std::string& id, const std::string& kind = "") {
    std::vector<json> v;
    for (auto& e : events_of(store))
        if (e.value("rangeId", "") == id && (kind.empty() || e.value("kind", "") == kind || e.value("event", "") == kind)) v.push_back(e);
    return v;
}

int run_driver(const std::vector<std::string>& args, std::string* err_out = nullptr) {
    std::ostringstream o, e;
    const int rc = run_cli(args, o, e);
    if (err_out) *err_out = e.str();
    return rc;
}

// Prove sleeps while <dir>/slow exists; verify fails for <dir>/badverify's range name.
fs::path range_wrapper(const Fixture& fx) {
    return script(fx.dir, "zisk_range.sh",
                  "[ -f '" + (fx.dir / "slow").string() + "' ] && [ \"$1\" = prove ] && export Z6M_FAKE_ZISK_SLEEP_MS=1500\n"
                  "if [ \"$1\" = prove ] && mv '" + (fx.dir / "hold").string() + "' '" + (fx.dir / "held").string() + "' 2>/dev/null; then\n"
                  "  i=0; while [ -f '" + (fx.dir / "held").string() + "' ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done\n"
                  "fi\n"
                  "if [ \"$1\" = verify ] && [ -f '" + (fx.dir / "badverify").string() + "' ]; then\n"
                  "  bad=$(cat '" + (fx.dir / "badverify").string() + "')\n"
                  "  case \"$*\" in *verify-block-$bad.*) echo 'fake verify refused' >&2; exit 1;; esac\n"
                  "fi\nexec " + std::string(ROLLUP_FAKE_ZISK) + " \"$@\"");
}

}  // namespace

TEST_CASE("range plan: binary-counter fold order", "[range]") {
    const std::vector<std::pair<size_t, std::string>> want = {
        {1, ""},
        {2, "0-1"},
        {3, "0-1,0-2"},
        {7, "0-1,2-3,0-3,4-5,0-5,0-6"},
        {10, "0-1,2-3,0-3,4-5,6-7,4-7,0-7,8-9,0-9"},
        {16, "0-1,2-3,0-3,4-5,6-7,4-7,0-7,8-9,10-11,8-11,12-13,14-15,12-15,8-15,0-15"}};
    for (const auto& [size, order] : want) {
        const RangePlan p = range_fold_plan(size);
        INFO(size);
        CHECK(fold_order(p) == order);
        REQUIRE(p.nodes.size() == 2 * size - 1);
        CHECK(p.root == p.nodes.size() - 1);
        CHECK(p.nodes[p.root].lo == 0);
        CHECK(p.nodes[p.root].hi == size - 1);
        // The left input is always the earlier range.
        for (size_t k = size; k < p.nodes.size(); ++k) {
            const auto& n = p.nodes[k];
            CHECK(p.nodes[n.left].hi + 1 == p.nodes[n.right].lo);
            CHECK(n.lo == p.nodes[n.left].lo);
            CHECK(n.hi == p.nodes[n.right].hi);
            CHECK(n.left < k);
            CHECK(n.right < k);
        }
    }
    CHECK(range_fold_plan(0).nodes.empty());
}

TEST_CASE("range job: driver streams a 10-block range, folds interleave", "[prove_server][range]") {
    Fixture fx("range_e2e");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), fx.dir / "srv");
    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["rangeJobs"]["retain"] == 64);
    CHECK(h["rangeJobs"]["clientTtlS"] == 1800);
    const fs::path store = fx.dir / "store";
    std::string err;
    REQUIRE(run_driver(range_driver_args(fx, store, kA, kA + 9, s.port), &err) == 0);
    INFO(err);
    const fs::path rdir = store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 9));
    const std::string id = json::parse(slurp(rdir / "range_job.json"))["rangeId"];
    RangeClient rc{s, id};
    const json st = rc.status();
    CHECK(st["state"] == "done");
    CHECK(st["progress"]["blocksDone"] == 10);
    CHECK(st["progress"]["foldsDone"] == 9);
    CHECK(st["progress"]["verified"] == 19);
    for (const auto& b : st["blocks"]) CHECK(b["verify"] == "ok");
    // A ready fold runs before the next block proof.
    CHECK(started_order(st) == "L0,L1,F0-1,L2,L3,F2-3,F0-3,L4,L5,F4-5,L6,L7,F6-7,F4-7,F0-7,L8,L9,F8-9,F0-9");
    CHECK(st["wallMs"].is_number_unsigned());

    const json tree = json::parse(slurp(rdir / "tree.json"));
    CHECK(tree["order"] == "binary-counter");
    CHECK(tree["rangeId"] == id);
    REQUIRE(tree["folds"].size() == 9);
    CHECK(tree["folds"][2]["left"] == std::to_string(kA - 1) + "-" + std::to_string(kA + 1));
    CHECK(tree["folds"][2]["right"] == std::to_string(kA + 1) + "-" + std::to_string(kA + 3));

    const Reply result = http(s.port, "GET", "/v1/range/" + id + "/result");
    REQUIRE(result.status == 200);
    CHECK(result.j()["rangeId"] == id);
    const json calldata = json::parse(slurp(rdir / "calldata.json"));
    CHECK(result.j()["calldata"]["publicValues"] == calldata["publicValues"]);
    const Reply proof = http(s.port, "GET", "/v1/range/" + id + "/block/" + std::to_string(kA + 4) + "/proof");
    CHECK(proof.status == 200);
    CHECK(st["blocks"][4]["proofSha256"] == sha_hex(proof.body));
    CHECK(http(s.port, "GET", "/v1/range/" + id + "/block/" + std::to_string(kA + 10) + "/proof").status == 404);

    CHECK(range_events(store, id, "range").front()["result"] == "open");
    const json done = range_events(store, id, "range").back();
    CHECK(done["result"] == "done");
    CHECK(done["serverWallMs"].is_number_unsigned());
    CHECK(done["gpuMs"].get<uint64_t>() > 0);
    CHECK(range_events(store, id, "block").size() == 10);
    for (const auto& e : range_events(store, id, "block")) {
        CHECK(e["result"] == "done");
        CHECK(e.contains("proveMs"));
    }
    CHECK(range_events(store, id, "fold").size() == 9);
    const auto fetched = range_events(store, id, "proof_fetch");
    CHECK(fetched.size() == 10);
    for (const auto& e : fetched) {
        CHECK(e["result"] == "done");
        CHECK(e["localInspect"] == true);
    }
    CHECK(range_events(store, id, "wrap").back()["result"] == "done");

    // Same publics as the local fold order.
    const fs::path local_store = fx.dir / "local";
    std::vector<std::string> local = {"--chain", "chiado", "--from", std::to_string(kA), "--to", std::to_string(kA + 9),
                                      "--backend", "zisk", "--store", local_store.string(), "--witness-dir", samples().string(),
                                      "--guest-cmd", ROLLUP_FAKE_GUEST, "--allow-fake-guest", "--keys-json",
                                      (fx.dir / "keys.json").string(), "--zisk-cli", ROLLUP_FAKE_ZISK, "--zisk-dev-cli",
                                      ROLLUP_FAKE_ZISK, "--zisk-host", ROLLUP_FAKE_ZISK, "--guest-elf",
                                      (fx.dir / "guest.elf").string(), "--aggregation-toml", (fx.dir / "gnosis.toml").string()};
    REQUIRE(run_driver(local) == 0);
    const json lc = json::parse(slurp(local_store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 9)) / "calldata.json"));
    CHECK(lc["publicValues"] == calldata["publicValues"]);

    // Rerun: same range id, nothing proved again.
    fs::remove(rdir / "calldata.json");
    REQUIRE(run_driver(range_driver_args(fx, store, kA, kA + 9, s.port)) == 0);
    CHECK(json::parse(slurp(rdir / "range_job.json"))["rangeId"] == id);
    const json again = rc.status();
    for (size_t i = 0; i < 10; ++i) CHECK(again["blocks"][i]["startedAt"] == st["blocks"][i]["startedAt"]);
    const auto block_proofs = range_events(store, id, "block");
    REQUIRE(block_proofs.size() == 20);
    for (size_t i = 10; i < 20; ++i) CHECK(block_proofs[i]["result"] == "skipped");
    CHECK(fs::exists(rdir / "calldata.json"));
    CHECK(children_of(s.pid) == 0);
    CHECK(s.stop() == 128 + SIGTERM);
}

TEST_CASE("range job: API, idempotence and refusals", "[prove_server][range]") {
    Fixture fx("range_api");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), fx.dir / "srv");
    RangeClient rc{s, ""};
    const std::string id = rc.open(kA, 2, fx.elf_sha);
    CHECK(id.size() == 64);
    CHECK(RangeClient{s, ""}.open(kA, 2, fx.elf_sha) == id);
    CHECK(RangeClient{s, ""}.open(kA, 3, fx.elf_sha) != id);
    const json h = http(s.port, "GET", "/v1/health").j();
    auto post = [&](json b) { return http(s.port, "POST", "/v1/range", b.dump()); };
    const json ok = {{"chainId", 10200}, {"first", kA}, {"size", 2}, {"elfSha256", fx.elf_sha},
                     {"keysFingerprint", h["provers"][0]["keysFingerprint"]}, {"prover", "zisk"}};
    auto with = [&](const char* k, json v) {
        json b = ok;
        b[k] = v;
        return b;
    };
    CHECK(post(with("keysFingerprint", std::string(64, '0'))).status == 409);
    CHECK(post(with("size", 0)).status == 400);
    CHECK(post(with("size", 10001)).status == 400);
    CHECK(post(with("chainId", 1)).status == 400);
    CHECK(post(with("elfSha256", "0x" + std::string(64, '1'))).status == 400);
    CHECK(post(with("prover", "airbender")).status == 400);
    const json st = rc.status();
    CHECK(st["state"] == "open");
    CHECK(st["blocks"][0]["state"] == "missing");
    CHECK(st["folds"].size() == 1);
    CHECK(st["folds"][0]["state"] == "waiting");
    CHECK(st["wrap"]["state"] == "waiting");
    CHECK(st["clientTtlS"] == 1800);
    CHECK(http(s.port, "GET", "/v1/range/" + id + "/result").status == 409);
    CHECK(http(s.port, "GET", "/v1/range/" + std::string(64, 'a')).status == 404);
    CHECK(http(s.port, "GET", "/v1/range/" + id + "?wait=x&version=y").status == 400);
    CHECK(rc.put(kA + 2).status == 400);
    CHECK(rc.put(kA, 0, "0x1234").status == 400);
    const std::string mfbd = slurp(samples() / std::to_string(kA) / "witness.mfbd");
    const std::string hdr = "PUT /v1/range/" + id + "/block/" + std::to_string(kA) + " HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Block-Hash: " +
                            block_hash(kA) + "\r\n";
    CHECK(raw(s.port, hdr + "Content-Type: text/plain\r\nContent-Length: " + std::to_string(mfbd.size()) + "\r\n\r\n" + mfbd).status == 415);
    CHECK(raw(s.port, hdr + "Content-Type: application/octet-stream\r\n\r\n").status == 411);
    CHECK(raw(s.port, hdr + "Content-Type: application/octet-stream\r\nContent-Length: 20\r\n\r\nnot an mfbd body....").status == 400);
    const Reply a = rc.put(kA);
    REQUIRE((a.status == 202 || a.status == 200));
    CHECK(a.j()["replaced"] == false);
    const Reply a2 = rc.put(kA);
    CHECK(a2.j()["jobId"] == a.j()["jobId"]);
    CHECK(a2.j()["replaced"] == false);
    if (zstd_available()) {
        const std::string z = zstd_compress(slurp(samples() / std::to_string(kA + 1) / "witness.mfbd")).value();
        const Reply zr = raw(s.port, "PUT /v1/range/" + id + "/block/" + std::to_string(kA + 1) +
                                         " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/octet-stream\r\nContent-Encoding: zstd\r\n"
                                         "X-Block-Hash: " + block_hash(kA + 1) + "\r\nContent-Length: " + std::to_string(z.size()) + "\r\n\r\n" + z);
        INFO(zr.body);
        CHECK((zr.status == 202 || zr.status == 200));
    } else {
        CHECK((rc.put(kA + 1).status == 202));
    }
    // Long poll returns when the version changes.
    const json now = rc.status();
    const auto t0 = std::chrono::steady_clock::now();
    const json next = http(s.port, "GET", "/v1/range/" + id + "?wait=30&version=" + now["version"].get<std::string>()).j();
    CHECK(next["version"] != now["version"]);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(25));
    const json d = rc.wait("done");
    CHECK(d["wrap"]["state"] == "done");
    // The range reuses single-proof job ids.
    const std::string fold = s.post("/v1/fold", {{"a", d["blocks"][0]["jobId"]}, {"b", d["blocks"][1]["jobId"]}});
    CHECK(d["folds"][0]["jobId"] == fold);
    CHECK(d["wrap"]["jobId"] == s.post("/v1/wrap", {{"job", fold}}));
    const json single = http(s.port, "GET", "/v1/jobs/" + d["wrap"]["jobId"].get<std::string>() + "/result").j();
    const json ranged = http(s.port, "GET", "/v1/range/" + id + "/result").j();
    CHECK(single["calldata"] == ranged["calldata"]);
}

TEST_CASE("range job: a PUT that changes only the hash keeps its queued job", "[prove_server][range]") {
    Fixture fx("range_hash_only");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), fx.dir / "srv");
    RangeClient rc{s, ""};
    rc.open(kA, 4, fx.elf_sha);
    std::ofstream(fx.dir / "slow") << "1";
    REQUIRE(rc.put(kA).status == 202);
    s.wait_stage(rc.status()["blocks"][0]["jobId"], "prove");
    const Reply first = rc.put(kA + 1);
    REQUIRE(first.status == 202);
    const std::string job = first.j()["jobId"];
    const Reply again = rc.put(kA + 1, kA + 1, block_hash(kA + 9));
    REQUIRE(again.status == 202);
    CHECK(again.j()["jobId"] == job);
    CHECK(s.job(job)["state"] != "failed");
    fs::remove(fx.dir / "slow");
}

TEST_CASE("range job: a reorg PUT replaces the block proof and its folds", "[prove_server][range]") {
    Fixture fx("range_reorg");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), fx.dir / "srv");
    RangeClient rc{s, ""};
    const std::string id = rc.open(kA, 4, fx.elf_sha);
    // Mid-range: a fork body still queued is cancelled.
    std::ofstream(fx.dir / "slow") << "1";
    REQUIRE(rc.put(kA).status == 202);
    s.wait_stage(rc.status()["blocks"][0]["jobId"], "prove");
    const Reply fork = rc.put(kA + 3, kA + 9, block_hash(kA + 9));
    REQUIRE(fork.status == 202);
    const std::string fork_job = fork.j()["jobId"];
    const Reply good = rc.put(kA + 3);
    REQUIRE(good.status == 202);
    CHECK(good.j()["replaced"] == true);
    CHECK(good.j()["jobId"] != fork_job);
    const json cancelled = s.job(fork_job);
    CHECK(cancelled["state"] == "failed");
    CHECK(cancelled["error"].get<std::string>().find("superseded") != std::string::npos);
    CHECK(cancelled["startedAt"].is_null());
    fs::remove(fx.dir / "slow");
    REQUIRE(rc.put(kA + 1).status / 100 == 2);
    REQUIRE(rc.put(kA + 2).status / 100 == 2);
    const json done = rc.wait("done");
    CHECK(done["blocks"][3]["hash"] == block_hash(kA + 3));

    // A new hash after the result drops dependents.
    const Reply late = rc.put(kA + 3, kA + 9, block_hash(kA + 9));
    REQUIRE(late.status == 202);
    CHECK(late.j()["replaced"] == true);
    // Invalidation is synchronous with the PUT reply.
    const json open = rc.status();
    // A reset step may have no jobId yet.
    auto jid = [](const json& step) { return step.contains("jobId") ? step["jobId"] : json(); };
    CHECK(open["state"] != "done");
    CHECK(jid(open["folds"][0]) == jid(done["folds"][0]));  // 0-1 keeps
    CHECK(jid(open["folds"][1]) != jid(done["folds"][1]));
    CHECK(jid(open["folds"][2]) != jid(done["folds"][2]));
    CHECK(jid(open["wrap"]) != jid(done["wrap"]));
    CHECK(http(s.port, "GET", "/v1/range/" + id + "/result").status == 409);
    // The fork body fails the range before folding.
    const json failed = rc.wait("failed");
    CHECK(failed["error"].get<std::string>().find("block " + std::to_string(kA + 3)) != std::string::npos);
    CHECK(failed["folds"][1]["state"] == "waiting");
    // The canonical body again revives the range; content-addressed folds are reused.
    const Reply back = rc.put(kA + 3);
    REQUIRE(back.status / 100 == 2);
    CHECK(back.j()["replaced"] == true);
    const json again = rc.wait("done");
    for (size_t k = 0; k < 3; ++k) CHECK(again["folds"][k]["jobId"] == done["folds"][k]["jobId"]);
    CHECK(again["wrap"]["jobId"] == done["wrap"]["jobId"]);
    CHECK(again["wrap"]["startedAt"] == done["wrap"]["startedAt"]);
    CHECK(rc.put(kA + 3).j()["replaced"] == false);
}

TEST_CASE("range job: a reorg of block 0 after done survives a restart", "[prove_server][range]") {
    Fixture fx("range_reorg0");
    const fs::path jobs = fx.dir / "jobs";
    const std::string zisk = range_wrapper(fx).string();
    std::string id;
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv1");
        RangeClient rc{s, ""};
        id = rc.open(kA, 4, fx.elf_sha);
        for (uint64_t n = kA; n < kA + 4; ++n) REQUIRE(rc.put(n).status / 100 == 2);
        rc.wait("done");
        const Reply fork = rc.put(kA, kA + 9, block_hash(kA + 9));
        REQUIRE(fork.status == 202);
        CHECK(rc.status()["state"] != "done");
        const Reply fork1 = rc.put(kA + 1, kA + 9, block_hash(kA + 9));
        REQUIRE(fork1.status == 202);
        CHECK(rc.status()["state"] != "done");
        CHECK(s.stop() == 128 + SIGTERM);
    }
    Server s(fx.server_args(jobs, zisk), fx.dir / "srv2");
    RangeClient rc{s, id};
    CHECK(rc.status()["state"] != "done");
}

TEST_CASE("range job: the first block PUT of a second range finds no span yet", "[prove_server][range]") {
    Fixture fx("range_second");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), fx.dir / "srv");
    RangeClient r1{s, ""}, r2{s, ""};
    r1.open(kA, 2, fx.elf_sha);
    REQUIRE(r1.put(kA).status / 100 == 2);
    REQUIRE(r1.put(kA + 1).status / 100 == 2);
    r1.wait("done");
    r2.open(kA + 20, 3, fx.elf_sha);
    REQUIRE(r2.put(kA + 22).status / 100 == 2);
    REQUIRE(r2.put(kA + 20).status / 100 == 2);
    REQUIRE(r2.put(kA + 21).status / 100 == 2);
    r2.wait("done");
}

TEST_CASE("range job: resume after a client disconnect", "[prove_server][range]") {
    Fixture fx("range_resume");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), fx.dir / "srv");
    // An earlier client sent half the range, then went away.
    RangeClient rc{s, ""};
    const std::string id = rc.open(kA, 6, fx.elf_sha);
    for (uint64_t n = kA; n < kA + 3; ++n) REQUIRE(rc.put(n).status / 100 == 2);
    for (int i = 0; i < 400 && (rc.status()["progress"]["foldsDone"] != 1 || rc.status()["progress"]["blocksDone"] != 3); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    const json before = rc.status();
    REQUIRE(before["progress"]["blocksDone"] == 3);
    const fs::path store = fx.dir / "store";
    REQUIRE(run_driver(range_driver_args(fx, store, kA, kA + 5, s.port)) == 0);
    const fs::path rdir = store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 5));
    CHECK(json::parse(slurp(rdir / "range_job.json"))["rangeId"] == id);
    const json after = rc.status();
    CHECK(after["state"] == "done");
    for (size_t i = 0; i < 3; ++i) CHECK(after["blocks"][i]["startedAt"] == before["blocks"][i]["startedAt"]);
    CHECK(after["folds"][0]["startedAt"] == before["folds"][0]["startedAt"]);
    const auto block_proofs = range_events(store, id, "block");
    REQUIRE(block_proofs.size() == 6);
    for (size_t i = 0; i < 3; ++i) CHECK(block_proofs[i]["result"] == "skipped");
    for (size_t i = 3; i < 6; ++i) CHECK(block_proofs[i]["result"] == "done");
    CHECK(fs::exists(rdir / "calldata.json"));
}

TEST_CASE("range job: server restart mid-range keeps finished block proofs", "[prove_server][range]") {
    Fixture fx("range_restart");
    const fs::path jobs = fx.dir / "jobs";
    const std::string zisk = range_wrapper(fx).string();
    std::string id;
    json before;
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv1");
        RangeClient rc{s, ""};
        id = rc.open(kA, 3, fx.elf_sha);
        REQUIRE(rc.put(kA).status / 100 == 2);
        for (int i = 0; i < 400 && rc.status()["blocks"][0]["state"] != "done"; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        std::ofstream(fx.dir / "slow") << "1";
        REQUIRE(rc.put(kA + 1).status == 202);
        REQUIRE(rc.put(kA + 2).status == 202);
        s.wait_stage(rc.status()["blocks"][1]["jobId"], "prove");
        before = rc.status();
        CHECK(s.stop() == 128 + SIGTERM);
    }
    fs::remove(fx.dir / "slow");
    CHECK(fs::exists(jobs / "ranges" / id / "range.json"));
    Server s(fx.server_args(jobs, zisk), fx.dir / "srv2");
    RangeClient rc{s, id};
    const json after = rc.wait("done");
    CHECK(after["blocks"][0]["jobId"] == before["blocks"][0]["jobId"]);
    CHECK(after["blocks"][0]["startedAt"] == before["blocks"][0]["startedAt"]);
    CHECK(after["blocks"][1]["jobId"] == before["blocks"][1]["jobId"]);
    CHECK(after["blocks"][1]["startedAt"] != before["blocks"][1]["startedAt"]);
    CHECK(http(s.port, "GET", "/v1/range/" + id + "/result").status == 200);
}

TEST_CASE("range job: a silent client's range is dropped, then reopened", "[prove_server][range]") {
    Fixture fx("range_ttl");
    auto args = fx.server_args(fx.dir / "jobs", range_wrapper(fx).string());
    args.insert(args.end(), {"--range-client-ttl-s", "2"});
    Server s(args, fx.dir / "srv");
    RangeClient rc{s, ""};
    const std::string id = rc.open(kA, 3, fx.elf_sha);
    REQUIRE(rc.put(kA).status / 100 == 2);
    std::this_thread::sleep_for(std::chrono::milliseconds(4000));
    const json st = rc.status();
    CHECK(st["state"] == "dropped");
    CHECK(st["error"].get<std::string>().find("client silent") != std::string::npos);
    CHECK(rc.put(kA + 1).status == 409);
    CHECK(rc.open(kA, 3, fx.elf_sha) == id);
    CHECK(rc.status()["state"] == "open");
    REQUIRE(rc.put(kA + 1).status / 100 == 2);
    REQUIRE(rc.put(kA + 2).status / 100 == 2);
    rc.wait("done");
}

TEST_CASE("range job: retention keeps the newest finished ranges", "[prove_server][range]") {
    Fixture fx("range_retain");
    auto args = fx.server_args(fx.dir / "jobs", range_wrapper(fx).string());
    args.insert(args.end(), {"--range-retain", "1"});
    Server s(args, fx.dir / "srv");
    RangeClient r1{s, ""}, r2{s, ""};
    r1.open(kA, 1, fx.elf_sha);
    REQUIRE(r1.put(kA).status / 100 == 2);
    const json d1 = r1.wait("done");
    const std::string block1 = d1["blocks"][0]["jobId"];
    r2.open(kA + 5, 1, fx.elf_sha);
    REQUIRE(r2.put(kA + 5).status / 100 == 2);
    r2.wait("done");
    for (int i = 0; i < 100 && http(s.port, "GET", "/v1/range/" + r1.id).status != 404; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(http(s.port, "GET", "/v1/range/" + r1.id).status == 404);
    CHECK_FALSE(fs::exists(fx.dir / "jobs" / "ranges" / r1.id));
    CHECK_FALSE(fs::exists(fx.dir / "jobs" / block1));
    CHECK(http(s.port, "GET", "/v1/jobs/" + block1).status == 404);
    CHECK(r2.status()["state"] == "done");
    CHECK(http(s.port, "GET", "/v1/range/" + r2.id + "/result").status == 200);
}

TEST_CASE("range job: wrong range publics are refused before calldata", "[prove_server][range]") {
    Fixture fx("range_publics");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), fx.dir / "srv");
    const fs::path store = fx.dir / "store";
    REQUIRE(run_driver(range_driver_args(fx, store, kA, kA + 1, s.port)) == 0);
    const fs::path rdir = store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 1));
    const std::string id = json::parse(slurp(rdir / "range_job.json"))["rangeId"];
    const std::string wrap = RangeClient{s, id}.status()["wrap"]["jobId"];
    // Tamper the server's wrap manifest publics.
    size_t tampered = 0;
    for (const auto& f : fs::recursive_directory_iterator(fx.dir / "jobs" / wrap / "out")) {
        if (f.path().extension() != ".json") continue;
        json m = json::parse(slurp(f.path()), nullptr, false);
        if (!m.is_object() || !m.contains("publics")) continue;
        std::string p = m["publics"];
        p[10] = p[10] == '0' ? '1' : '0';
        m["publics"] = p;
        std::ofstream(f.path(), std::ios::trunc) << m.dump();
        ++tampered;
    }
    REQUIRE(tampered == 1);
    fs::remove(rdir / "calldata.json");
    for (const auto& f : fs::recursive_directory_iterator(store))
        if (f.path().filename().string().find("wrap") != std::string::npos && f.is_regular_file()) fs::remove(f.path());
    std::string err;
    CHECK(run_driver(range_driver_args(fx, store, kA, kA + 1, s.port), &err) == 1);
    INFO(err);
    CHECK(err.find("range proof publics differ") != std::string::npos);
    CHECK_FALSE(fs::exists(rdir / "calldata.json"));
    CHECK(range_events(store, id, "wrap").back()["result"] == "failed");
}

TEST_CASE("range job: a failed deferred verify stops the range", "[prove_server][range]") {
    Fixture fx("range_verify");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), fx.dir / "srv");
    std::ofstream(fx.dir / "badverify") << kA << "-" << kA + 1;
    const fs::path store = fx.dir / "store";
    std::string err;
    CHECK(run_driver(range_driver_args(fx, store, kA, kA + 3, s.port), &err) == 1);
    INFO(err);
    const fs::path rdir = store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 3));
    const std::string id = json::parse(slurp(rdir / "range_job.json"))["rangeId"];
    const json st = RangeClient{s, id}.status();
    CHECK(st["state"] == "failed");
    CHECK(st["error"].get<std::string>().find("verify of block " + std::to_string(kA + 1) + " failed") != std::string::npos);
    CHECK(st["blocks"][1]["verify"] == "failed");
    CHECK(st["blocks"][1]["state"] == "done");  // proving went on; only the check failed
    CHECK(http(s.port, "GET", "/v1/range/" + id + "/result").status == 409);
    CHECK(range_events(store, id, "verify").back()["result"] == "failed");
    CHECK(range_events(store, id, "range").back()["result"] == "failed");
    const std::string log = slurp(fx.dir / "srv" / "server.err");
    INFO(log);
    CHECK(log.find("z6m_prove_server: range " + id.substr(0, 16) + " zisk blocks=" + std::to_string(kA) + "-" + std::to_string(kA + 3) +
                   " failed cancelled_jobs=") != std::string::npos);
    CHECK(log.find(" error: verify of block " + std::to_string(kA + 1) + " failed") != std::string::npos);
    CHECK_FALSE(fs::exists(rdir / "calldata.json"));
    // Once verify passes, POST /v1/range retries the failed check.
    fs::remove(fx.dir / "badverify");
    REQUIRE(run_driver(range_driver_args(fx, store, kA, kA + 3, s.port)) == 0);
    CHECK(RangeClient{s, id}.status()["blocks"][1]["verify"] == "ok");
}

namespace {

// Fake nvidia-smi: <dir>/mem<N> holds card N's MiB in use, else 0.
std::vector<std::string> pool_args(const Fixture& fx, const fs::path& lock_dir, const std::string& gpus) {
    const fs::path mem = script(fx.dir, "mem.sh", "f='" + fx.dir.string() + "/mem'$1; if [ -f \"$f\" ]; then cat \"$f\"; else echo 0; fi");
    return {"--gpu-pool", lock_dir.string(), "--gpus", gpus, "--gpu-mem-cmd", mem.string() + " {gpu}", "--gpu-pool-poll-ms", "100"};
}

std::vector<std::string> with_args(std::vector<std::string> a, const std::vector<std::string>& extra) {
    a.insert(a.end(), extra.begin(), extra.end());
    return a;
}

bool overlap(const json& a, const json& b) {
    const std::string sa = a["startedAt"], ea = a["endedAt"], sb = b["startedAt"], eb = b["endedAt"];
    return std::max(sa, sb) < std::min(ea, eb);
}

}  // namespace

TEST_CASE("gpu pool: two cards prove in parallel, a busy card is skipped", "[prove_server][pool]") {
    Fixture fx("pool_two");
    const fs::path locks = fx.dir / "locks";
    CHECK(run_server_exit(with_args(fx.server_args(fx.dir / "jobs"), {"--gpu-pool", "rel/locks"})) == 2);
    CHECK(run_server_exit(with_args(fx.server_args(fx.dir / "jobs"), {"--gpu-pool", locks.string(), "--prover", "zisk:2"})) == 2);
    CHECK(run_server_exit(with_args(fx.server_args(fx.dir / "jobs"), {"--gpu-free-mib", "10"})) == 2);
    Server s(with_args(fx.server_args(fx.dir / "jobs", fx.wrapper().string()), pool_args(fx, locks, "0,1")), fx.dir / "srv");
    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["workers"] == 2);
    CHECK(h["gpuPool"]["lockDir"] == locks.string());
    CHECK(h["gpuPool"]["cards"].size() == 2);
    CHECK(h["provers"][0]["gpus"] == json::array({0, 1}));
    std::ofstream(fx.dir / "slow") << "1";
    const std::string la = s.post_block(kA, fx.elf_sha), lb = s.post_block(kA + 1, fx.elf_sha);
    const json ja = s.wait(la), jb = s.wait(lb);
    CHECK(overlap(ja, jb));
    CHECK(std::set<int>{ja["gpu"].get<int>(), jb["gpu"].get<int>()} == std::set<int>{0, 1});
    CHECK(ja["stageMs"].contains("gpuLock"));
    const std::string log = slurp(fx.dir / "jobs" / lb / "work" / "zisk" / ("prove_block-" + std::to_string(kA + 1) + ".log"));
    CHECK(log.find("cuda=" + std::to_string(jb["gpu"].get<int>()) + " ") != std::string::npos);
    // Card 0 busy without the lock: card 1 proves.
    fs::remove(fx.dir / "slow");
    std::ofstream(fx.dir / "mem0") << "41000";
    const std::string lc = s.post_block(kA + 2, fx.elf_sha);
    CHECK(s.wait(lc)["gpu"] == 1);
    const json after = http(s.port, "GET", "/v1/health").j();
    CHECK(after["gpuPool"]["cards"][0]["lastRefusal"] == "41000 MiB in use");
    CHECK(after["gpuPool"]["cards"][0]["locked"] == false);
    CHECK(s.stop() == 128 + SIGTERM);
}

TEST_CASE("gpu pool: two servers sharing a lock dir take turns on a card", "[prove_server][pool]") {
    Fixture fx("pool_shared");
    const fs::path locks = fx.dir / "locks";
    std::ofstream(fx.dir / "slow") << "1";
    Server a(with_args(fx.server_args(fx.dir / "jobs_a", fx.wrapper().string()), pool_args(fx, locks, "0")), fx.dir / "srv_a");
    Server b(with_args(fx.server_args(fx.dir / "jobs_b", fx.wrapper().string()), pool_args(fx, locks, "0")), fx.dir / "srv_b");
    const std::string ja = a.post_block(kA, fx.elf_sha);
    const std::string jb = b.post_block(kA, fx.elf_sha);
    const json ra = a.wait(ja), rb = b.wait(jb);
    CHECK_FALSE(overlap(ra, rb));
    const uint64_t waited = std::max(ra["stageMs"]["gpuLock"].get<uint64_t>(), rb["stageMs"]["gpuLock"].get<uint64_t>());
    CHECK(waited >= 1000);
    CHECK(ra["gpu"] == 0);
    CHECK(rb["gpu"] == 0);
    const json ha = http(a.port, "GET", "/v1/health").j(), hb = http(b.port, "GET", "/v1/health").j();
    CHECK(ha["gpuPool"]["cards"][0]["lockWaits"].get<uint64_t>() + hb["gpuPool"]["cards"][0]["lockWaits"].get<uint64_t>() >= 1);
    CHECK(ha["gpuPool"]["cards"][0]["locked"] == false);
}

TEST_CASE("gpu pool: a resident prover keeps its card until it exits idle", "[prove_server][pool][resident]") {
    Fixture fx("pool_resident");
    const fs::path locks = fx.dir / "locks";
    Server a(with_args(fx.server_args(fx.dir / "jobs_a"),
                       with_args(pool_args(fx, locks, "0"), {"--zisk-resident", ROLLUP_FAKE_ZISK, "--zisk-resident-idle-s", "3"})),
             fx.dir / "srv_a");
    Server b(with_args(fx.server_args(fx.dir / "jobs_b"), pool_args(fx, locks, "0")), fx.dir / "srv_b");
    const std::string ja = a.post_block(kA, fx.elf_sha);
    const json ra = a.wait(ja);
    CHECK(ra["resident"] == true);
    // The card returns just after done.
    json held = http(a.port, "GET", "/v1/health").j();
    for (int i = 0; i < 40 && held["gpuPool"]["cards"][0]["busy"] != false; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        held = http(a.port, "GET", "/v1/health").j();
    }
    CHECK(held["gpuPool"]["cards"][0]["locked"] == true);
    CHECK(held["gpuPool"]["cards"][0]["busy"] == false);
    const pid_t rp = held["provers"][0]["residentPid"].get<pid_t>();
    // B waits for A's resident to exit on idle.
    const std::string jb = b.post_block(kA, fx.elf_sha);
    const json rb = b.wait(jb);
    CHECK(rb["stageMs"]["gpuLock"].get<uint64_t>() >= 1000);
    CHECK_FALSE(alive(rp));
    CHECK(http(a.port, "GET", "/v1/health").j()["gpuPool"]["cards"][0]["locked"] == false);
    CHECK(a.stop() == 128 + SIGTERM);
}

TEST_CASE("range job: the pre-executor yields to a worker waiting to prove", "[prove_server][range]") {
    Fixture fx("range_preexec_yield");
    auto args = fx.server_args(fx.dir / "jobs", range_wrapper(fx).string());
    const fs::path guest = script(fx.dir, "slow_guest.sh", "sleep 0.5\nexec " + std::string(ROLLUP_FAKE_GUEST) + " \"$@\"");
    *(std::find(args.begin(), args.end(), "--guest-cmd") + 1) = guest.string();
    Server s(args, fx.dir / "srv");
    RangeClient rc{s, ""};
    rc.open(kA, 8, fx.elf_sha);
    for (uint64_t n = kA; n < kA + 8; ++n) REQUIRE(rc.put(n).status / 100 == 2);
    const json st = rc.wait("done");
    // Without the yield: the whole backlog.
    for (const auto& b : st["blocks"]) CHECK(b["stageMs"]["executeWait"].get<uint64_t>() < 1500);
}

TEST_CASE("range job: two cards, block proofs finish out of order, folds stay adjacent", "[prove_server][range][pool]") {
    Fixture fx("range_pool");
    const fs::path locks = fx.dir / "locks";
    Server s(with_args(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), pool_args(fx, locks, "0,1")), fx.dir / "srv");
    RangeClient rc{s, ""};
    const std::string id = rc.open(kA, 4, fx.elf_sha);
    // Block 0 proves after block 1.
    std::ofstream(fx.dir / "hold") << "1";
    REQUIRE(rc.put(kA).status == 202);
    s.wait_stage(rc.status()["blocks"][0]["jobId"], "prove");
    for (int i = 0; i < 400 && !fs::exists(fx.dir / "held"); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    for (uint64_t n = kA + 1; n < kA + 4; ++n) REQUIRE(rc.put(n).status / 100 == 2);
    for (int i = 0; i < 1200 && rc.status()["blocks"][1]["state"] != "done"; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    CHECK(fs::exists(fx.dir / "held"));
    fs::remove(fx.dir / "held");
    const json st = rc.wait("done");
    // Block 1 ended before block 0.
    CHECK(st["blocks"][1]["endedAt"].get<std::string>() < st["blocks"][0]["endedAt"].get<std::string>());
    std::set<int> cards;
    for (const auto& b : st["blocks"]) cards.insert(b["gpu"].get<int>());
    CHECK(cards == std::set<int>{0, 1});
    const std::string a0 = std::to_string(kA - 1);
    CHECK(st["folds"][0]["left"] == a0 + "-" + std::to_string(kA));
    CHECK(st["folds"][0]["right"] == std::to_string(kA) + "-" + std::to_string(kA + 1));
    CHECK(st["folds"][1]["left"] == std::to_string(kA + 1) + "-" + std::to_string(kA + 2));
    CHECK(st["folds"][2]["left"] == a0 + "-" + std::to_string(kA + 1));
    CHECK(st["folds"][2]["right"] == std::to_string(kA + 1) + "-" + std::to_string(kA + 3));
    for (const auto& f : st["folds"]) CHECK(f["gpu"].is_number_integer());
    // Folds 2-3 may run before 0-1; both precede 0-3.
    CHECK(st["folds"][2]["startedAt"].get<std::string>() > st["folds"][0]["endedAt"].get<std::string>());
    CHECK(st["folds"][2]["startedAt"].get<std::string>() > st["folds"][1]["endedAt"].get<std::string>());
    // Same range publics as the one-card order.
    const json r = http(s.port, "GET", "/v1/range/" + id + "/result").j();
    const fs::path store = fx.dir / "local";
    std::vector<std::string> local = {"--chain", "chiado", "--from", std::to_string(kA), "--to", std::to_string(kA + 3),
                                      "--backend", "zisk", "--store", store.string(), "--witness-dir", samples().string(),
                                      "--guest-cmd", ROLLUP_FAKE_GUEST, "--allow-fake-guest", "--keys-json",
                                      (fx.dir / "keys.json").string(), "--zisk-cli", ROLLUP_FAKE_ZISK, "--zisk-dev-cli",
                                      ROLLUP_FAKE_ZISK, "--zisk-host", ROLLUP_FAKE_ZISK, "--guest-elf",
                                      (fx.dir / "guest.elf").string(), "--aggregation-toml", (fx.dir / "gnosis.toml").string()};
    REQUIRE(run_driver(local) == 0);
    const json lc = json::parse(slurp(store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 3)) / "calldata.json"));
    CHECK(r["calldata"]["publicValues"] == lc["publicValues"]);
}

TEST_CASE("prove server: the allow-list ELF is staged where cargo-zisk aggregate reads it", "[prove_server][stage]") {
    if (!is_executable_command("cargo")) SKIP("cargo is not on PATH");
    Fixture fx("stage_elf");
    const fs::path ws = fx.dir / "ws";
    fs::create_directories(ws / "aggregations");
    fs::create_directories(ws / "guest_stub");
    std::ofstream(ws / "Cargo.toml") << "[workspace]\n[package]\nname = \"ws\"\nversion = \"0.0.0\"\nedition = \"2021\"\n"
                                        "[[bin]]\nname = \"z6m_rollup_guest\"\npath = \"guest_stub/main.rs\"\n";
    std::ofstream(ws / "guest_stub" / "main.rs") << "fn main() {}\n";
    std::ofstream(ws / "aggregations" / "gnosis.toml") << "programs = [\"z6m_rollup_guest\"]\nn-publics-agg = 64\n";
    const fs::path target = fx.dir / "target";
    const fs::path staged = target / "elf" / "riscv64ima-zisk-zkvm-elf" / "release" / "z6m_rollup_guest";
    const char* old = std::getenv("CARGO_TARGET_DIR");
    const std::string saved = old ? old : "";
    setenv("CARGO_TARGET_DIR", target.c_str(), 1);
    auto args = fx.server_args(fx.dir / "jobs");
    *(std::find(args.begin(), args.end(), "--aggregation-toml") + 1) = (ws / "aggregations" / "gnosis.toml").string();
    {
        // The fake tool stages nothing unless asked.
        Server s(args, fx.dir / "srv0");
        CHECK(http(s.port, "GET", "/v1/health").j()["allowListElf"].is_null());
        CHECK_FALSE(fs::exists(staged));
    }
    const auto on = with_args(args, {"--stage-guest-elf", "on"});
    {
        Server s(on, fx.dir / "srv1");
        const json a = http(s.port, "GET", "/v1/health").j()["allowListElf"];
        CHECK(a["program"] == "z6m_rollup_guest");
        CHECK(a["staged"] == true);
        CHECK(a["path"] == staged.string());
        CHECK(slurp(staged) == "fake guest elf");
    }
    {
        Server s(on, fx.dir / "srv2");
        CHECK(http(s.port, "GET", "/v1/health").j()["allowListElf"]["staged"] == false);
    }
    std::ofstream(staged, std::ios::trunc) << "another program";
    const auto [rc, text] = run_server_out(on, fx.dir / "differs.out");
    CHECK(rc == 2);
    CHECK(text.find("differs from --guest-elf") != std::string::npos);
    CHECK(text.find("stage_guest_elf.sh") != std::string::npos);
    CHECK(slurp(staged) == "another program");
    // A TOML outside <workspace>/aggregations/ is refused with the layout.
    auto loose = on;
    *(std::find(loose.begin(), loose.end(), "--aggregation-toml") + 1) = (fx.dir / "gnosis.toml").string();
    std::ofstream(fx.dir / "gnosis.toml", std::ios::trunc) << "programs = [\"z6m_rollup_guest\"]\n";
    const auto [rc2, text2] = run_server_out(loose, fx.dir / "loose.out");
    CHECK(rc2 == 2);
    CHECK(text2.find("<guest workspace>/aggregations/") != std::string::npos);
    CHECK(run_server_exit(with_args(args, {"--stage-guest-elf", "always"})) == 2);
    if (old) setenv("CARGO_TARGET_DIR", saved.c_str(), 1);
    else unsetenv("CARGO_TARGET_DIR");
}

TEST_CASE("range job: a missing witness stops the driver run", "[prove_server][range]") {
    Fixture fx("range_gap");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string()), fx.dir / "srv");
    const fs::path wit = fx.dir / "witness";
    fs::create_directories(wit);
    for (uint64_t n : {kA, kA + 1}) fs::create_directory_symlink(samples() / std::to_string(n), wit / std::to_string(n));
    auto args = range_driver_args(fx, fx.dir / "store", kA, kA + 2, s.port);
    *(std::find(args.begin(), args.end(), "--witness-dir") + 1) = wit.string();
    std::string err;
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(run_driver(args, &err) == 1);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(60));
    CHECK(err.find("block " + std::to_string(kA + 2) + " stops the range (witness)") != std::string::npos);
    const auto ev = events_of(fx.dir / "store");
    CHECK(std::any_of(ev.begin(), ev.end(), [](const json& e) { return e.value("kind", "") == "range" && e.value("result", "") == "failed"; }));
}

TEST_CASE("gpu pool: a warm card is taken only by the prover that holds it", "[prove_server][pool]") {
    GpuPool pool(GpuPoolOptions{.gpus = {0}});
    pool.hold(0, "zisk");
    const auto t0 = std::chrono::steady_clock::now();
    const auto give_up = [&] { return std::chrono::steady_clock::now() - t0 > std::chrono::milliseconds(700); };
    const auto other = pool.take(give_up, "airbender");
    REQUIRE(!other);
    CHECK(other.error().message == "interrupted");
    const auto same = pool.take([] { return false; }, "zisk");
    REQUIRE(same);
    CHECK(same->gpu == 0);
    CHECK(pool.stats()["cards"][0]["heldBy"] == "zisk");
    pool.give_back(0);
    pool.unhold(0);
    CHECK(pool.stats()["cards"][0]["heldBy"].is_null());
    const auto after = pool.take([] { return false; }, "airbender");
    REQUIRE(after);
    CHECK(pool.stats()["cards"][0]["heldBy"] == "airbender");
}

namespace {

const std::vector<std::string> kBatchFlags = {"--max-blocks-per-proof", "10"};

std::string chain_of(const std::vector<uint64_t>& blocks) {
    std::vector<std::string> files;
    for (const uint64_t n : blocks) files.push_back(slurp(samples() / std::to_string(n) / "witness.mfbd"));
    return frame_mfbd_chain(files).value();
}

Reply post_span(const Server& s, const std::string& elf, uint64_t first, uint64_t last, const std::string& body, const std::string& extra = "") {
    return http(s.port, "POST",
                "/v1/block?chainId=10200&block=" + std::to_string(last) + "&first=" + std::to_string(first) + "&elfSha256=" + elf + extra, body,
                "application/octet-stream");
}

// Waits until the range wrapper holds its first prove, so later blocks queue behind it.
void wait_held(const Fixture& fx) {
    for (int i = 0; i < 400 && !fs::exists(fx.dir / "held"); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(25));
    REQUIRE(fs::exists(fx.dir / "held"));
}

std::vector<std::pair<uint64_t, uint64_t>> proof_spans(const json& st) {
    std::vector<std::pair<uint64_t, uint64_t>> v;
    for (const auto& p : st["proofs"]) v.emplace_back(p["first"].get<uint64_t>(), p["last"].get<uint64_t>());
    return v;
}

using Spans = std::vector<std::pair<uint64_t, uint64_t>>;

// Opens a range, proves its first block alone behind the hold, queues the rest, releases the card.
json held_range(const Fixture& fx, RangeClient& rc, uint64_t size, const std::function<void()>& before_release = {}) {
    std::ofstream(fx.dir / "hold") << "x";
    rc.open(kA, size, fx.elf_sha);
    REQUIRE((rc.put(kA).status == 202));
    wait_held(fx);
    for (uint64_t i = 1; i < size; ++i) REQUIRE((rc.put(kA + i).status == 202));
    if (before_release) before_release();
    fs::remove(fx.dir / "held");
    return rc.wait("done");
}

}  // namespace

TEST_CASE("range plan: spans of several blocks and prefix plans", "[range]") {
    CHECK(fold_order(range_fold_plan(std::vector<RangeSpan>{{0, 3}, {4, 4}, {5, 9}})) == "0-4,0-9");
    CHECK(fold_order(range_fold_plan(std::vector<RangeSpan>{{0, 4}, {5, 9}})) == "0-9");
    CHECK(fold_order(range_fold_plan(std::vector<RangeSpan>{{0, 0}, {1, 9}})) == "0-9");
    CHECK(fold_order(range_fold_plan(std::vector<RangeSpan>{{0, 1}, {2, 3}, {4, 5}, {6, 9}})) == "0-3,4-9,0-9");
    const RangePlan one = range_fold_plan(std::vector<RangeSpan>{{0, 9}});
    CHECK(one.nodes.size() == 1);
    CHECK(one.root == 0);
    CHECK(one.nodes[0].lo == 0);
    CHECK(one.nodes[0].hi == 9);
    const RangePlan prefix = range_fold_plan(std::vector<RangeSpan>{{0, 0}, {1, 1}, {2, 2}}, false);
    CHECK(fold_order(prefix) == "0-1");
    CHECK(prefix.root == RangePlanNode::kNone);
    CHECK(range_fold_plan(std::vector<RangeSpan>{}, false).nodes.empty());
    CHECK(range_fold_plan(std::vector<RangeSpan>{}, false).root == RangePlanNode::kNone);
    CHECK(range_fold_plan(std::vector<RangeSpan>{}, true).root == RangePlanNode::kNone);
    for (const auto& sp : {std::vector<RangeSpan>{{0, 2}, {3, 3}, {4, 8}, {9, 9}}, std::vector<RangeSpan>{{0, 0}, {1, 4}, {5, 5}}}) {
        const RangePlan p = range_fold_plan(sp);
        CHECK(p.nodes.size() == 2 * sp.size() - 1);
        CHECK(p.nodes[p.root].lo == sp.front().lo);
        CHECK(p.nodes[p.root].hi == sp.back().hi);
        for (size_t k = p.size; k < p.nodes.size(); ++k) CHECK(p.nodes[p.nodes[k].left].hi + 1 == p.nodes[p.nodes[k].right].lo);
    }
}

TEST_CASE("block proof endpoint: spans of several blocks", "[prove_server][batch]") {
    Fixture fx("span_api");
    Server s(fx.server_args(fx.dir / "jobs", ROLLUP_FAKE_ZISK, {"--max-blocks-per-proof", "3"}), fx.dir / "srv");
    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["rangeJobs"]["maxBlocksPerProof"] == 3);
    CHECK(h["rangeJobs"]["batching"] == "adaptive");

    // K = 1 keeps its request shape and job id (no first parameter in the id).
    const std::string one = s.post_block(kA, fx.elf_sha);
    const json oj = s.wait(one);
    CHECK(oj["blocks"] == 1);
    CHECK(oj["firstBlock"] == kA);
    CHECK(oj["lastBlock"] == kA);
    const Reply same = post_span(s, fx.elf_sha, kA, kA, slurp(samples() / std::to_string(kA) / "witness.mfbd"));
    CHECK(same.j()["jobId"] == one);

    // K = 3 through the same endpoint.
    const Reply good = post_span(s, fx.elf_sha, kA, kA + 2, chain_of({kA, kA + 1, kA + 2}));
    INFO(good.body);
    REQUIRE(good.status == 202);
    const json gj = s.wait(good.j()["jobId"]);
    CHECK(gj["firstBlock"] == kA);
    CHECK(gj["lastBlock"] == kA + 2);
    CHECK(gj["blocks"] == 3);
    CHECK(gj["from"] == kA - 1);
    CHECK(gj["to"] == kA + 2);
    const json pub = http(s.port, "GET", "/v1/jobs/" + good.j()["jobId"].get<std::string>() + "/result").j();
    const auto dec = decode(*from_hex(pub["publics"].get<std::string>()), 10200);
    REQUIRE(dec);
    CHECK(dec->anchor.number == kA - 1);
    CHECK(dec->terminal.number == kA + 2);

    // Refusals.
    const std::string body2 = chain_of({kA, kA + 1});
    const Reply over = post_span(s, fx.elf_sha, kA, kA + 3, chain_of({kA, kA + 1, kA + 2, kA + 3}));
    CHECK(over.status == 400);
    CHECK(over.body.find("over --max-blocks-per-proof 3") != std::string::npos);
    CHECK(post_span(s, fx.elf_sha, kA + 2, kA, body2).status == 400);
    CHECK(post_span(s, fx.elf_sha, 0, kA, body2).status == 400);
    const Reply count = post_span(s, fx.elf_sha, kA, kA + 1, slurp(samples() / std::to_string(kA) / "witness.mfbd"));
    CHECK(count.status == 400);
    CHECK(count.body.find("holds 1 bundles") != std::string::npos);
    const Reply wide = post_span(s, fx.elf_sha, kA, kA + 2, body2);
    CHECK(wide.status == 400);
    CHECK(wide.body.find("holds 2 bundles") != std::string::npos);
    CHECK(post_span(s, fx.elf_sha, kA, kA + 1, body2, "&prover=airbender").status == 400);

    // The right number of bundles for blocks that do not chain: the executor refuses them.
    const Reply gap = post_span(s, fx.elf_sha, kA, kA + 1, chain_of({kA, kA + 2}));
    REQUIRE(gap.status == 202);
    CHECK(s.wait(gap.j()["jobId"], "failed")["error"].get<std::string>().find("guest executor") != std::string::npos);
    const Reply swapped = post_span(s, fx.elf_sha, kA, kA + 1, chain_of({kA + 1, kA}));
    REQUIRE(swapped.status == 202);
    CHECK(s.wait(swapped.j()["jobId"], "failed")["error"].get<std::string>().find("guest executor") != std::string::npos);

    // Chained blocks labelled with another span: the stream check names both spans.
    const Reply moved = post_span(s, fx.elf_sha, kA + 1, kA + 2, body2);
    REQUIRE(moved.status == 202);
    const std::string err = s.wait(moved.j()["jobId"], "failed")["error"];
    CHECK(err == "block stream describes blocks " + std::to_string(kA) + ".." + std::to_string(kA + 1) + ", not " + std::to_string(kA + 1) +
                     ".." + std::to_string(kA + 2));

    // Multi-block proofs fold, and the fold wraps.
    const Reply a = post_span(s, fx.elf_sha, kA, kA + 1, body2);
    const Reply b = post_span(s, fx.elf_sha, kA + 2, kA + 4 > kA + 2 ? kA + 3 : kA + 2, chain_of({kA + 2, kA + 3}));
    REQUIRE(a.status == 202);
    REQUIRE(b.status == 202);
    s.wait(a.j()["jobId"]);
    s.wait(b.j()["jobId"]);
    const std::string fold = s.post("/v1/fold", {{"a", a.j()["jobId"]}, {"b", b.j()["jobId"]}});
    s.wait(fold);
    const json fres = http(s.port, "GET", "/v1/jobs/" + fold + "/result").j();
    const auto fd = decode(*from_hex(fres["publics"].get<std::string>()), 10200);
    REQUIRE(fd);
    CHECK(fd->anchor.number == kA - 1);
    CHECK(fd->terminal.number == kA + 3);
    const std::string wrap = s.post("/v1/wrap", {{"job", fold}});
    s.wait(wrap);
    CHECK(s.verify(a.j()["jobId"])["ok"] == true);
    CHECK(s.verify(fold)["ok"] == true);
    // A fold of the wrong order is refused.
    const Reply bad = http(s.port, "POST", "/v1/fold", json{{"a", b.j()["jobId"]}, {"b", a.j()["jobId"]}}.dump());
    CHECK(bad.status == 400);
    CHECK(bad.body.find("not adjacent") != std::string::npos);
}

TEST_CASE("range job: pending blocks prove together, folds chain the proofs", "[prove_server][range][batch]") {
    Fixture fx("batch_adaptive");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string(), kBatchFlags), fx.dir / "srv");
    RangeClient rc{s, ""};
    const json st = held_range(fx, rc, 10);
    CHECK(proof_spans(st) == Spans{{kA, kA}, {kA + 1, kA + 9}});
    CHECK(st["batching"]["mode"] == "adaptive");
    CHECK(st["progress"]["blocksDone"] == 10);
    CHECK(st["progress"]["proofsDone"] == 2);
    CHECK(st["progress"]["foldsTotal"] == 1);
    CHECK(st["progress"]["foldsDone"] == 1);
    CHECK(st["progress"]["verified"] == 3);
    REQUIRE(st["folds"].size() == 1);
    CHECK(st["folds"][0]["anchor"] == kA - 1);
    CHECK(st["folds"][0]["terminal"] == kA + 9);
    CHECK(st["folds"][0]["left"] == std::to_string(kA - 1) + "-" + std::to_string(kA));
    CHECK(st["folds"][0]["right"] == std::to_string(kA) + "-" + std::to_string(kA + 9));
    for (size_t i = 1; i < 10; ++i) {
        const json& b = st["blocks"][i];
        CHECK(b["proofBlocks"] == 9);
        CHECK(b["proofFirst"] == kA + 1);
        CHECK(b["proofLast"] == kA + 9);
        CHECK(b["jobId"] == st["blocks"][1]["jobId"]);
        CHECK(b["verify"] == "ok");
    }
    CHECK(st["blocks"][0]["proofBlocks"] == 1);
    const std::string batch = st["blocks"][1]["jobId"];
    const json bj = http(s.port, "GET", "/v1/jobs/" + batch).j();
    CHECK(bj["members"].size() == 9);
    CHECK(bj["firstBlock"] == kA + 1);
    CHECK(bj["lastBlock"] == kA + 9);
    CHECK(bj["blocks"] == 9);
    const json member = http(s.port, "GET", "/v1/jobs/" + bj["members"][3].get<std::string>()).j();
    CHECK(member["state"] == "merged");
    CHECK(member["mergedInto"] == batch);
    // Any block of a batch serves the batch proof.
    const Reply p3 = http(s.port, "GET", "/v1/range/" + rc.id + "/block/" + std::to_string(kA + 3) + "/proof");
    const Reply p9 = http(s.port, "GET", "/v1/range/" + rc.id + "/block/" + std::to_string(kA + 9) + "/proof");
    CHECK(p3.status == 200);
    CHECK(p3.body == p9.body);
    CHECK(st["blocks"][3]["proofSha256"] == sha_hex(p3.body));
    // The same blocks sent again are the same proofs.
    const Reply again = rc.put(kA + 4);
    CHECK(again.j()["jobId"] == batch);
    CHECK(again.j()["state"] == "done");
    CHECK(again.j()["replaced"] == false);

    const json result = http(s.port, "GET", "/v1/range/" + rc.id + "/result").j();
    const auto dec = decode(*from_hex(result["publics"].get<std::string>()), 10200);
    REQUIRE(dec);
    CHECK(dec->anchor.number == kA - 1);
    CHECK(dec->terminal.number == kA + 9);
    CHECK(result["isAggregate"] == true);
    CHECK(children_of(s.pid) == 0);
}

TEST_CASE("range job: the cap and the range boundary limit a batch", "[prove_server][range][batch]") {
    Fixture fx("batch_cap");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string(), {"--max-blocks-per-proof", "4"}), fx.dir / "srv");
    RangeClient rc{s, ""};
    const json st = held_range(fx, rc, 10);
    CHECK(proof_spans(st) == Spans{{kA, kA}, {kA + 1, kA + 4}, {kA + 5, kA + 8}, {kA + 9, kA + 9}});
    CHECK(st["progress"]["foldsTotal"] == 3);
    CHECK(st["folds"].size() == 3);
    // Binary counter over the four proofs.
    CHECK(st["folds"][0]["terminal"] == kA + 4);
    CHECK(st["folds"][1]["terminal"] == kA + 9);
    CHECK(st["folds"][2]["terminal"] == kA + 9);
    CHECK(st["state"] == "done");

    // Two open ranges never mix their blocks.
    Fixture fx2("batch_boundary");
    Server s2(fx2.server_args(fx2.dir / "jobs", range_wrapper(fx2).string(), kBatchFlags), fx2.dir / "srv");
    std::ofstream(fx2.dir / "hold") << "x";
    RangeClient r1{s2, ""}, r2{s2, ""};
    r1.open(kA, 3, fx2.elf_sha);
    r2.open(kA + 3, 3, fx2.elf_sha);
    REQUIRE(r1.put(kA).status == 202);
    wait_held(fx2);
    for (uint64_t i = 1; i < 3; ++i) REQUIRE(r1.put(kA + i).status == 202);
    for (uint64_t i = 3; i < 6; ++i) REQUIRE(r2.put(kA + i).status == 202);
    fs::remove(fx2.dir / "held");
    const json a = r1.wait("done"), b = r2.wait("done");
    CHECK(proof_spans(a) == Spans{{kA, kA}, {kA + 1, kA + 2}});
    CHECK(proof_spans(b) == Spans{{kA + 3, kA + 5}});
    CHECK(b["folds"].size() == 0);
}

TEST_CASE("range job: a step budget ends a batch", "[prove_server][range][batch]") {
    Fixture fx("batch_steps");
    const fs::path guest = script(fx.dir, "block_steps.sh", "echo 'z6m_zisk_guest: steps 100' >&2\nexec '" + std::string(ROLLUP_FAKE_GUEST) + "' \"$@\"");
    std::vector<std::string> args = fx.server_args(fx.dir / "jobs", range_wrapper(fx).string(), {"--max-blocks-per-proof", "10", "--range-batch-steps", "250"});
    for (size_t i = 0; i + 1 < args.size(); ++i)
        if (args[i] == "--guest-cmd") args[i + 1] = guest.string();
    Server s(args, fx.dir / "srv");
    CHECK(http(s.port, "GET", "/v1/health").j()["rangeJobs"]["batchSteps"] == 250);
    RangeClient rc{s, ""};
    const json st = held_range(fx, rc, 10, [&] {
        for (int i = 0; i < 400; ++i) {
            bool known = true;
            const json now = rc.status();
            for (size_t k = 1; k < 10; ++k) known = known && now["blocks"][k]["steps"].is_number_unsigned();
            if (known) return;
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    });
    CHECK(proof_spans(st) == Spans{{kA, kA}, {kA + 1, kA + 2}, {kA + 3, kA + 4}, {kA + 5, kA + 6}, {kA + 7, kA + 8}, {kA + 9, kA + 9}});
    for (const auto& p : st["proofs"]) CHECK(p["steps"].is_number_unsigned());
}

TEST_CASE("range job: fixed batching waits for the whole range and proves it once", "[prove_server][range][batch]") {
    Fixture fx("batch_fixed");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string(), {"--max-blocks-per-proof", "10", "--range-batching", "fixed"}),
             fx.dir / "srv");
    CHECK(http(s.port, "GET", "/v1/health").j()["rangeJobs"]["batching"] == "fixed");
    RangeClient rc{s, ""};
    rc.open(kA, 10, fx.elf_sha);
    for (uint64_t i = 0; i < 9; ++i) REQUIRE(rc.put(kA + i).status == 202);
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    json st = rc.status();
    for (const auto& b : st["blocks"]) CHECK((b["state"] == "queued" || b["state"] == "missing"));
    CHECK(st["proofs"].size() == 9);
    REQUIRE(rc.put(kA + 9).status == 202);
    st = rc.wait("done");
    CHECK(proof_spans(st) == Spans{{kA, kA + 9}});
    CHECK(st["folds"].size() == 0);
    CHECK(st["progress"]["foldsTotal"] == 0);
    CHECK(st["progress"]["proofsDone"] == 1);
    CHECK(st["wrap"]["state"] == "done");
    CHECK(st["blocks"][0]["proofBlocks"] == 10);
    const json result = http(s.port, "GET", "/v1/range/" + rc.id + "/result").j();
    const auto dec = decode(*from_hex(result["publics"].get<std::string>()), 10200);
    REQUIRE(dec);
    CHECK(dec->anchor.number == kA - 1);
    CHECK(dec->terminal.number == kA + 9);
    CHECK(result["isAggregate"] == false);
    CHECK(s.verify(st["wrap"]["jobId"])["ok"] == true);
}

TEST_CASE("range job: a batch minimum holds blocks until enough are queued", "[prove_server][range][batch]") {
    Fixture fx("batch_min");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string(), {"--max-blocks-per-proof", "10", "--range-batch-min", "5"}),
             fx.dir / "srv");
    CHECK(http(s.port, "GET", "/v1/health").j()["rangeJobs"]["batchMin"] == 5);
    RangeClient rc{s, ""};
    rc.open(kA, 10, fx.elf_sha);
    for (uint64_t i = 0; i < 3; ++i) REQUIRE(rc.put(kA + i).status == 202);
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));
    json st = rc.status();
    for (uint64_t i = 0; i < 3; ++i) CHECK(st["blocks"][i]["state"] == "queued");
    CHECK(st["progress"]["blocksDone"] == 0);
    REQUIRE(rc.put(kA + 3).status == 202);
    REQUIRE(rc.put(kA + 4).status == 202);
    for (uint64_t i = 5; i < 10; ++i) REQUIRE(rc.put(kA + i).status == 202);
    st = rc.wait("done");
    CHECK(proof_spans(st) == Spans{{kA, kA + 4}, {kA + 5, kA + 9}});
    CHECK(st["batching"]["minBlocks"] == 5);

    // A tail shorter than the minimum starts once all of it is queued.
    RangeClient r2{s, ""};
    r2.open(kA + 20, 3, fx.elf_sha);
    REQUIRE(r2.put(kA + 20).status == 202);
    REQUIRE(r2.put(kA + 21).status == 202);
    std::this_thread::sleep_for(std::chrono::milliseconds(1000));
    CHECK(r2.status()["progress"]["blocksDone"] == 0);
    REQUIRE(r2.put(kA + 22).status == 202);
    st = r2.wait("done");
    CHECK(proof_spans(st) == Spans{{kA + 20, kA + 22}});
}

TEST_CASE("range job: a reorg inside a batch proves its other blocks again", "[prove_server][range][batch]") {
    Fixture fx("batch_reorg");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string(), kBatchFlags), fx.dir / "srv");
    RangeClient rc{s, ""};
    const json st = held_range(fx, rc, 4);
    CHECK(proof_spans(st) == Spans{{kA, kA}, {kA + 1, kA + 3}});
    const Reply fork = rc.put(kA + 2, kA + 20, block_hash(kA + 20));
    REQUIRE((fork.status == 202 || fork.status == 200));
    CHECK(fork.j()["replaced"] == true);
    CHECK(rc.status()["state"] != "done");
    const json failed = rc.wait("failed");
    CHECK(failed["error"].get<std::string>().find("block") != std::string::npos);
    const Reply back = rc.put(kA + 2);
    REQUIRE(back.status / 100 == 2);
    CHECK(back.j()["replaced"] == true);
    const json again = rc.wait("done");
    for (size_t i = 0; i < 4; ++i) CHECK(again["blocks"][i]["state"] == "done");
    const json result = http(s.port, "GET", "/v1/range/" + rc.id + "/result").j();
    const auto dec = decode(*from_hex(result["publics"].get<std::string>()), 10200);
    REQUIRE(dec);
    CHECK(dec->anchor.number == kA - 1);
    CHECK(dec->terminal.number == kA + 3);
}

TEST_CASE("range job: the driver wraps a range proved as one block proof", "[prove_server][range][batch]") {
    Fixture fx("batch_one_proof");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string(), {"--max-blocks-per-proof", "10", "--range-batching", "fixed"}),
             fx.dir / "srv");
    const fs::path store = fx.dir / "store";
    std::string err;
    REQUIRE(run_driver(range_driver_args(fx, store, kA, kA + 9, s.port), &err) == 0);
    INFO(err);
    const fs::path rdir = store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 9));
    const std::string id = json::parse(slurp(rdir / "range_job.json"))["rangeId"];
    const json st = RangeClient{s, id}.status();
    CHECK(st["state"] == "done");
    CHECK(st["proofs"].size() == 1);
    CHECK(range_events(store, id, "wrap").back()["isAggregate"] == false);
    CHECK(range_events(store, id, "wrap").back()["result"] == "done");
    CHECK(json::parse(slurp(rdir / "calldata.json"))["isAggregate"] == false);
}

TEST_CASE("range job: the driver proves a batched range and reports each proof's blocks", "[prove_server][range][batch]") {
    Fixture fx("batch_driver");
    Server s(fx.server_args(fx.dir / "jobs", range_wrapper(fx).string(), kBatchFlags), fx.dir / "srv");
    std::ofstream(fx.dir / "slow") << "1";
    const fs::path store = fx.dir / "store";
    std::string err;
    REQUIRE(run_driver(range_driver_args(fx, store, kA, kA + 9, s.port), &err) == 0);
    INFO(err);
    const fs::path rdir = store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 9));
    const std::string id = json::parse(slurp(rdir / "range_job.json"))["rangeId"];
    const json st = RangeClient{s, id}.status();
    CHECK(st["state"] == "done");
    const auto block_proofs = range_events(store, id, "block");
    uint64_t covered = 0, widest = 0;
    uint64_t next = kA;
    for (const auto& e : block_proofs) {
        CHECK(e["result"] == "done");
        CHECK(e["firstBlock"].get<uint64_t>() == next);
        CHECK(e["block"] == e["lastBlock"]);
        CHECK(e["blocks"].get<uint64_t>() == e["lastBlock"].get<uint64_t>() - e["firstBlock"].get<uint64_t>() + 1);
        CHECK(e.contains("proveMs"));
        next = e["lastBlock"].get<uint64_t>() + 1;
        covered += e["blocks"].get<uint64_t>();
        widest = std::max<uint64_t>(widest, e["blocks"]);
    }
    CHECK(covered == 10);
    CHECK(widest > 1);
    CHECK(block_proofs.size() == st["proofs"].size());
    CHECK(range_events(store, id, "fold").size() == st["folds"].size());
    CHECK(range_events(store, id, "proof_fetch").size() == block_proofs.size());
    for (const auto& e : range_events(store, id, "proof_fetch")) CHECK(e["blocks"].get<uint64_t>() >= 1);
    CHECK(range_events(store, id, "wrap").back()["result"] == "done");
    const json tree = json::parse(slurp(rdir / "tree.json"));
    CHECK(tree["blockProofs"].size() == block_proofs.size());
    CHECK(tree["folds"].size() == st["folds"].size());
    for (uint64_t n = kA; n < kA + 10; ++n) CHECK(fs::exists(store / "10200" / "jobs" / "block" / std::to_string(n) / "block.json"));

    // Same publics as the local, unbatched fold.
    const fs::path local_store = fx.dir / "local";
    std::vector<std::string> local = {"--chain", "chiado", "--from", std::to_string(kA), "--to", std::to_string(kA + 9),
                                      "--backend", "zisk", "--store", local_store.string(), "--witness-dir", samples().string(),
                                      "--guest-cmd", ROLLUP_FAKE_GUEST, "--allow-fake-guest", "--keys-json",
                                      (fx.dir / "keys.json").string(), "--zisk-cli", ROLLUP_FAKE_ZISK, "--zisk-dev-cli",
                                      ROLLUP_FAKE_ZISK, "--zisk-host", ROLLUP_FAKE_ZISK, "--guest-elf",
                                      (fx.dir / "guest.elf").string(), "--aggregation-toml", (fx.dir / "gnosis.toml").string()};
    REQUIRE(run_driver(local) == 0);
    const fs::path ld = local_store / "10200" / "ranges" / (std::to_string(kA) + "-" + std::to_string(kA + 9));
    CHECK(json::parse(slurp(ld / "calldata.json"))["publicValues"] == json::parse(slurp(rdir / "calldata.json"))["publicValues"]);

    std::ostringstream out, rerr;
    REQUIRE(run_cli({"stage-report", store.string()}, out, rerr) == 0);
    INFO(out.str());
    CHECK(out.str().find("block proofs covering 10 blocks") != std::string::npos);
    CHECK(out.str().find("s per block.") != std::string::npos);

    // Rerun: nothing proved again, every proof skipped.
    fs::remove(rdir / "calldata.json");
    REQUIRE(run_driver(range_driver_args(fx, store, kA, kA + 9, s.port)) == 0);
    const auto again = range_events(store, id, "block");
    REQUIRE(again.size() == 2 * block_proofs.size());
    for (size_t i = block_proofs.size(); i < again.size(); ++i) CHECK(again[i]["result"] == "skipped");
    CHECK(children_of(s.pid) == 0);
}

TEST_CASE("prove server: a program job proves, wraps and exports a raw input of the guest program", "[prove_server][program]") {
    Fixture fx("program");
    setenv("Z6M_FAKE_ZISK_EXEC", "cp {input} {out}", 1);
    std::string input(100000, '\0');  // over the 64 KiB JSON body cap
    for (size_t i = 0; i < 256; ++i) input[i] = static_cast<char>(i + 1);
    const std::string url = "/v1/program?elfSha256=" + fx.elf_sha;
    for (const bool resident : {true, false}) {
        auto args = with_args(fx.server_args(fx.dir / (resident ? "jobs_r" : "jobs_o")), {"--prover", "zisk:0"});
        if (resident) args = with_args(args, {"--zisk-resident", ROLLUP_FAKE_ZISK});
        Server s(args, fx.dir / (resident ? "srv_r" : "srv_o"));
        CHECK(http(s.port, "POST", "/v1/program?elfSha256=0x" + std::string(64, 'a'), input, "application/octet-stream").status == 400);
        CHECK(http(s.port, "POST", "/v1/program", input, "application/octet-stream").status == 400);
        CHECK(http(s.port, "POST", url, input).status == 415);
        const Reply r = http(s.port, "POST", url, input, "application/octet-stream");
        INFO(r.body);
        REQUIRE(r.status == 202);
        const std::string id = r.j()["jobId"];
        const json j = s.wait(id);
        CHECK(j["kind"] == "program");
        CHECK(j["resident"] == (resident ? json(true) : json(nullptr)));
        for (const char* k : {"prove", "wrap", "export"}) CHECK(j["stageMs"].contains(k));
        const json res = http(s.port, "GET", "/v1/jobs/" + id + "/result").j();
        CHECK(res["programVk"] == fx.elf_sha);
        CHECK(res["rootC"] == sha_hex("z6m-fake-rootc"));
        CHECK(res["proofBytes"].get<std::string>().size() == 2 + 2 * 32 * kPilfflonkBlake3Words);
        CHECK(res["publicValues"].get<std::string>().size() == 2 + 2 * 512);
        CHECK(res["resident"] == resident);
        const Reply proof = http(s.port, "GET", "/v1/jobs/" + id + "/proof");
        CHECK(proof.status == 200);
        CHECK(sha_hex(proof.body) == res["proofSha256"].get<std::string>());
        const Reply again = http(s.port, "POST", url, input, "application/octet-stream");
        CHECK(again.status == 200);
        CHECK(again.j()["jobId"] == id);
    }
}

TEST_CASE("prove server: a program job fails when the guest program ELF is not the one it was submitted for", "[prove_server][program]") {
    Fixture fx("program_sha");
    setenv("Z6M_FAKE_ZISK_EXEC", "cp {input} {out}", 1);
    const auto args = with_args(fx.server_args(fx.dir / "jobs"), {"--prover", "zisk:0"});
    const std::string in1(1000, 'a'), in2(1000, 'b');
    std::string stale, legacy;
    {
        Server s(args, fx.dir / "srv1");
        const std::string url = "/v1/program?elfSha256=" + fx.elf_sha;
        stale = http(s.port, "POST", url, in1, "application/octet-stream").j()["jobId"];
        legacy = http(s.port, "POST", url, in2, "application/octet-stream").j()["jobId"];
        s.wait(stale);
        s.wait(legacy);
    }
    const auto requeue = [&](const std::string& id, const std::optional<std::string>& sha) {
        const fs::path p = fx.dir / "jobs" / id / "meta.json";
        json m = json::parse(slurp(p));
        m["state"] = "queued";
        if (sha) m["elfSha256"] = *sha;
        else m.erase("elfSha256");
        std::ofstream(p, std::ios::trunc) << m.dump(2) << "\n";
    };
    requeue(stale, "0x" + std::string(64, 'a'));
    requeue(legacy, std::nullopt);
    Server s(args, fx.dir / "srv2");
    for (const std::string& id : {stale, legacy}) {
        const json j = s.wait(id, "failed");
        CHECK(j["error"].get<std::string>().find("ELF differs") != std::string::npos);
    }
}

namespace {

// MFBD envelope header for `n` bundles, then filler.
std::string range_envelope(uint64_t n, size_t extra = 64) {
    std::string b(16 + extra, '\x11');
    const uint32_t magic = 0x4442464D, version = 1;
    std::memcpy(b.data(), &magic, 4);
    std::memcpy(b.data() + 4, &version, 4);
    std::memcpy(b.data() + 8, &n, 8);
    return b;
}

}  // namespace

TEST_CASE("prove server: airbender range proofs are program jobs on the prover's own card", "[prove_server][airbender][program]") {
    Fixture fx("ab_range");
    std::ofstream(fx.dir / "rguest.bin") << "rollup guest";
    std::ofstream(fx.dir / "rguest.text") << "text";
    const std::string rsha = sha_hex("rollup guest");
    const fs::path ablog = fx.dir / "ab.log", locks = fx.dir / "locks";
    const std::string pv = "0x" + std::string(512, 'c');
    setenv("FAKE_AB_PV", pv.c_str(), 1);
    setenv("FAKE_AB_PV_KECCAK", "0x5b08ca9b202b53a545d39ec04c6a8fc824c5d11e621b760d41dfcc7f2b6aeb59", 1);
    const std::vector<std::string> ab = {"--prover", "zisk:0", "--prover", "airbender:1", "--airbender-bin", ROLLUP_FAKE_AIRBENDER,
                                         "--airbender-range-guest", (fx.dir / "rguest").string(), "--airbender-calldata", "/bin/true",
                                         "--airbender-env", "FAKE_AB_LOG=" + ablog.string(), "--airbender-idle-s", "1"};
    CHECK(run_server_exit(with_args(fx.server_args(fx.dir / "j0"), {"--prover", "airbender:1", "--airbender-bin", ROLLUP_FAKE_AIRBENDER,
                                                                    "--airbender-guest", (fx.dir / "rguest").string()})) == 2);
    CHECK(run_server_exit(with_args(with_args(fx.server_args(fx.dir / "j1"), pool_args(fx, locks, "0,1")),
                                    {"--prover", "airbender:2", "--airbender-bin", ROLLUP_FAKE_AIRBENDER, "--airbender-range-guest",
                                     (fx.dir / "rguest").string()})) == 2);
    Server s(with_args(with_args(fx.server_args(fx.dir / "jobs"), pool_args(fx, locks, "0,1")), ab), fx.dir / "srv");
    const json h = http(s.port, "GET", "/v1/health").j();
    REQUIRE(h["provers"].size() == 2);
    const json pa = h["provers"][0]["name"] == "airbender" ? h["provers"][0] : h["provers"][1];
    const json pz = h["provers"][0]["name"] == "zisk" ? h["provers"][0] : h["provers"][1];
    CHECK(pa["gpus"] == json::array({1}));
    CHECK(pz["gpus"] == json::array({0}));
    CHECK(pa["rangeProofs"] == true);
    CHECK(pa["rangeGuestSha256"] == rsha);
    CHECK(pa["keys"]["rangeGuestSha256"] == rsha);
    CHECK(h["workers"] == 2);
    const std::string url = "/v1/program?prover=airbender&elfSha256=" + rsha;
    CHECK(http(s.port, "POST", "/v1/program?prover=airbender&elfSha256=" + fx.elf_sha, range_envelope(10), "application/octet-stream").status == 400);
    CHECK(http(s.port, "POST", url, range_envelope(21), "application/octet-stream").status == 400);
    CHECK(http(s.port, "POST", url, range_envelope(0), "application/octet-stream").status == 400);
    CHECK(http(s.port, "POST", url, std::string(40, 'x'), "application/octet-stream").status == 400);
    CHECK(http(s.port, "POST", "/v1/program?prover=foo&elfSha256=" + rsha, range_envelope(10), "application/octet-stream").status == 400);
    CHECK(http(s.port, "POST", "/v1/block?chainId=10200&block=" + std::to_string(kA) + "&prover=airbender&elfSha256=" + rsha,
               slurp(samples() / std::to_string(kA) / "witness.mfbd"), "application/octet-stream")
              .status == 400);
    const Reply r = http(s.port, "POST", url, range_envelope(10), "application/octet-stream");
    INFO(r.body);
    REQUIRE(r.status == 202);
    const std::string id = r.j()["jobId"];
    const json j = s.wait(id);
    CHECK(j["kind"] == "program");
    CHECK(j["prover"] == "airbender");
    CHECK(j["gpu"] == 1);
    CHECK(j["resident"] == true);
    CHECK(j["stageMs"]["l1Wrap"] == 13);
    CHECK(j["stageMs"]["base"] == 11);
    CHECK(j["stageMs"]["calldata"] == 5);
    CHECK(j["stageMs"]["start"] == 21);
    CHECK(j["steps"] == 10000);
    const json res = http(s.port, "GET", "/v1/jobs/" + id + "/result").j();
    CHECK(res["prover"] == "airbender");
    CHECK(res["publicValues"] == pv);
    CHECK(res["programVk"] == "0x" + std::string(63, '0') + "9");
    CHECK(res["blocks"] == 10);
    CHECK(res["proofBytes"].get<std::string>().rfind("0xc0de", 0) == 0);
    const Reply proof = http(s.port, "GET", "/v1/jobs/" + id + "/proof");
    CHECK(proof.status == 200);
    CHECK(proof.body.size() == 34);
    CHECK(sha_hex(proof.body) == res["proofSha256"].get<std::string>());
    CHECK(http(s.port, "POST", url, range_envelope(10), "application/octet-stream").status == 200);
    // A second range reuses the resident: setup is paid once.
    const Reply r2 = http(s.port, "POST", url, range_envelope(20), "application/octet-stream");
    REQUIRE(r2.status == 202);
    const json j2 = s.wait(r2.j()["jobId"].get<std::string>());
    CHECK(!j2["stageMs"].contains("start"));
    const std::string log = slurp(ablog);
    CHECK(count_of(log, "mode=range cuda=1 order=PCI_BUS_ID") == 1);
    CHECK(s.stop() == 128 + SIGTERM);
    unsetenv("FAKE_AB_PV");
    unsetenv("FAKE_AB_PV_KECCAK");
}

TEST_CASE("prove server: a failed airbender range proof fails its job", "[prove_server][airbender][program]") {
    Fixture fx("ab_range_fail");
    std::ofstream(fx.dir / "rguest.bin") << "rollup guest";
    setenv("FAKE_AB_FAIL_JOB", "1", 1);
    Server s(with_args(fx.server_args(fx.dir / "jobs"), {"--prover", "airbender:0", "--airbender-bin", ROLLUP_FAKE_AIRBENDER,
                                                        "--airbender-range-guest", (fx.dir / "rguest").string(), "--airbender-calldata",
                                                        "/bin/true", "--airbender-range-max-blocks", "5"}),
             fx.dir / "srv");
    const std::string url = "/v1/program?prover=airbender&elfSha256=" + sha_hex("rollup guest");
    CHECK(http(s.port, "POST", url, range_envelope(6), "application/octet-stream").status == 400);
    const Reply r = http(s.port, "POST", url, range_envelope(5), "application/octet-stream");
    REQUIRE(r.status == 202);
    const json j = s.wait(r.j()["jobId"].get<std::string>(), "failed");
    CHECK(j["error"].get<std::string>().find("execute: fake failure") != std::string::npos);
    unsetenv("FAKE_AB_FAIL_JOB");
}

namespace {

std::vector<std::string> ab_batch_args(const Fixture& fx, std::vector<std::string> extra = {}) {
    std::vector<std::string> a = {"--prover", "airbender:0", "--airbender-bin", ROLLUP_FAKE_AIRBENDER, "--airbender-range-guest",
                                  (fx.dir / "rguest").string(), "--airbender-calldata", "/bin/true", "--airbender-range-max-blocks", "5"};
    a.insert(a.end(), extra.begin(), extra.end());
    return with_args(fx.server_args(fx.dir / "jobs"), a);
}

}  // namespace

TEST_CASE("prove server: airbender batch jobs and a second batch aggregated with them", "[prove_server][airbender][program][batch]") {
    Fixture fx("ab_batch");
    std::ofstream(fx.dir / "rguest.bin") << "rollup guest";
    std::ofstream(fx.dir / "other.bin") << "other";
    const std::string rsha = sha_hex("rollup guest");
    const fs::path order = fx.dir / "order.log";
    const std::string pv = "0x" + std::string(512, 'c');
    setenv("FAKE_AB_PV", pv.c_str(), 1);
    setenv("FAKE_AB_PV_KECCAK", "0x5b08ca9b202b53a545d39ec04c6a8fc824c5d11e621b760d41dfcc7f2b6aeb59", 1);
    Server s(ab_batch_args(fx, {"--airbender-env", "FAKE_AB_ORDER=" + order.string()}), fx.dir / "srv");
    const std::string url = "/v1/program?prover=airbender&elfSha256=" + rsha;
    CHECK(http(s.port, "POST", url + "&stage=range", range_envelope(3), "application/octet-stream").status == 400);
    CHECK(http(s.port, "POST", url + "&stage=batch", range_envelope(6), "application/octet-stream").status == 400);
    CHECK(http(s.port, "POST", url + "&after=" + std::string(64, 'a'), range_envelope(3), "application/octet-stream").status == 400);
    CHECK(http(s.port, "POST", url + "&stage=batch&after=" + std::string(64, 'a'), range_envelope(3), "application/octet-stream").status == 400);
    const Reply rb = http(s.port, "POST", url + "&stage=batch", range_envelope(3), "application/octet-stream");
    REQUIRE(rb.status == 202);
    const std::string batch = rb.j()["jobId"];
    const Reply plain = http(s.port, "POST", url, range_envelope(3), "application/octet-stream");
    REQUIRE(plain.status == 202);
    CHECK(plain.j()["jobId"].get<std::string>() != batch);
    s.wait(plain.j()["jobId"].get<std::string>());
    CHECK(http(s.port, "POST", url + "&after=" + plain.j()["jobId"].get<std::string>(), range_envelope(2), "application/octet-stream").status == 400);
    const json jb = s.wait(batch);
    CHECK(jb["programStage"] == "batch");
    const json res = http(s.port, "GET", "/v1/jobs/" + batch + "/result").j();
    CHECK(res["kind"] == "batch");
    CHECK(res["stage"] == "batch");
    CHECK(res["publicValues"] == pv);
    CHECK(res["publicValuesKeccak"] == "0x5b08ca9b202b53a545d39ec04c6a8fc824c5d11e621b760d41dfcc7f2b6aeb59");
    CHECK(res["blocks"] == 3);
    CHECK(res["programVk"].is_null());
    CHECK(res["stageMs"]["base"] == 11);
    CHECK(!res.contains("proofBytes"));
    const Reply blob = http(s.port, "GET", "/v1/jobs/" + batch + "/proof");
    CHECK(blob.status == 200);
    CHECK(blob.body == std::string(256, '\xcc'));
    const Reply r2 = http(s.port, "POST", url + "&after=" + batch, range_envelope(2), "application/octet-stream");
    REQUIRE(r2.status == 202);
    const std::string second = r2.j()["jobId"];
    CHECK(second != batch);
    const json j2 = s.wait(second);
    CHECK(j2["inputs"] == json::array({batch}));
    CHECK(j2["programStage"].is_null());
    CHECK(j2["stageMs"]["batch"] == 6);
    CHECK(j2["stageMs"]["aggregation"] == 8);
    const json res2 = http(s.port, "GET", "/v1/jobs/" + second + "/result").j();
    CHECK(res2["aggregated"] == true);
    CHECK(res2["prev"] == batch);
    CHECK(!res2.contains("mid"));
    CHECK(res2["publicInput"] == res2["publicValuesKeccak"]);
    CHECK(res2["batchBlocks"] == json::array({1, 2}));
    CHECK(res2["batchPublicValues"] == json::array({pv, pv}));
    CHECK(res2["batchPublicValuesKeccak"].size() == 2);
    CHECK(res2["publicValues"] == pv);
    CHECK(res2["proofBytes"].get<std::string>().rfind("0xc0de", 0) == 0);
    CHECK(http(s.port, "GET", "/v1/jobs/" + second + "/proof").body.size() == 34);
    const std::string o = slurp(order);
    CHECK(o.find("batch " + batch) < o.find("range " + second));
    CHECK(o.find("range " + second) != std::string::npos);
    CHECK(s.stop() == 128 + SIGTERM);
    unsetenv("FAKE_AB_PV");
    unsetenv("FAKE_AB_PV_KECCAK");
}

TEST_CASE("prove server: a failed airbender batch fails the job after it", "[prove_server][airbender][program][batch]") {
    Fixture fx("ab_batch_fail");
    std::ofstream(fx.dir / "rguest.bin") << "rollup guest";
    setenv("FAKE_AB_FAIL_JOB", "1", 1);
    Server s(ab_batch_args(fx), fx.dir / "srv");
    const std::string url = "/v1/program?prover=airbender&elfSha256=" + sha_hex("rollup guest");
    const std::string batch = http(s.port, "POST", url + "&stage=batch", range_envelope(3), "application/octet-stream").j()["jobId"];
    s.wait(batch, "failed");
    const Reply r2 = http(s.port, "POST", url + "&after=" + batch, range_envelope(2), "application/octet-stream");
    REQUIRE(r2.status == 202);
    const json j2 = s.wait(r2.j()["jobId"].get<std::string>(), "failed");
    CHECK(j2["error"].get<std::string>().find("failed") != std::string::npos);
    unsetenv("FAKE_AB_FAIL_JOB");
}

TEST_CASE("prove server: an airbender result without 256-byte public values of the stated keccak fails", "[prove_server][airbender][program]") {
    const std::string url_tail = "&elfSha256=" + sha_hex("rollup guest");
    struct Case {
        const char* pv;
        const char* keccak;
        const char* err;
    };
    const std::string ok = "0x" + std::string(512, 'c');
    for (const Case& c : {Case{"0xabcd", "0x78b8b933f9f832bc8f522aa3875faad2e3cad2cc35094f0c95566f4995006210", "not 256 bytes"},
                          Case{ok.c_str(), "0x78b8b933f9f832bc8f522aa3875faad2e3cad2cc35094f0c95566f4995006210", "keccak"}}) {
        Fixture fx("ab_pv_bad");
        std::ofstream(fx.dir / "rguest.bin") << "rollup guest";
        setenv("FAKE_AB_PV", c.pv, 1);
        setenv("FAKE_AB_PV_KECCAK", c.keccak, 1);
        {
            Server s(ab_batch_args(fx), fx.dir / "srv");
            for (const char* stage : {"&stage=batch", ""}) {
                const Reply r = http(s.port, "POST", std::string("/v1/program?prover=airbender") + url_tail + stage, range_envelope(3),
                                     "application/octet-stream");
                REQUIRE(r.status == 202);
                CHECK(s.wait(r.j()["jobId"].get<std::string>(), "failed")["error"].get<std::string>().find(c.err) != std::string::npos);
            }
        }
        unsetenv("FAKE_AB_PV");
        unsetenv("FAKE_AB_PV_KECCAK");
    }
}

TEST_CASE("airbender block policy: newest first, stale by lag or age", "[prove_server][airbender][policy]") {
    using zilk::rollup::AirbenderBlockCandidate;
    using zilk::rollup::AirbenderBlockPolicy;
    const std::vector<AirbenderBlockCandidate> c = {{1, 100, 1000}, {2, 103, 2000}, {3, 101, 3000}, {4, 103, 4000}};
    CHECK(zilk::rollup::airbender_newest(c) == 4u);
    CHECK(!zilk::rollup::airbender_newest({}));
    CHECK(zilk::rollup::airbender_stale(c, AirbenderBlockPolicy{}, 99999).empty());
    CHECK(zilk::rollup::airbender_stale(c, AirbenderBlockPolicy{true, 2, 0}, 0) == std::vector<uint64_t>{1});
    CHECK(zilk::rollup::airbender_stale(c, AirbenderBlockPolicy{true, 1, 0}, 0) == std::vector<uint64_t>{1, 3});
    CHECK(zilk::rollup::airbender_stale(c, AirbenderBlockPolicy{true, 0, 2}, 3500) == std::vector<uint64_t>{1});
    CHECK(zilk::rollup::airbender_stale(c, AirbenderBlockPolicy{true, 2, 2}, 5500) == std::vector<uint64_t>{1, 2, 3});
    CHECK(zilk::rollup::airbender_policy_json(AirbenderBlockPolicy{true, 8, 60})["maxLagBlocks"] == 8);
}

TEST_CASE("prove server: one shared airbender resident, range jobs first, newest block next, stale blocks skipped",
          "[prove_server][airbender][shared]") {
    Fixture fx("ab_shared");
    std::ofstream(fx.dir / "guest.bin") << "guest";
    std::ofstream(fx.dir / "vk.bin") << "vk";
    std::ofstream(fx.dir / "rguest.bin") << "rollup guest";
    const std::string guest_sha = sha_hex("guest"), rsha = sha_hex("rollup guest");
    const fs::path ablog = fx.dir / "ab.log", order = fx.dir / "order.log";
    fs::create_directories(fx.dir / "hashes");
    std::vector<uint64_t> blocks = {kA, kA + 1, kA + 2, kA + 3};
    for (const uint64_t n : blocks)
        std::ofstream(fx.dir / "hashes" / std::to_string(n))
            << json::parse(slurp(samples() / std::to_string(n) / "block.json"))["result"]["hash"].get<std::string>();
    const std::vector<std::string> base = {"--listen", "127.0.0.1:0", "--guest-cmd", ROLLUP_FAKE_GUEST, "--allow-fake-guest",
                                           "--prover", "airbender:0", "--airbender-bin", ROLLUP_FAKE_AIRBENDER,
                                           "--airbender-guest", (fx.dir / "guest").string(), "--airbender-vk", (fx.dir / "vk.bin").string()};
    CHECK(run_server_exit(with_args(with_args(base, {"--jobs-dir", (fx.dir / "j0").string()}), {"--airbender-shared"})) == 2);
    CHECK(run_server_exit({"--listen", "127.0.0.1:0", "--jobs-dir", (fx.dir / "j1").string(), "--guest-cmd", ROLLUP_FAKE_GUEST,
                           "--allow-fake-guest", "--airbender-block-max-lag", "2"}) == 2);
    Server s(with_args(base, {"--jobs-dir", (fx.dir / "jobs").string(), "--airbender-range-guest", (fx.dir / "rguest").string(),
                              "--airbender-calldata", "/bin/true", "--airbender-shared", "--airbender-block-newest-first",
                              "--airbender-block-max-lag", "1", "--airbender-block-retain", "2",
                              "--airbender-env", "FAKE_AB_LOG=" + ablog.string(), "--airbender-env", "FAKE_AB_ORDER=" + order.string(),
                              "--airbender-env", "FAKE_AB_SLEEP=1", "--airbender-env", "FAKE_AB_HASH_DIR=" + (fx.dir / "hashes").string()}),
             fx.dir / "srv");
    const json h = http(s.port, "GET", "/v1/health").j();
    REQUIRE(h["provers"].size() == 1);
    CHECK(h["provers"][0]["sharedResident"] == true);
    CHECK(h["provers"][0]["blockPolicy"]["newestFirst"] == true);
    CHECK(h["provers"][0]["blockPolicy"]["maxLagBlocks"] == 1);
    CHECK(h["provers"][0]["guestElfSha256"] == guest_sha);
    CHECK(h["provers"][0]["rangeGuestSha256"] == rsha);
    const std::string range = http(s.port, "POST", "/v1/program?prover=airbender&elfSha256=" + rsha, range_envelope(10),
                                   "application/octet-stream").j()["jobId"];
    for (int i = 0; i < 200 && s.job(range)["state"] != "running"; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(20));
    REQUIRE(s.job(range)["state"] == "running");
    std::map<uint64_t, std::string> ids;
    for (const uint64_t n : blocks) {
        const Reply r = http(s.port, "POST", "/v1/block?chainId=10200&block=" + std::to_string(n) + "&elfSha256=" + guest_sha + "&prover=airbender",
                             slurp(samples() / std::to_string(n) / "witness.mfbd"), "application/octet-stream");
        REQUIRE(r.status == 202);
        ids[n] = r.j()["jobId"];
    }
    // A range job submitted behind the blocks still goes before them.
    const std::string range2 = http(s.port, "POST", "/v1/program?prover=airbender&elfSha256=" + rsha, range_envelope(20),
                                    "application/octet-stream").j()["jobId"];
    s.wait(range);
    s.wait(range2);
    for (const uint64_t n : {kA, kA + 1})
        CHECK(s.wait(ids[n], "failed")["error"].get<std::string>().rfind("skipped: stale", 0) == 0);
    const json newest = s.wait(ids[kA + 3]);
    CHECK(newest["resident"] == true);
    s.wait(ids[kA + 2]);
    const json res = http(s.port, "GET", "/v1/jobs/" + ids[kA + 3] + "/result").j();
    CHECK(res["airbenderEvent"]["event"] == "proof");
    CHECK(res["airbenderEvent"]["block"] == kA + 3);
    const std::string o = slurp(order);
    const std::string r1 = s.job(range)["jobId"], r2 = s.job(range2)["jobId"];
    CHECK(o == "range " + r1 + "\nrange " + r2 + "\nblock " + std::to_string(kA + 3) + "\nblock " + std::to_string(kA + 2) + "\n");
    CHECK(count_of(slurp(ablog), "start pid=") == 1);
    CHECK(count_of(slurp(ablog), "mode=shared") == 1);
    for (int i = 0; i < 150 && fs::exists(fx.dir / "jobs" / ids[kA]); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(!fs::exists(fx.dir / "jobs" / ids[kA]));
    CHECK(fs::exists(fx.dir / "jobs" / ids[kA + 3]));
    CHECK(s.stop() == 128 + SIGTERM);
}

TEST_CASE("prove server: an airbender block job makes the pre-executor yield", "[prove_server][airbender][range]") {
    Fixture fx("ab_block_yield");
    std::ofstream(fx.dir / "airbender_guest.bin") << "guest";
    std::ofstream(fx.dir / "vk.bin") << "vk";
    const std::string ab_sha = sha_hex("guest");
    fs::create_directories(fx.dir / "hashes");
    std::ofstream(fx.dir / "hashes" / std::to_string(kA)) << block_hash(kA);
    auto args = fx.server_args(fx.dir / "jobs", range_wrapper(fx).string());
    const fs::path guest = script(fx.dir, "slow_guest.sh", "sleep 0.5\nexec " + std::string(ROLLUP_FAKE_GUEST) + " \"$@\"");
    *(std::find(args.begin(), args.end(), "--guest-cmd") + 1) = guest.string();
    args = with_args(args, {"--prover", "zisk:0", "--prover", "airbender:1", "--airbender-bin", ROLLUP_FAKE_AIRBENDER,
                            "--airbender-guest", (fx.dir / "airbender_guest").string(), "--airbender-vk", (fx.dir / "vk.bin").string(),
                            "--airbender-env", "FAKE_AB_HASH_DIR=" + (fx.dir / "hashes").string()});
    Server s(with_args(args, pool_args(fx, fx.dir / "locks", "0,1")), fx.dir / "srv");
    RangeClient rc{s, ""};
    std::string zfp;
    for (const auto& p : http(s.port, "GET", "/v1/health").j()["provers"])
        if (p["name"] == "zisk") zfp = p["keysFingerprint"].get<std::string>();
    const Reply ro = http(s.port, "POST", "/v1/range",
                          json{{"chainId", 10200}, {"first", kA}, {"size", 8}, {"elfSha256", fx.elf_sha}, {"keysFingerprint", zfp},
                               {"prover", "zisk"}}
                              .dump());
    REQUIRE((ro.status == 202 || ro.status == 200));
    rc.id = ro.j()["rangeId"];
    for (uint64_t n = kA; n < kA + 8; ++n) REQUIRE(rc.put(n).status / 100 == 2);
    const Reply r = http(s.port, "POST", "/v1/block?chainId=10200&block=" + std::to_string(kA) + "&elfSha256=" + ab_sha + "&prover=airbender",
                         slurp(samples() / std::to_string(kA) / "witness.mfbd"), "application/octet-stream");
    INFO(r.body);
    REQUIRE(r.status == 202);
    const json j = s.wait(r.j()["jobId"]);
    // Behind the whole pre-execute backlog it would be about 4 s.
    CHECK(j["stageMs"]["executeWait"].get<uint64_t>() < 1500);
}

namespace {

uint64_t wall_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

// A finished job dir the server did not write; prover "other" is not served, so it is not marked stale.
std::string plant_job(const fs::path& jobs, unsigned n, const std::string& kind, const std::string& state, const std::string& prover,
                      uint64_t ended_ms, uint64_t bytes = 0, const std::string& error = "") {
    char hex[3];
    std::snprintf(hex, sizeof hex, "%02x", n >> 8);
    std::string id = std::string(hex);
    std::snprintf(hex, sizeof hex, "%02x", n & 255);
    id += hex;
    id += std::string(60, 'e');
    const json m = {{"jobId", id}, {"kind", kind}, {"state", state}, {"chainId", 10200}, {"from", 1}, {"to", 2}, {"seq", n + 1},
                    {"inputs", json::array()}, {"prover", prover}, {"endedAtMs", ended_ms}, {"error", error.empty() ? json(nullptr) : json(error)},
                    {"keys", "k"}};
    fs::create_directories(jobs / id);
    std::ofstream(jobs / id / "meta.json") << m.dump();
    if (bytes > 0) {
        std::ofstream(jobs / id / "blob").put('x');
        fs::resize_file(jobs / id / "blob", bytes);
    }
    return id;
}

bool gone_soon(const fs::path& p) {
    for (int i = 0; i < 100 && fs::exists(p); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    return !fs::exists(p);
}

}  // namespace

TEST_CASE("prove server: finished program jobs keep the newest N", "[prove_server][retention]") {
    Fixture fx("ret_program");
    const fs::path jobs = fx.dir / "jobs";
    const uint64_t now = wall_ms();
    std::vector<std::string> ids;
    for (unsigned i = 0; i < 5; ++i) ids.push_back(plant_job(jobs, i, "program", "done", "other", now - (5 - i) * 1000));
    auto args = fx.server_args(jobs);
    args.insert(args.end(), {"--program-retain", "2"});
    Server s(args, fx.dir / "srv");
    CHECK(gone_soon(jobs / ids[0]));
    CHECK(gone_soon(jobs / ids[2]));
    CHECK(fs::exists(jobs / ids[3]));
    CHECK(fs::exists(jobs / ids[4]));
    CHECK(http(s.port, "GET", "/v1/health").j()["rangeJobs"]["programRetain"] == 2);
    CHECK(run_server_exit(with_args(fx.server_args(fx.dir / "j2"), {"--program-retain", "0"})) == 2);
}

TEST_CASE("prove server: jobs outside any range are removed after an age", "[prove_server][retention]") {
    Fixture fx("ret_orphan");
    const fs::path jobs = fx.dir / "jobs";
    const uint64_t now = wall_ms(), old = now - 2 * 3600 * 1000;
    const std::string failed_old = plant_job(jobs, 1, "block", "failed", "other", old, 0, "boom");
    const std::string failed_new = plant_job(jobs, 2, "block", "failed", "other", now, 0, "boom");
    const std::string done_old = plant_job(jobs, 3, "block", "done", "other", old);
    const std::string queued_old = plant_job(jobs, 4, "block", "queued", "other", old);
    const std::string stale_old = plant_job(jobs, 5, "block", "done", "zisk", old);
    const std::string no_meta_old(64, '1'), no_meta_new(64, '2');
    fs::create_directories(jobs / no_meta_old);
    fs::create_directories(jobs / no_meta_new);
    fs::last_write_time(jobs / no_meta_old, fs::file_time_type::clock::now() - std::chrono::hours(2));
    Server s(fx.server_args(jobs), fx.dir / "srv");
    CHECK(gone_soon(jobs / failed_old));
    CHECK(gone_soon(jobs / no_meta_old));
    CHECK(gone_soon(jobs / stale_old));
    CHECK(fs::exists(jobs / failed_new));
    CHECK(fs::exists(jobs / no_meta_new));
    CHECK(fs::exists(jobs / done_old));
    CHECK(fs::exists(jobs / queued_old));  // failed by the restart just now
    CHECK(http(s.port, "GET", "/v1/jobs/" + failed_old).status == 404);
    CHECK(http(s.port, "GET", "/v1/health").j()["rangeJobs"]["orphanAgeS"] == 3600);
}

TEST_CASE("prove server: per-block airbender jobs keep the newest 200 by default", "[prove_server][retention][airbender]") {
    Fixture fx("ret_blocks");
    const fs::path jobs = fx.dir / "jobs";
    const uint64_t now = wall_ms();
    std::vector<std::string> ids;
    for (unsigned i = 0; i < 205; ++i)
        ids.push_back(i % 2 == 0 ? plant_job(jobs, i, "block", "done", "airbender", now - (205 - i) * 10)
                                 : plant_job(jobs, i, "block", "failed", "airbender", now - (205 - i) * 10, 0, "skipped: stale"));
    Server s(fx.server_args(jobs), fx.dir / "srv");
    for (unsigned i = 0; i < 5; ++i) CHECK(gone_soon(jobs / ids[i]));
    for (unsigned i = 5; i < 205; ++i) CHECK(fs::exists(jobs / ids[i]));
    CHECK(http(s.port, "GET", "/v1/health").j()["rangeJobs"]["blockRetain"] == 200);
}

TEST_CASE("prove server: the byte cap covers every kind of job, newest kept", "[prove_server][retention]") {
    Fixture fx("ret_bytes");
    const fs::path jobs = fx.dir / "jobs";
    const uint64_t now = wall_ms(), mb = 600ull << 20;
    const std::string newest = plant_job(jobs, 1, "program", "done", "other", now - 1000, mb);
    const std::string mid = plant_job(jobs, 2, "block", "done", "other", now - 2000, mb);
    const std::string oldest = plant_job(jobs, 3, "block", "done", "airbender", now - 3000, mb);
    auto args = fx.server_args(jobs);
    args.insert(args.end(), {"--range-retain-gb", "1", "--disk-path", fx.dir.string()});
    Server s(args, fx.dir / "srv");
    CHECK(gone_soon(jobs / mid));
    CHECK(gone_soon(jobs / oldest));
    CHECK(fs::exists(jobs / newest));
}

TEST_CASE("prove server: health reports the job store and filesystem bytes", "[prove_server][retention]") {
    Fixture fx("ret_health");
    const fs::path jobs = fx.dir / "jobs";
    plant_job(jobs, 1, "block", "done", "other", wall_ms(), 5ull << 20);
    Server s(fx.server_args(jobs), fx.dir / "srv");
    json d;
    for (int i = 0; i < 60; ++i) {
        d = http(s.port, "GET", "/v1/health").j()["disk"];
        if (d["jobStoreBytes"].get<uint64_t>() >= (5ull << 20)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    CHECK(d["jobStoreBytes"].get<uint64_t>() >= (5ull << 20));
    CHECK(d["jobsFs"]["totalBytes"].get<uint64_t>() > 0);
    CHECK(d["jobsFs"]["usedBytes"].get<uint64_t>() + d["jobsFs"]["freeBytes"].get<uint64_t>() <= d["jobsFs"]["totalBytes"].get<uint64_t>());
    CHECK(d["usagePath"] == fx.dir.string());
    CHECK(d["usageFs"]["totalBytes"].get<uint64_t>() > 0);
}
