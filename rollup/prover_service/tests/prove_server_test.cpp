// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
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

#include "driver.hpp"
#include "hex.hpp"
#include "http.hpp"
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

fs::path fresh(const std::string& name) {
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
        std::ofstream(dir / "leaf.elf") << "fake leaf elf";
        std::ofstream(dir / "gnosis.toml") << "n-publics-agg = 64\n";
        elf_sha = sha_hex("fake leaf elf");
        const json keys = {{"zisk", "1.4.0-alpha"},          {"hash", "blake3"},
                           {"leafElfSha256", elf_sha},       {"leafProgramVK", elf_sha},
                           {"leafRootC", sha_hex("z6m-fake-rootc")}, {"recurserVK", sha_hex("z6m-fake-recurser")}};
        std::ofstream(dir / "keys.json") << keys.dump();
        fs::create_directories(dir / "zisk_home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk");
        std::ofstream(dir / "zisk_home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json") << "{}";
        setenv("ZISK_HOME", (dir / "zisk_home").c_str(), 1);
        setenv("Z6M_FAKE_ZISK_EXEC",
               (std::string(ROLLUP_FAKE_LEAF) + " " + kFakeLeafFlag +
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
    std::vector<std::string> server_args(const fs::path& jobs, const std::string& zisk = ROLLUP_FAKE_ZISK) const {
        return {"--listen", "127.0.0.1:0", "--jobs-dir", jobs.string(), "--leaf-cmd", ROLLUP_FAKE_LEAF, "--allow-fake-leaf",
                "--zisk-cli", zisk, "--zisk-dev-cli", zisk, "--zisk-host", zisk,
                "--leaf-elf", (dir / "leaf.elf").string(), "--aggregation-toml", (dir / "gnosis.toml").string(),
                "--keys-json", (dir / "keys.json").string()};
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

    Reply leaf(uint64_t n, const std::string& elf_sha, uint64_t sample = 0) const {
        return http(port, "POST", "/v1/leaf?chainId=10200&block=" + std::to_string(n) + "&elfSha256=" + elf_sha,
                    slurp(samples() / std::to_string(sample ? sample : n) / "witness.mfbd"), "application/octet-stream");
    }
    std::string post_leaf(uint64_t n, const std::string& elf_sha, int want = 202) const {
        const Reply r = leaf(n, elf_sha);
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

TEST_CASE("prove server: leaves, fold, wrap match the local driver", "[prove_server]") {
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
    CHECK(h["leafElfSha256"] == fx.elf_sha);
    CHECK(h["keys"]["recurserVK"] == sha_hex("z6m-fake-recurser"));
    CHECK(h["queue"]["queued"] == 0);

    const std::string la = s.post_leaf(kA, fx.elf_sha), lb = s.post_leaf(kA + 1, fx.elf_sha);
    const json ja = s.wait(la);
    s.wait(lb);
    CHECK(ja["kind"] == "leaf");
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
    const fs::path prove_log = fx.dir / "jobs" / la / "work" / "zisk" / ("prove_leaf-" + std::to_string(kA) + ".log");
    const std::string log_before = slurp(prove_log);
    CHECK(s.post_leaf(kA, fx.elf_sha, 200) == la);
    CHECK(slurp(prove_log) == log_before);
    CHECK(s.job(la)["startedAt"] == ja["startedAt"]);

    const std::string f = s.post("/v1/fold", {{"a", la}, {"b", lb}});
    const json jf = s.wait(f);
    CHECK(jf["from"] == kA - 1);
    CHECK(jf["to"] == kA + 1);
    CHECK(jf["stageMs"].contains("aggregate"));
    const std::string w = s.post("/v1/wrap", {{"job", f}});
    s.wait(w);

    const json leaf_result = http(s.port, "GET", "/v1/jobs/" + la + "/result").j();
    CHECK(leaf_result["kind"] == "leaf");
    CHECK(leaf_result["programVk"] == fx.elf_sha);
    CHECK(leaf_result["isAggregate"] == false);
    CHECK(leaf_result["prover"] == "zisk");
    CHECK(leaf_result["real"] == false);
    CHECK(leaf_result.contains("hardwareId"));
    const Reply leaf_proof = http(s.port, "GET", "/v1/jobs/" + la + "/proof");
    CHECK(leaf_proof.status == 200);
    CHECK(leaf_proof.body.starts_with("Z6M-FAKE-ZISK-PROOF-V1"));
    CHECK(leaf_result["proofSha256"] == sha_hex(leaf_proof.body));
    CHECK(s.job(la)["proofSha256"] == sha_hex(leaf_proof.body));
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
                                     "--leaf-cmd", ROLLUP_FAKE_LEAF, "--allow-fake-leaf", "--keys-json",
                                     (fx.dir / "keys.json").string(), "--zisk-cli", ROLLUP_FAKE_ZISK, "--zisk-dev-cli",
                                     ROLLUP_FAKE_ZISK, "--zisk-host", ROLLUP_FAKE_ZISK, "--leaf-elf",
                                     (fx.dir / "leaf.elf").string(), "--aggregation-toml", (fx.dir / "gnosis.toml").string()};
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
    const std::string la = s.post_leaf(kA, fx.elf_sha);
    s.wait(la);
    const fs::path blob = fx.dir / "jobs" / la / "out" / "10200" / "zisk" / "leaf" /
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
    auto leaf = [&](const std::string& q, const std::string& body) {
        return http(s.port, "POST", "/v1/leaf?" + q, body, "application/octet-stream");
    };
    const std::string ok_q = "chainId=10200&block=" + std::to_string(kA);
    CHECK(leaf(ok_q + "&elfSha256=0x" + std::string(64, '0'), mfbd).status == 400);
    CHECK(leaf(ok_q, mfbd).status == 400);
    CHECK(leaf("chainId=1&block=" + std::to_string(kA) + "&elfSha256=" + fx.elf_sha, mfbd).status == 400);
    CHECK(leaf(ok_q + "&elfSha256=" + fx.elf_sha, "not an mfbd bundle at all").status == 400);
    CHECK(http(s.port, "POST", "/v1/leaf?" + ok_q + "&elfSha256=" + fx.elf_sha, mfbd, "text/plain").status == 415);
    const std::string la = s.post_leaf(kA, fx.elf_sha), lc = s.post_leaf(kA + 2, fx.elf_sha);
    CHECK(http(s.port, "POST", "/v1/fold", json{{"a", la}, {"b", lc}}.dump()).status == 400);
    CHECK(http(s.port, "POST", "/v1/fold", json{{"a", la}, {"b", std::string(64, 'a')}}.dump()).status == 400);
    CHECK(http(s.port, "POST", "/v1/wrap", json{{"job", la}}.dump(), "text/plain").status == 415);
    CHECK(http(s.port, "POST", "/v1/verify", json{{"job", la}}.dump(), "application/x-www-form-urlencoded").status == 415);
    CHECK(http(s.port, "GET", "/v1/jobs/" + std::string(64, 'a')).status == 404);
    CHECK(http(s.port, "GET", "/v1/jobs/%2e%2e/result").status == 404);
    CHECK(http(s.port, "GET", "/v1/jobs/../../etc/passwd").status == 404);
    CHECK(http(s.port, "GET", "/v1/leaf").status == 405);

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
    CHECK(raw(s.port, "POST /v1/leaf?" + ok_q + "&elfSha256=" + fx.elf_sha +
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
    const Reply slow = raw(s.port, "POST /v1/leaf?chainId=10200 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: "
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

TEST_CASE("prove server: two GPU workers prove two leaves concurrently", "[prove_server]") {
    Fixture fx("gpus");
    setenv("Z6M_FAKE_ZISK_SLEEP_MS", "1500", 1);
    auto args = fx.server_args(fx.dir / "jobs", fx.wrapper().string());
    args.insert(args.end(), {"--gpus", "0,1", "--gpu"});
    Server s(args, fx.dir / "srv");
    CHECK(http(s.port, "GET", "/v1/health").j()["workers"] == 2);
    const std::string la = s.post_leaf(kA, fx.elf_sha), lb = s.post_leaf(kA + 1, fx.elf_sha);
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
                                   ("verify-leaf-" + std::to_string(kA - 1) + "-" + std::to_string(kA) + ".log"));
    CHECK(vlog.find("cuda=" + std::to_string(jv["gpu"].get<int>())) != std::string::npos);
    CHECK(children_of(s.pid) == 0);
}

TEST_CASE("prove server: job dependencies and concurrent submits", "[prove_server]") {
    Fixture fx("deps");
    std::ofstream(fx.dir / "slow") << "1";
    Server s(fx.server_args(fx.dir / "jobs", fx.wrapper().string()), fx.dir / "srv");

    // Two identical concurrent submits.
    std::string id1, id2;
    std::thread t1([&] { id1 = s.leaf(kA, fx.elf_sha).j()["jobId"]; });
    std::thread t2([&] { id2 = s.leaf(kA, fx.elf_sha).j()["jobId"]; });
    t1.join();
    t2.join();
    CHECK(id1 == id2);
    const std::string la = id1;
    s.wait_stage(la, "prove");

    // Inputs not done yet: jobs wait.
    const std::string lb = s.post_leaf(kA + 1, fx.elf_sha);
    const std::string f = s.post("/v1/fold", {{"a", la}, {"b", lb}});
    const std::string w = s.post("/v1/wrap", {{"job", f}});
    CHECK(s.job(f)["state"] == "queued");
    CHECK(s.job(w)["state"] == "queued");
    fs::remove(fx.dir / "slow");
    s.wait(la);
    s.wait(w);
    const std::string prove_log = slurp(fx.dir / "jobs" / la / "work" / "zisk" / ("prove_leaf-" + std::to_string(kA) + ".log"));
    CHECK(count_of(prove_log, "$ ") == 1);

    // Wrong-block leaf fails its fold.
    const Reply bad = s.leaf(kA + 2, fx.elf_sha, kA + 5);
    REQUIRE(bad.status == 202);
    const std::string lbad = bad.j()["jobId"];
    const std::string fbad = s.post("/v1/fold", {{"a", lb}, {"b", lbad}});
    s.wait(lbad, "failed");
    const json jf = s.wait(fbad, "failed");
    CHECK(jf["error"] == "input job " + lbad + " failed");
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
        done_id = s.post_leaf(kA, fx.elf_sha);
        s.wait(done_id);
        std::ofstream(fx.dir / "slow") << "1";
        slow_id = s.post_leaf(kA + 1, fx.elf_sha);
        queued_id = s.post_leaf(kA + 2, fx.elf_sha);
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
        CHECK(s.post_leaf(kA + 1, fx.elf_sha) == slow_id);
        s.wait(slow_id);
    }
    CHECK(slurp(fx.dir / "srv2" / "server.err").find(corrupt) != std::string::npos);

    // Changed keys make done jobs stale.
    std::ofstream(fx.dir / "gnosis.toml", std::ios::app) << "# changed\n";
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv3");
        CHECK(s.job(done_id)["state"] == "failed");
        CHECK(s.job(done_id)["error"] == "stale: server keys changed");
        CHECK(s.post_leaf(kA, fx.elf_sha) == done_id);
        s.wait(done_id);
    }
    // So does a changed pilfflonk verkey.
    std::ofstream(fx.dir / "zisk_home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json", std::ios::trunc) << "{\"k\":1}";
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv4");
        CHECK(s.job(done_id)["error"] == "stale: server keys changed");
        CHECK(s.post_leaf(kA, fx.elf_sha) == done_id);
        s.wait(done_id);
    }
    // A different leaf executor makes fake done jobs stale.
    {
        auto args = fx.server_args(jobs, zisk);
        args.erase(std::find(args.begin(), args.end(), "--allow-fake-leaf"));
        Server s(args, fx.dir / "srv5");
        CHECK(s.job(done_id)["error"] == "stale: server keys changed");
    }
    // A real tool never reuses a fake job.
    {
        Server s(fx.server_args(jobs, zisk), fx.dir / "srv6");
        CHECK(s.post_leaf(kA, fx.elf_sha) == done_id);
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
    CHECK(ab_out.find("backend 'airbender' is not built in this tree") != std::string::npos);
    {
        Server s(with({"--prover", "zisk"}), fx.dir / "srv1");
        const json h = http(s.port, "GET", "/v1/health").j();
        CHECK(h["provers"][0]["gpus"] == json::array({0}));
        CHECK(h["workers"] == 1);
        const std::string la = s.post_leaf(kA, fx.elf_sha);
        CHECK(s.wait(la)["gpu"] == 0);
        CHECK(slurp(fx.dir / "jobs" / la / "work" / "zisk" / ("prove_leaf-" + std::to_string(kA) + ".log"))
                  .find("cuda=0 order=PCI_BUS_ID") != std::string::npos);
    }
    Server s(with({"--prover", "zisk:0,1"}), fx.dir / "srv2");
    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["workers"] == 2);
    CHECK(h["provers"][0]["gpus"] == json::array({0, 1}));
    const std::string q = "/v1/leaf?chainId=10200&block=" + std::to_string(kA) + "&elfSha256=" + fx.elf_sha;
    const std::string mfbd = slurp(samples() / std::to_string(kA) / "witness.mfbd");
    const Reply ab = http(s.port, "POST", q + "&prover=airbender", mfbd, "application/octet-stream");
    CHECK(ab.status == 400);
    CHECK(ab.j()["error"] == "prover 'airbender' is not served here (see /v1/health provers)");
    const Reply z = http(s.port, "POST", q + "&prover=zisk", mfbd, "application/octet-stream");
    REQUIRE((z.status == 200 || z.status == 202));
    const std::string id = z.j()["jobId"];
    CHECK(s.post_leaf(kA, fx.elf_sha, 200) == id);
    const json j = s.wait(id);
    CHECK(j["prover"] == "zisk");
    json meta = json::parse(slurp(fx.dir / "jobs" / id / "meta.json"));
    CHECK(meta["prover"] == "zisk");
    CHECK(h["provers"][0]["keys"]["leafProgramVK"] == h["keys"]["leafProgramVK"]);
    CHECK(h["provers"][0]["leafElfSha256"] == fx.elf_sha);
    REQUIRE(s.stop() == 128 + SIGTERM);
    // A queued job of a prover this restart does not serve.
    const std::string ab_id = std::string(64, 'a');
    meta["jobId"] = ab_id;
    meta["prover"] = "airbender";
    meta["state"] = "queued";
    fs::create_directories(fx.dir / "jobs" / ab_id);
    std::ofstream(fx.dir / "jobs" / ab_id / "meta.json") << meta.dump();
    // Two finished airbender leaves, adjacent: only the unserved-prover check refuses their fold.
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

TEST_CASE("prove server: --gpu alone pins zisk to GPU 0", "[prove_server]") {
    Fixture fx("gpu_alone");
    auto args = fx.server_args(fx.dir / "jobs", fx.wrapper().string());
    args.push_back("--gpu");
    Server s(args, fx.dir / "srv");
    const json h = http(s.port, "GET", "/v1/health").j();
    CHECK(h["provers"][0]["gpus"] == json::array({0}));
    const std::string la = s.post_leaf(kA, fx.elf_sha);
    CHECK(s.wait(la)["gpu"] == 0);
    CHECK(slurp(fx.dir / "jobs" / la / "work" / "zisk" / ("prove_leaf-" + std::to_string(kA) + ".log"))
              .find("cuda=0 order=PCI_BUS_ID") != std::string::npos);
}

TEST_CASE("prove server: resident prover per worker, idle stop, no leftovers", "[prove_server][resident]") {
    Fixture fx("resident");
    auto args = fx.server_args(fx.dir / "jobs");
    args.insert(args.end(), {"--prover", "zisk:0", "--zisk-resident", ROLLUP_FAKE_ZISK, "--zisk-resident-idle-s", "2"});
    Server s(args, fx.dir / "srv");
    CHECK(http(s.port, "GET", "/v1/health").j()["provers"][0]["gpuResident"] == false);
    const std::string la = s.post_leaf(kA, fx.elf_sha), lb = s.post_leaf(kA + 1, fx.elf_sha);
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
    const std::string q = "/v1/leaf?chainId=10200&block=" + std::to_string(kA) + "&elfSha256=" + fx.elf_sha;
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
    const std::string id = s.post_leaf(kA, fx.elf_sha);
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
