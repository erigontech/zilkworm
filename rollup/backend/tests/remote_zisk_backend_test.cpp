// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <functional>
#include <vector>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "mock_backend.hpp"
#include "proof_store.hpp"
#include "remote_http.hpp"
#include "remote_zisk_backend.hpp"
#include "stub_prove_server.hpp"
#include "zisk_backend.hpp"

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;
using zilk::rollup::stubtest::StubOptions;
using zilk::rollup::stubtest::StubServer;

namespace {

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void put(const fs::path& p, const std::string& text) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << text;
    REQUIRE(f.good());
}

Bytes32 sha(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return h;
}

std::string block_hex(const std::string& name) {
    static const json v = [] {
        std::ifstream in(ROLLUP_VECTORS_PATH);
        return json::parse(in);
    }();
    for (const auto& l : v["block_proofs"])
        if (l["name"] == name) return l["stream_hex"];
    FAIL("no block proof " << name);
    return {};
}

const char* const kElfText = "fake guest elf";

std::string frame(const std::string& raw) {
    std::string f(8, '\0');
    for (size_t i = 0; i < 8; ++i) f[i] = static_cast<char>(uint64_t(raw.size()) >> (8 * i));
    f += raw;
    f.append((8 - f.size() % 8) % 8, '\0');
    return f;
}

struct RemoteFixture {
    fs::path d;
    BackendConfig local, client;
    std::unique_ptr<StubServer> server;

    explicit RemoteFixture(const std::string& name, StubOptions o = {}) {
        d = fs::path(ROLLUP_TEST_TMP) / name;
        fs::remove_all(d);
        fs::create_directories(d);
        setenv("ZISK_HOME", (d / "home").c_str(), 1);
        fs::create_directories(d / "home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk");
        put(d / "home" / "provingKeySnark" / "final" / "provingKey" / "final" / "pilfflonk" / "pilfflonk.vkey.json", "{}");
        setenv("Z6M_FAKE_ZISK_EXEC", "cp {input} {out}", 1);
        put(d / "guest.elf", kElfText);
        put(d / "gnosis.toml", "n-publics-agg = 64\n");
        for (const char* n : {"L1", "L2", "L3"}) {
            const auto b = from_hex(block_hex(n)).value();
            put(d / (std::string(n) + ".in"), frame(std::string(b.begin(), b.end())));
            put(d / (std::string(n) + ".slots"), block_hex(n) + "\n");
        }
        local.chain_id = kChiadoChainId;
        local.zisk_cli = local.zisk_dev_cli = local.zisk_host = ROLLUP_FAKE_ZISK;
        local.guest_elf = d / "guest.elf";
        local.aggregation_toml = d / "gnosis.toml";
        local.program_vk = sha(kElfText);
        local.root_c = sha("z6m-fake-rootc");
        local.recurser_vk = sha("z6m-fake-recurser");
        local.zisk_timeout = std::chrono::seconds(60);
        server = std::make_unique<StubServer>(local, d / "server", o);
        client.chain_id = local.chain_id;
        client.program_vk = local.program_vk;
        client.root_c = local.root_c;
        client.recurser_vk = local.recurser_vk;
        client.guest_elf = d / "guest.elf";
        client.work_dir = d / "client";
        client.prover_url = server->url();
        client.prover_poll = std::chrono::milliseconds(10);
        client.prover_retry = std::chrono::seconds(5);
        client.zisk_timeout = std::chrono::seconds(30);
        client.remote_no_local_inspect = true;
    }
    ~RemoteFixture() {
        server.reset();
        unsetenv("ZISK_HOME");
        unsetenv("Z6M_FAKE_ZISK_EXEC");
    }

    std::unique_ptr<ProofBackend> backend() const {
        auto b = make_backend("zisk", client);
        if (!b) FAIL(b.error().message);
        return std::move(*b);
    }

    BlockInput block_input(const std::string& input, const std::string& slots = "") const {
        BlockInput in;
        in.input = d / (input + ".in");
        in.slots_file = d / ((slots.empty() ? input : slots) + ".slots");
        return in;
    }
};

bool has(const Error& e, std::string_view s) { return e.message.find(s) != std::string::npos; }

}  // namespace

TEST_CASE("remote zisk: block, fold, wrap, verify and calldata through the stub server", "[remote][fakezisk]") {
    RemoteFixture f("remote_e2e");
    auto be = f.backend();
    CHECK(be->id() == "zisk");
    CHECK(be->tool() == "fake");
    CHECK(be->hardware_id() == "host:stub/gpu:TestGPUx2/cuda:12.8");
    CHECK(json::parse(be->hardware_json())["hostname"] == "stub");
    ProofStore store(f.d / "store", f.client.chain_id);
    std::map<std::string, ProofArtifact> block_proof;
    for (const char* n : {"L1", "L2", "L3"}) {
        auto a = be->prove_block(f.block_input(n));
        REQUIRE(a.has_value());
        CHECK(to_hex(a->publics) == block_hex(n));
        CHECK(a->tool == "fake");
        CHECK(a->remote_job.size() == 64);
        CHECK(a->gpu == 1);
        CHECK(a->prove_ms.has_value());
        CHECK(a->remote_stage_ms.at("prove") == 7u);
        CHECK(a->proof_bytes == fs::file_size(a->blob));
        auto saved = store.save(*a);
        REQUIRE(saved.has_value());
        block_proof[n] = *saved;
    }
    const json lm = json::parse(slurp(fs::path(block_proof["L1"].blob).replace_extension(".json")));
    CHECK(lm["remoteJob"] == block_proof["L1"].remote_job);
    CHECK(lm["gpu"] == 1);
    CHECK(lm["hardwareId"] == "host:stub/gpu:TestGPUx2/cuda:12.8");
    auto loaded = store.load("zisk", Stage::block, artifact_range(block_proof["L1"], f.client.chain_id)->anchor.number,
                             artifact_range(block_proof["L1"], f.client.chain_id)->terminal.number);
    REQUIRE(loaded.has_value());
    CHECK(loaded->remote_job == block_proof["L1"].remote_job);
    CHECK(loaded->gpu == 1);
    REQUIRE(be->verify(*loaded).has_value());

    auto f12 = be->fold(block_proof["L1"], block_proof["L2"]);
    REQUIRE(f12.has_value());
    CHECK(f12->is_aggregate);
    CHECK(f12->program_vk == f.client.recurser_vk);
    REQUIRE(be->verify(*f12).has_value());
    auto f123 = be->fold(*f12, block_proof["L3"]);
    REQUIRE(f123.has_value());
    CHECK_FALSE(be->fold(block_proof["L2"], block_proof["L1"]).has_value());
    auto sf = store.save(*f123);
    REQUIRE(sf.has_value());
    auto w = be->wrap(*sf, "pilfflonk");
    REQUIRE(w.has_value());
    CHECK(fs::file_size(w->blob) == 32 * kPilfflonkBlake3Words);
    CHECK(w->proof_bytes == fs::file_size(w->sidecars.at("snark.bin")));
    auto sw = store.save(*w);
    REQUIRE(sw.has_value());
    REQUIRE(be->verify(*sw).has_value());
    auto cd = export_calldata(*sw);
    REQUIRE(cd.has_value());
    CHECK(cd->is_aggregate);
    const auto mock = mock_proof_words(snark_digest(f.client.recurser_vk, to_verifier_form(cd->public_values), f.client.recurser_vk));
    REQUIRE(cd->proof.size() == kPilfflonkBlake3Words);
    CHECK(std::equal(mock.begin(), mock.end(), cd->proof.begin()));

    SECTION("a local file that differs from the prover's fails verify") {
        std::string words = slurp(sw->blob);
        words[40] ^= 1;
        put(sw->blob, words);
        CHECK_FALSE(be->verify(*sw).has_value());
        std::string p = slurp(block_proof["L3"].blob);
        p.back() ^= 1;
        put(block_proof["L3"].blob, p);
        CHECK_FALSE(be->verify(block_proof["L3"]).has_value());
    }
    SECTION("an artifact without a remote job is refused") {
        ProofArtifact a = block_proof["L1"];
        a.remote_job.clear();
        auto r = be->fold(a, block_proof["L2"]);
        REQUIRE_FALSE(r.has_value());
        CHECK(has(r.error(), "no remote job"));
    }
}

TEST_CASE("remote zisk: publics that differ from the emulator stream are refused", "[remote][fakezisk]") {
    SECTION("server result publics tampered") {
        RemoteFixture f("remote_tamper", StubOptions{.tamper_publics = true});
        auto r = f.backend()->prove_block(f.block_input("L1"));
        REQUIRE_FALSE(r.has_value());
        CHECK(has(r.error(), "differ from the emulator stream"));
    }
    SECTION("local stream of another block") {
        RemoteFixture f("remote_wrong_slots");
        BlockInput in = f.block_input("L1", "L2");
        in.block_number = decode(read_slots_file(f.d / "L1.slots").value(), f.client.chain_id)->terminal.number;
        auto r = f.backend()->prove_block(in);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message == "block proof publics differ from the emulator stream");
    }
}

TEST_CASE("remote zisk: a failed job reports the server's error and log tail", "[remote][fakezisk]") {
    RemoteFixture f("remote_failed", StubOptions{.fail_block = true});
    auto r = f.backend()->prove_block(f.block_input("L1"));
    REQUIRE_FALSE(r.has_value());
    CHECK(has(r.error(), "failed: cargo-zisk exited 1"));
    CHECK(has(r.error(), "stub log tail"));
}

TEST_CASE("remote zisk: a job that never finishes times out", "[remote][fakezisk]") {
    RemoteFixture f("remote_timeout", StubOptions{.never_done = true});
    f.client.zisk_timeout = std::chrono::seconds(1);
    const auto t0 = std::chrono::steady_clock::now();
    auto r = f.backend()->prove_block(f.block_input("L1"));
    REQUIRE_FALSE(r.has_value());
    CHECK(has(r.error(), "timed out after 1 s"));
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(10));
}

TEST_CASE("remote zisk: a stop request ends the poll", "[remote][fakezisk]") {
    RemoteFixture f("remote_stop", StubOptions{.never_done = true});
    std::atomic<int> calls{0};
    f.client.stop = [&] { return ++calls > 50; };
    auto r = f.backend()->prove_block(f.block_input("L1"));
    REQUIRE_FALSE(r.has_value());
    CHECK(has(r.error(), "interrupted"));
}

TEST_CASE("remote zisk: a dropped post is retried and proves once", "[remote][fakezisk]") {
    RemoteFixture f("remote_idem", StubOptions{.drop_posts = 1});
    auto be = f.backend();
    auto a = be->prove_block(f.block_input("L1"));
    REQUIRE(a.has_value());
    CHECK(f.server->posts == 2);
    CHECK(f.server->proves == 1);
    auto b = be->prove_block(f.block_input("L1"));
    REQUIRE(b.has_value());
    CHECK(b->remote_job == a->remote_job);
    CHECK(f.server->posts == 3);
    CHECK(f.server->proves == 1);
}

TEST_CASE("remote zisk: a server restart mid-poll is survived", "[remote][fakezisk]") {
    RemoteFixture f("remote_restart", StubOptions{.restart_at_poll = 1});
    auto a = f.backend()->prove_block(f.block_input("L1"));
    REQUIRE(a.has_value());
    CHECK(to_hex(a->publics) == block_hex("L1"));
    CHECK(f.server->proves == 2);
    CHECK(f.server->polls >= 3);
}

TEST_CASE("remote zisk: non-loopback URLs are refused", "[remote]") {
    for (const char* u : {"http://127.0.0.1:8080", "http://localhost:8080", "http://127.1.2.3:9", "http://[::1]:8080/"})
        CHECK(check_prover_url(u, false).has_value());
    for (const char* u : {"http://10.0.0.1:8080", "http://gpu.example.org:8080", "http://192.0.2.1"}) {
        auto r = check_prover_url(u, false);
        REQUIRE_FALSE(r.has_value());
        CHECK(has(r.error(), "not loopback"));
        CHECK(check_prover_url(u, true).has_value());
    }
    for (const char* u : {"https://127.0.0.1:8080", "http://127.0.0.1:8080/v1", "http://user@127.0.0.1", "http://127.0.0.1:0", "127.0.0.1:8080"})
        CHECK_FALSE(check_prover_url(u, true).has_value());
    BackendConfig c;
    std::map<std::string, std::string> opt{{"--test-keys", "1"}, {"--prover-url", "http://127.0.0.1:8080"}};
    CHECK_FALSE(apply_backend_flags(opt, "mock", c).has_value());
    std::map<std::string, std::string> zopt{{"--program-vk", to_hex(sha("a"))}, {"--root-c", to_hex(sha("b"))},
                                            {"--recurser-vk", to_hex(sha("c"))}, {"--prover-url", "http://10.1.1.1:8080"}};
    auto r = apply_backend_flags(zopt, "zisk", c);
    REQUIRE_FALSE(r.has_value());
    CHECK(has(r.error(), "prover_tunnel.sh"));
    zopt["--prover-url-allow-remote"] = "1";
    zopt["--prover-poll-ms"] = "250";
    REQUIRE(apply_backend_flags(zopt, "zisk", c).has_value());
    CHECK(c.prover_url == "http://10.1.1.1:8080");
    CHECK(c.prover_poll == std::chrono::milliseconds(250));
}

TEST_CASE("remote zisk: construction checks the server keys and ELF", "[remote][fakezisk]") {
    RemoteFixture f("remote_keys");
    SECTION("program VK") {
        f.client.program_vk[0] ^= 1;
        auto b = make_backend("zisk", f.client);
        REQUIRE_FALSE(b.has_value());
        CHECK(has(b.error(), "programVK differs"));
    }
    SECTION("ELF") {
        put(f.d / "other.elf", "another elf");
        f.client.guest_elf = f.d / "other.elf";
        auto b = make_backend("zisk", f.client);
        REQUIRE_FALSE(b.has_value());
        CHECK(has(b.error(), "guest ELF sha256"));
    }
    SECTION("ELF by keys.json hash only") {
        f.client.guest_elf.clear();
        f.client.guest_elf_sha256 = sha(kElfText);
        CHECK(make_backend("zisk", f.client).has_value());
    }
    SECTION("no server: connection refused until the retry window ends") {
        f.client.prover_url = "http://127.0.0.1:1";
        f.client.prover_retry = std::chrono::seconds(1);
        auto b = make_backend("zisk", f.client);
        REQUIRE_FALSE(b.has_value());
        CHECK(has(b.error(), "cannot connect"));
    }
}

TEST_CASE("remote zisk: each prover is checked against its own keys", "[remote][fakezisk]") {
    StubOptions o;
    RemoteFixture base("remote_provers_keys");
    const json zisk_keys = {{"programVK", to_hex(base.client.program_vk)}, {"rootC", to_hex(base.client.root_c)},
                            {"recurserVK", to_hex(base.client.recurser_vk)}};
    const std::string elf = to_hex(sha(kElfText));
    SECTION("a prover entry without keys does not borrow the zisk keys") {
        o.health_provers = json::array({{{"name", "zisk"}, {"tool", "fake"}, {"keys", zisk_keys}, {"guestElfSha256", elf}},
                                        {{"name", "airbender"}, {"tool", "airbender 0.1"}}});
        RemoteFixture f("remote_provers_nokeys", o);
        f.client.prover = "airbender";
        auto b = make_backend("zisk", f.client);
        REQUIRE_FALSE(b.has_value());
        CHECK(has(b.error(), "publishes no keys of its own for prover 'airbender'"));
    }
    SECTION("a prover's own keys must match") {
        json other = zisk_keys;
        other["programVK"] = to_hex(sha("airbender program"));
        o.health_provers = json::array({{{"name", "zisk"}, {"tool", "fake"}, {"keys", zisk_keys}, {"guestElfSha256", elf}},
                                        {{"name", "airbender"}, {"tool", "airbender 0.1"}, {"keys", other}, {"guestElfSha256", elf}}});
        RemoteFixture f("remote_provers_other", o);
        f.client.prover = "airbender";
        auto b = make_backend("zisk", f.client);
        REQUIRE_FALSE(b.has_value());
        CHECK(has(b.error(), "programVK differs"));
        f.client.prover = "zisk";
        CHECK(make_backend("zisk", f.client).has_value());
    }
    SECTION("a real tool of another ZisK version is refused") {
        o.health_tool = "cargo-zisk 1.4.1";
        RemoteFixture f("remote_provers_version", o);
        auto b = make_backend("zisk", f.client);
        REQUIRE_FALSE(b.has_value());
        CHECK(has(b.error(), "is not ZisK 1.4.0-alpha"));
    }
    SECTION("inputs from another prover are refused before the round trip") {
        auto be = base.backend();
        auto a = be->prove_block(base.block_input("L1"));
        auto c = be->prove_block(base.block_input("L2"));
        REQUIRE(a.has_value());
        REQUIRE(c.has_value());
        a->prover = "airbender";
        auto fd = be->fold(*a, *c);
        REQUIRE_FALSE(fd.has_value());
        CHECK(has(fd.error(), "comes from prover 'airbender'"));
    }
}

TEST_CASE("remote zisk: ZisK input frame round trip", "[remote]") {
    CHECK(unframe_zisk_input(frame("MFBD-abc")).value() == "MFBD-abc");
    CHECK(unframe_zisk_input(frame("MFBD-abcdefghi")).value() == "MFBD-abcdefghi");
    std::string bad = frame("MFBD-ab");
    bad.back() = 'x';
    CHECK_FALSE(unframe_zisk_input(bad).has_value());
    CHECK_FALSE(unframe_zisk_input(frame("MFBD-abc").substr(0, 8)).has_value());
    CHECK_FALSE(unframe_zisk_input("short").has_value());
}

TEST_CASE("remote zisk: the stub enforces the content types and loopback Host the client sends", "[remote][fakezisk]") {
    RemoteFixture f("remote_headers");
    const HttpUrl u = parse_prover_url(f.server->url()).value();
    auto bad = http_request(u, "POST", "/v1/fold", "text/plain", "{}", HttpLimits{});
    REQUIRE(bad.has_value());
    CHECK(bad->status == 415);
    auto ok = http_request(u, "GET", "/v1/health", "", "", HttpLimits{});
    REQUIRE(ok.has_value());
    CHECK(ok->status == 200);
    auto be = f.backend();
    auto a = be->prove_block(f.block_input("L1"));
    REQUIRE(a.has_value());
    REQUIRE(be->verify(*a).has_value());
    REQUIRE(be->verify(*a).has_value());
    CHECK(f.server->verifies == 2);
}

namespace {

struct RawServer {
    int lfd = -1;
    uint16_t port = 0;
    std::atomic<bool> stop{false};
    std::atomic<int> conns{0};
    std::function<void(int fd, int n)> handler;
    std::thread th;

    explicit RawServer(std::function<void(int fd, int n)> h) : handler(std::move(h)) {
        lfd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(::bind(lfd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
        REQUIRE(::listen(lfd, 16) == 0);
        socklen_t len = sizeof a;
        ::getsockname(lfd, reinterpret_cast<sockaddr*>(&a), &len);
        port = ntohs(a.sin_port);
        th = std::thread([this] {
            while (!stop) {
                pollfd p{lfd, POLLIN, 0};
                if (::poll(&p, 1, 20) != 1) continue;
                const int c = ::accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
                if (c < 0) continue;
                std::string head;
                char ch;
                while (head.find("\r\n\r\n") == std::string::npos && ::recv(c, &ch, 1, 0) == 1) head.push_back(ch);
                handler(c, ++conns);
                ::close(c);
            }
        });
    }
    ~RawServer() {
        stop = true;
        th.join();
        ::close(lfd);
    }
    HttpUrl url() const { return {"127.0.0.1", port}; }
    std::string url_text() const { return "http://127.0.0.1:" + std::to_string(port); }
};

void send_text(int fd, const std::string& s) {
    for (size_t off = 0; off < s.size();) {
        const ssize_t n = ::send(fd, s.data() + off, s.size() - off, MSG_NOSIGNAL);
        if (n <= 0) return;
        off += static_cast<size_t>(n);
    }
}

std::expected<HttpReply, HttpFailure> get(const RawServer& s, HttpLimits l = {}) {
    return http_request(s.url(), "GET", "/v1/health", "", "", l);
}

bool fails_with(const std::expected<HttpReply, HttpFailure>& r, std::string_view what) {
    INFO((r ? "status " + std::to_string(r->status) : r.error().message));
    return !r && r.error().message.find(what) != std::string::npos;
}

}  // namespace

TEST_CASE("remote http: reply caps, framing and timeouts", "[remote]") {
    HttpLimits small;
    small.timeout = std::chrono::seconds(5);
    small.max_body = 1024;
    SECTION("Content-Length above the cap is refused before the body") {
        RawServer s([](int fd, int) {
            send_text(fd, "HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\n\r\n");
            std::this_thread::sleep_for(std::chrono::seconds(3));
        });
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(fails_with(get(s, small), "exceeds the cap of 1024"));
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds(2));
    }
    SECTION("a body without Content-Length past the cap") {
        RawServer s([](int fd, int) { send_text(fd, "HTTP/1.1 200 OK\r\n\r\n" + std::string(4096, 'x')); });
        CHECK(fails_with(get(s, small), "exceeds the cap"));
    }
    SECTION("a truncated body") {
        RawServer s([](int fd, int) { send_text(fd, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789"); });
        CHECK(fails_with(get(s, small), "closed before a complete reply"));
    }
    SECTION("a body longer than its Content-Length") {
        RawServer s([](int fd, int) { send_text(fd, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n0123"); });
        CHECK(fails_with(get(s, small), "longer than its Content-Length"));
    }
    SECTION("chunked replies are refused") {
        RawServer s([](int fd, int) { send_text(fd, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"); });
        CHECK(fails_with(get(s, small), "Transfer-Encoding"));
    }
    SECTION("a silent server times out") {
        RawServer s([](int, int) { std::this_thread::sleep_for(std::chrono::seconds(2)); });
        HttpLimits l = small;
        l.timeout = std::chrono::milliseconds(300);
        CHECK(fails_with(get(s, l), "timed out"));
    }
    SECTION("a stop request ends the wait within 250 ms slices") {
        RawServer s([](int, int) { std::this_thread::sleep_for(std::chrono::seconds(2)); });
        HttpLimits l = small;
        const auto t0 = std::chrono::steady_clock::now();
        l.stop = [&] { return std::chrono::steady_clock::now() - t0 > std::chrono::milliseconds(200); };
        auto r = get(s, l);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().stopped);
        CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(1000));
    }
    SECTION("headers over 64 KiB") {
        RawServer s([](int fd, int) { send_text(fd, "HTTP/1.1 200 OK\r\nX: " + std::string(70000, 'x') + "\r\n\r\n"); });
        CHECK(fails_with(get(s, small), "exceed 64 KiB"));
    }
    SECTION("bad status lines") {
        for (const char* line : {"HTTP/1.1 20 OK", "HTTP/1.1 200OK", "HTTP/1.1 2x0 OK", "HTTP/2 200 OK", "ICY 200 OK"}) {
            RawServer s([line](int fd, int) { send_text(fd, std::string(line) + "\r\nContent-Length: 0\r\n\r\n"); });
            CHECK(fails_with(get(s, small), "bad status line"));
        }
    }
    SECTION("an early 413 during an upload is that status") {
        RawServer s([](int fd, int) { send_text(fd, "HTTP/1.1 413 X\r\nContent-Length: 17\r\n\r\n{\"error\":\"large\"}"); });
        const std::string body(32u << 20, 'm');
        auto r = http_request(s.url(), "POST", "/v1/block", "application/octet-stream", body, small);
        REQUIRE(r.has_value());
        CHECK(r->status == 413);
    }
    SECTION("the Host header is loopback even for an allowed remote URL") {
        std::string seen;
        RawServer s([&](int fd, int) { send_text(fd, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); });
        CHECK(host_header(HttpUrl{"10.0.0.5", 8080}) == "127.0.0.1:8080");
        CHECK(host_header(HttpUrl{"::1", 8080}) == "127.0.0.1:8080");
        CHECK(host_header(HttpUrl{"localhost", 9}) == "localhost:9");
    }
}

TEST_CASE("remote zisk: 5xx is retried, 4xx is not", "[remote]") {
    BackendConfig c;
    c.program_vk = sha("a");
    c.root_c = sha("b");
    c.recurser_vk = sha("c");
    c.guest_elf_sha256 = sha(kElfText);
    c.work_dir = fs::path(ROLLUP_TEST_TMP) / "remote_retry";
    c.prover_poll = std::chrono::milliseconds(10);
    c.prover_retry = std::chrono::seconds(5);
    c.remote_no_local_inspect = true;
    const json health{{"tool", "fake"}, {"hardwareId", "h"}, {"guestElfSha256", to_hex(sha(kElfText))},
                      {"keys", {{"programVK", to_hex(sha("a"))}, {"rootC", to_hex(sha("b"))}, {"recurserVK", to_hex(sha("c"))}}}};
    SECTION("503 then 200") {
        RawServer s([&](int fd, int n) {
            const std::string b = n == 1 ? "{\"error\":\"busy\"}" : health.dump();
            send_text(fd, std::string(n == 1 ? "HTTP/1.1 503 X" : "HTTP/1.1 200 OK") + "\r\nContent-Length: " +
                              std::to_string(b.size()) + "\r\n\r\n" + b);
        });
        c.prover_url = s.url_text();
        auto b = make_backend("zisk", c);
        INFO((b ? "" : b.error().message));
        CHECK(b.has_value());
        CHECK(s.conns == 2);
    }
    SECTION("400 once") {
        RawServer s([&](int fd, int) { send_text(fd, "HTTP/1.1 400 X\r\nContent-Length: 15\r\n\r\n{\"error\":\"no\"}\n"); });
        c.prover_url = s.url_text();
        auto b = make_backend("zisk", c);
        REQUIRE_FALSE(b.has_value());
        CHECK(has(b.error(), "HTTP 400: no"));
        CHECK(s.conns == 1);
    }
    SECTION("health without tool or hardwareId") {
        for (const char* drop : {"tool", "hardwareId", "guestElfSha256"}) {
            json h = health;
            h[drop] = nullptr;
            RawServer s([&](int fd, int) {
                const std::string b = h.dump();
                send_text(fd, "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(b.size()) + "\r\n\r\n" + b);
            });
            c.prover_url = s.url_text();
            auto b = make_backend("zisk", c);
            REQUIRE_FALSE(b.has_value());
            CHECK(has(b.error(), std::string("health has no ") + drop));
        }
    }
}

TEST_CASE("remote zisk: tampered results are refused", "[remote][fakezisk]") {
    struct Case {
        std::string tamper, kind, stage, error;
    };
    for (const Case& t : std::vector<Case>{
             {"vk", "block", "block", "block proof program VK differs from the configured program VK"},
             {"rootc", "block", "block", "block proof rootC differs from the configured rootC"},
             {"kind", "block", "block", "remote block proof result is a fold artifact"},
             {"aggregate", "block", "block", "remote block proof result is a block artifact"},
             {"sha", "block", "block", "does not match its proofSha256"},
             {"vk", "fold", "fold", "fold proof keys differ from the configured recurser VK"},
             {"aggregate", "fold", "fold", "remote fold result is a fold artifact"},
             {"publics", "fold", "fold", "fold proof publics differ from the C++ fold rule"},
             {"calldata_pv", "wrap", "wrap", "remote calldata publicValues differ from the artifact publics"},
             {"calldata_words", "wrap", "wrap", "remote calldata: pilfflonk proof is not 211 (blake3) or 69 (poseidon1) words"},
         }) {
        DYNAMIC_SECTION(t.tamper << " on " << t.kind) {
            StubOptions o;
            o.tamper = t.tamper == "publics" ? "" : t.tamper;
            o.tamper_publics = t.tamper == "publics";
            o.tamper_kind = t.kind;
            RemoteFixture f("remote_tamper_" + t.tamper + "_" + t.kind, o);
            auto be = f.backend();
            Result<ProofArtifact> r = be->prove_block(f.block_input("L1"));
            if (t.stage != "block") {
                REQUIRE(r.has_value());
                auto l2 = be->prove_block(f.block_input("L2"));
                REQUIRE(l2.has_value());
                r = be->fold(*r, *l2);
                if (t.stage == "wrap") {
                    REQUIRE(r.has_value());
                    r = be->wrap(*r, "pilfflonk");
                }
            }
            REQUIRE_FALSE(r.has_value());
            CHECK(has(r.error(), t.error));
        }
    }
}

TEST_CASE("remote zisk: verify replies are checked", "[remote][fakezisk]") {
    for (const char* mode : {"fail", "kind", "job"}) {
        DYNAMIC_SECTION(mode) {
            RemoteFixture f(std::string("remote_verify_") + mode, StubOptions{.verify_reply = mode});
            auto be = f.backend();
            auto a = be->prove_block(f.block_input("L1"));
            REQUIRE(a.has_value());
            auto v = be->verify(*a);
            REQUIRE_FALSE(v.has_value());
            CHECK(has(v.error(), std::string(mode) == "fail" ? "failed: no reason" : "another job or kind"));
        }
    }
}

TEST_CASE("remote zisk: local inspect of the fetched proof", "[remote][fakezisk]") {
    SECTION("a swapped proof with a matching sha passes without local inspect") {
        RemoteFixture f("remote_inspect_off", StubOptions{.tamper = "proof", .tamper_kind = "block"});
        auto a = f.backend()->prove_block(f.block_input("L1"));
        REQUIRE(a.has_value());
        CHECK(a->local_inspect == false);
    }
    SECTION("and fails with it") {
        RemoteFixture f("remote_inspect_on", StubOptions{.tamper = "proof", .tamper_kind = "block"});
        f.client.remote_no_local_inspect = false;
        f.client.zisk_host = ROLLUP_FAKE_ZISK;
        auto r = f.backend()->prove_block(f.block_input("L1"));
        REQUIRE_FALSE(r.has_value());
        CHECK(has(r.error(), "local inspect: proof publics differ"));
    }
    SECTION("the local inspect refuses a hash family other than the keys'") {
        RemoteFixture f("remote_inspect_hash");
        f.client.remote_no_local_inspect = false;
        f.client.zisk_host = ROLLUP_FAKE_ZISK;
        f.client.zisk_hash = "poseidon1";
        auto r = f.backend()->prove_block(f.block_input("L1"));
        REQUIRE_FALSE(r.has_value());
        CHECK(has(r.error(), "is a blake3 proof, the keys are poseidon1"));
    }
    SECTION("an honest server passes with it, and the manifest records it") {
        RemoteFixture f("remote_inspect_ok");
        f.client.remote_no_local_inspect = false;
        f.client.zisk_host = ROLLUP_FAKE_ZISK;
        auto be = f.backend();
        auto a = be->prove_block(f.block_input("L1"));
        REQUIRE(a.has_value());
        CHECK(a->local_inspect == true);
        auto b = be->prove_block(f.block_input("L2"));
        REQUIRE(b.has_value());
        auto fo = be->fold(*a, *b);
        REQUIRE(fo.has_value());
        CHECK(fo->local_inspect == true);
        CHECK(f.server->verifies == 1);
        ProofStore store(f.d / "store", f.client.chain_id);
        auto saved = store.save(*a);
        REQUIRE(saved.has_value());
        CHECK(json::parse(slurp(fs::path(saved->blob).replace_extension(".json")))["localInspect"] == true);
    }
}

TEST_CASE("remote zisk: a block proof without a slots file", "[remote][fakezisk]") {
    RemoteFixture f("remote_no_slots");
    BlockInput in = f.block_input("L1");
    in.block_number = decode(read_slots_file(f.d / "L1.slots").value(), f.client.chain_id)->terminal.number;
    in.slots_file.clear();
    auto a = f.backend()->prove_block(in);
    REQUIRE(a.has_value());
    CHECK(to_hex(a->publics) == block_hex("L1"));
    in.block_number = 0;
    auto r = f.backend()->prove_block(in);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().message == "remote block proof needs the block number");
}

TEST_CASE("remote zisk: URL edge cases", "[remote]") {
    for (const char* u : {"http://localhost.evil.com:8080", "http://127.0.0.1.evil.com:80", "http://[::ffff:127.0.0.1]:8080"}) {
        auto r = check_prover_url(u, false);
        REQUIRE_FALSE(r.has_value());
        CHECK(has(r.error(), "not loopback"));
    }
    auto r = check_prover_url("http://127.0.0.1:8080:9", true);
    REQUIRE_FALSE(r.has_value());
    CHECK(has(r.error(), "more than one ':'"));
}

TEST_CASE("remote zisk: a stored remoteJob must be a job id", "[remote][fakezisk]") {
    RemoteFixture f("remote_store_id");
    auto a = f.backend()->prove_block(f.block_input("L1"));
    REQUIRE(a.has_value());
    ProofStore store(f.d / "store", f.client.chain_id);
    auto saved = store.save(*a);
    REQUIRE(saved.has_value());
    const fs::path m = fs::path(saved->blob).replace_extension(".json");
    json j = json::parse(slurp(m));
    j["remoteJob"] = "../../etc";
    put(m, j.dump());
    const auto range = artifact_range(*a, f.client.chain_id).value();
    auto l = store.load("zisk", Stage::block, range.anchor.number, range.terminal.number);
    REQUIRE_FALSE(l.has_value());
    CHECK(has(l.error(), "remoteJob is not 64 lowercase hex"));
}

namespace {

// Reads one request head and its body; false on EOF or 1 s idle.
bool next_request(int fd, std::string* first_line = nullptr) {
    std::string head;
    char ch;
    while (head.find("\r\n\r\n") == std::string::npos) {
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 1000) != 1 || ::recv(fd, &ch, 1, 0) != 1) return false;
        head.push_back(ch);
    }
    if (first_line) *first_line = head.substr(0, head.find("\r\n"));
    const auto cl = head.find("Content-Length: ");
    size_t n = cl == std::string::npos ? 0 : std::stoul(head.substr(cl + 16));
    for (char buf[4096]; n > 0;) {
        const ssize_t got = ::recv(fd, buf, std::min(n, sizeof buf), 0);
        if (got <= 0) return false;
        n -= static_cast<size_t>(got);
    }
    return true;
}

void reply_ok(int fd, bool close = false) {
    send_text(fd, std::string("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n") + (close ? "Connection: close\r\n" : "") + "\r\nok");
}

}  // namespace

TEST_CASE("HttpSessionPool: stale retry, idle age, close and timeouts", "[remote][pool]") {
    HttpLimits l;
    l.timeout = std::chrono::seconds(5);
    std::atomic<int> served{0};
    auto post = [&](HttpSessionPool& pool, const HttpLimits& lim) {
        return pool.request("POST", "/v1/fold", "application/json", "", lim);
    };
    SECTION("a connection the server closed is retried once on a new one") {
        RawServer s([&](int fd, int) {
            ++served;
            reply_ok(fd);  // keep-alive reply, then the server drops it
        });
        HttpSessionPool pool(s.url());
        REQUIRE(post(pool, l).has_value());
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        auto r = post(pool, l);
        REQUIRE(r.has_value());
        CHECK(r->status == 200);
        CHECK(pool.connects() == 2);
        CHECK(served == 2);
    }
    SECTION("an idle connection older than the max age is not reused") {
        RawServer s([&](int fd, int) {
            ++served;
            reply_ok(fd);
            while (next_request(fd)) {
                ++served;
                reply_ok(fd);
            }
        });
        HttpSessionPool pool(s.url(), 2, std::chrono::milliseconds(100));
        REQUIRE(post(pool, l).has_value());
        REQUIRE(post(pool, l).has_value());
        CHECK(pool.connects() == 1);
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        REQUIRE(post(pool, l).has_value());
        CHECK(pool.connects() == 2);
        CHECK(served == 3);
    }
    SECTION("a Connection: close reply is not pooled") {
        RawServer s([&](int fd, int) {
            ++served;
            reply_ok(fd, true);
        });
        HttpSessionPool pool(s.url());
        REQUIRE(post(pool, l).has_value());
        REQUIRE(post(pool, l).has_value());
        CHECK(pool.connects() == 2);
        CHECK(served == 2);
    }
    SECTION("a reply timeout on a reused connection is not retried") {
        RawServer s([&](int fd, int n) {
            ++served;
            reply_ok(fd);
            if (n == 1 && next_request(fd)) {
                ++served;
                std::this_thread::sleep_for(std::chrono::milliseconds(800));
            }
        });
        HttpSessionPool pool(s.url());
        REQUIRE(post(pool, l).has_value());
        HttpLimits quick = l;
        quick.timeout = std::chrono::milliseconds(300);
        CHECK(fails_with(post(pool, quick), "timed out"));
        CHECK(pool.connects() == 1);
        CHECK(served == 2);
    }
    SECTION("a POST is not sent again after a reply byte") {
        RawServer s([&](int fd, int n) {
            ++served;
            reply_ok(fd);
            if (n == 1 && next_request(fd)) {
                ++served;
                send_text(fd, "HTTP/1.1 200 OK\r\nContent-Le");
            }
        });
        HttpSessionPool pool(s.url());
        REQUIRE(post(pool, l).has_value());
        CHECK(fails_with(post(pool, l), "closed before a complete reply"));
        CHECK(pool.connects() == 1);
        CHECK(served == 2);
    }
}
