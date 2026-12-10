// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <map>
#include <sstream>
#include <thread>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "driver.hpp"
#include "dump_source.hpp"
#include "file_source.hpp"
#include "keepalive_node.hpp"
#include "node_source.hpp"

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

constexpr uint64_t kN = 24294601;  // samples hold 24294600..24295852

fs::path samples() {
    const char* env = std::getenv("ROLLUP_SAMPLES_DIR");
    const std::string dir = env != nullptr && *env != '\0' ? env : ROLLUP_SAMPLES_DIR;
    if (dir.empty() || !fs::is_directory(dir)) SKIP("Chiado samples absent: set -DZILK_ROLLUP_SAMPLES_DIR=<dir> or env ROLLUP_SAMPLES_DIR (not in the repo)");
    return dir;
}

fs::path witness_generator() {
    const char* env = std::getenv("ROLLUP_WITNESS_GENERATOR");
    const std::string g = env != nullptr && *env != '\0' ? env : ROLLUP_WITNESS_GENERATOR;
    if (g.empty() || !fs::is_regular_file(g))
        SKIP("circom witness generator not built: run rollup/circuits/test/run_vectors.sh, then set ROLLUP_WITNESS_GENERATOR");
    return g;
}

BlockWitness sample(uint64_t n) {
    FileWitnessSource src(samples());
    auto w = src.fetch(n);
    REQUIRE(w.has_value());
    return std::move(*w);
}

std::string node_reply(uint64_t n, const BlockWitness& w) {
    json r = {{"block", n}, {"hash", to_hex(w.facts.hash)}, {"bytes", w.mfbd.size()}, {"witness", to_hex(w.mfbd)}};
    return json{{"jsonrpc", "2.0"}, {"id", 1}, {"result", r}}.dump();
}

constexpr const char* kNull = R"({"jsonrpc":"2.0","id":1,"result":null})";

// Answers every z6m_getWitness(n) with handler(n), over real HTTP on loopback.
class FakeNode {
public:
    explicit FakeNode(std::function<std::string(uint64_t)> handler) : handler_(std::move(handler)) {
        fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE(::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
        socklen_t len = sizeof a;
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &len);
        port_ = ntohs(a.sin_port);
        REQUIRE(::listen(fd_, 8) == 0);
        th_ = std::thread([this] {
            while (!stop_) {
                pollfd p{fd_, POLLIN, 0};
                if (::poll(&p, 1, 50) <= 0) continue;
                const int c = ::accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
                if (c < 0) continue;
                std::string req;
                char buf[4096];
                for (;;) {
                    const ssize_t k = ::recv(c, buf, sizeof buf, 0);
                    if (k <= 0) break;
                    req.append(buf, static_cast<size_t>(k));
                    const auto body = req.find("\r\n\r\n");
                    if (body != std::string::npos && req.find('}', body) != std::string::npos) break;
                }
                const auto at = req.find("\"params\":[");
                uint64_t n = 0;
                if (at != std::string::npos) n = std::strtoull(req.c_str() + at + 10, nullptr, 10);
                ++calls;
                if (req.find("z6m_getWitness") == std::string::npos) ++other_calls;
                const std::string body = handler_(n);
                const std::string http = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
                size_t sent = 0;
                while (sent < http.size()) {
                    const ssize_t k = ::send(c, http.data() + sent, http.size() - sent, MSG_NOSIGNAL);
                    if (k <= 0) break;
                    sent += static_cast<size_t>(k);
                }
                ::close(c);
            }
        });
    }
    ~FakeNode() {
        stop_ = true;
        th_.join();
        ::close(fd_);
    }
    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }
    std::atomic<unsigned> calls{0}, other_calls{0};

private:
    std::function<std::string(uint64_t)> handler_;
    int fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread th_;
};

class CannedTransport : public RpcTransport {
public:
    explicit CannedTransport(std::string body) : body_(std::move(body)) {}
    WitnessResult<std::string> call(std::string_view, std::string_view) override { return body_; }

private:
    std::string body_;
};

WitnessResult<BlockWitness> fetch_canned(const std::string& body, uint64_t n = kN) {
    NodeSourceOptions o;
    NodeWitnessSource src(std::make_shared<CannedTransport>(body), o);
    return src.fetch(n);
}

}  // namespace

TEST_CASE("node source serves an MFBD and facts over HTTP", "[node]") {
    const BlockWitness ref = sample(kN);
    FakeNode node([&](uint64_t n) { return n == kN ? node_reply(n, ref) : std::string(kNull); });
    NodeSourceOptions o;
    o.url = node.url();
    auto src = NodeWitnessSource::open(o);
    REQUIRE(src.has_value());
    CHECK((*src)->id() == "node");
    auto w = (*src)->fetch(kN);
    REQUIRE(w.has_value());
    CHECK(w->mfbd == ref.mfbd);
    CHECK(w->witness_json.empty());
    CHECK(w->facts.number == ref.facts.number);
    CHECK(w->facts.hash == ref.facts.hash);
    CHECK(w->facts.parent_hash == ref.facts.parent_hash);
    CHECK(w->facts.state_root == ref.facts.state_root);
    CHECK(w->facts.gas_used == ref.facts.gas_used);
    CHECK(w->facts.timestamp == ref.facts.timestamp);
    CHECK(w->facts.tx_count == ref.facts.tx_count);
    const unsigned before = node.calls.load();
    auto parent = (*src)->header(kN - 1);  // from the ancestors of the fetched MFBD
    REQUIRE(parent.has_value());
    CHECK(parent->number == kN - 1);
    CHECK(parent->hash == ref.facts.parent_hash);
    auto self = (*src)->header(kN);
    REQUIRE(self.has_value());
    CHECK(self->hash == ref.facts.hash);
    CHECK(self->state_root == ref.facts.state_root);
    CHECK(node.calls.load() == before);
    CHECK(node.other_calls.load() == 0);
}

TEST_CASE("node source reports a block outside the window and never falls back", "[node]") {
    FakeNode node([](uint64_t) { return std::string(kNull); });
    NodeSourceOptions o;
    o.url = node.url();
    auto src = NodeWitnessSource::open(o);
    REQUIRE(src.has_value());
    auto w = (*src)->fetch(kN);
    REQUIRE_FALSE(w.has_value());
    CHECK(w.error().kind == WitnessErrorKind::null_result);
    CHECK(w.error().message.find("not retained by the node") != std::string::npos);
    CHECK(w.error().message.find("no fallback") != std::string::npos);
    auto h = (*src)->header(kN - 1);
    CHECK_FALSE(h.has_value());
    CHECK(node.other_calls.load() == 0);
}

TEST_CASE("node source refuses an unreachable node and a JSON-RPC error", "[node]") {
    NodeSourceOptions o;
    o.url = "http://127.0.0.1:1";  // nothing listens
    o.max_attempts = 1;
    auto src = NodeWitnessSource::open(o);
    REQUIRE(src.has_value());
    auto w = (*src)->fetch(kN);
    REQUIRE_FALSE(w.has_value());
    CHECK(w.error().kind == WitnessErrorKind::unreachable);
    auto e = fetch_canned(R"({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no witness source"}})");
    REQUIRE_FALSE(e.has_value());
    CHECK(e.error().kind == WitnessErrorKind::rpc_error);
}

TEST_CASE("node source rejects malformed responses", "[node]") {
    const BlockWitness ref = sample(kN);
    const json good = json::parse(node_reply(kN, ref));
    auto with = [&](const std::function<void(json&)>& edit) {
        json j = good;
        edit(j["result"]);
        return j.dump();
    };
    auto bad = [&](const std::string& body, const std::string& why) {
        INFO(why);
        auto r = fetch_canned(body);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == WitnessErrorKind::bad_json);
    };
    bad("not json", "non-JSON");
    bad("[1,2]", "not an object");
    bad(R"({"jsonrpc":"2.0","id":1,"result":"0x00"})", "result is a string");
    bad(with([](json& r) { r.erase("witness"); }), "no witness");
    bad(with([](json& r) { r["witness"] = "0xzz"; }), "witness not hex");
    bad(with([](json& r) { r["witness"] = "0x"; }), "empty witness");
    bad(with([](json& r) { r["bytes"] = r["bytes"].get<uint64_t>() + 1; }), "length differs");
    bad(with([](json& r) { r["block"] = kN + 1; }), "wrong block");
    bad(with([](json& r) { r["hash"] = "0x" + std::string(64, '1'); }), "node hash differs");
    bad(with([](json& r) { r["hash"] = "0x12"; }), "short hash");
    bad(with([](json& r) {
            r["witness"] = "0x" + std::string(2 * 64, '0');
            r["bytes"] = 64;
        }),
        "not an MFBD");
    bad(with([&](json& r) {
            std::vector<uint8_t> cut(ref.mfbd.begin(), ref.mfbd.begin() + static_cast<std::ptrdiff_t>(ref.mfbd.size() / 2));
            r["witness"] = to_hex(cut);
            r["bytes"] = cut.size();
        }),
        "truncated MFBD");
    auto other = fetch_canned(node_reply(kN, ref), kN + 5);  // a node answering for the wrong block
    REQUIRE_FALSE(other.has_value());
    CHECK(other.error().kind == WitnessErrorKind::bad_json);
}

TEST_CASE("mfbd_facts reads the block and its parent", "[node]") {
    const BlockWitness ref = sample(kN);
    auto f = mfbd_facts(ref.mfbd);
    REQUIRE(f.has_value());
    CHECK(f->block.hash == ref.facts.hash);
    CHECK(f->parent.number == kN - 1);
    CHECK(f->parent.hash == ref.facts.parent_hash);
    auto m = ref.mfbd;
    m[4] ^= 1;  // envelope version
    CHECK_FALSE(mfbd_facts(m).has_value());
    CHECK_FALSE(mfbd_facts({}).has_value());
}

TEST_CASE("FileWitnessSource reads an MFBD-only entry", "[node][file]") {
    const BlockWitness ref = sample(kN);
    const fs::path d = fs::path(ROLLUP_DRIVER_TMP) / "mfbd_dir";
    fs::remove_all(d);
    fs::create_directories(d / std::to_string(kN));
    std::ofstream(d / std::to_string(kN) / "block.mfbd", std::ios::binary).write(reinterpret_cast<const char*>(ref.mfbd.data()), static_cast<std::streamsize>(ref.mfbd.size()));
    FileWitnessSource src(d);
    auto w = src.fetch(kN);
    REQUIRE(w.has_value());
    CHECK(w->mfbd == ref.mfbd);
    CHECK(w->witness_json.empty());
    CHECK(w->facts.hash == ref.facts.hash);
    auto parent = src.header(kN - 1);  // from the next entry's ancestors
    REQUIRE(parent.has_value());
    CHECK(parent->hash == ref.facts.parent_hash);
    CHECK_FALSE(src.fetch(kN + 1).has_value());
}

namespace {

std::string slurp_text(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

fs::path script(const fs::path& dir, const std::string& body) {
    const fs::path p = dir / "guest.sh";
    std::ofstream(p) << "#!/bin/sh\n" << body << "\n";
    chmod(p.c_str(), 0755);
    return p;
}

struct Run {
    int code;
    std::string out, err;
};

Run cli(const std::vector<std::string>& args) {
    std::ostringstream o, e;
    const int code = run_cli(args, o, e);
    return {code, o.str(), e.str()};
}

std::vector<std::string> args(const fs::path& store, const fs::path& guest, uint64_t a, uint64_t b, std::vector<std::string> source) {
    std::vector<std::string> v = {"--chain", "chiado", "--from", std::to_string(a), "--to", std::to_string(b), "--backend", "mock", "--store",
                                  store.string(), "--guest-cmd", guest.string(), "--test-keys", "--witness-generator", witness_generator().string()};
    v.insert(v.end(), source.begin(), source.end());
    return v;
}

fs::path fresh(const std::string& name) {
    (void)samples();
    (void)witness_generator();
    const fs::path d = fs::path(ROLLUP_DRIVER_TMP) / name;
    fs::remove_all(d);
    fs::create_directories(d);
    return d;
}

}  // namespace

TEST_CASE("driver runs a range from a node and makes no other call", "[node][driver][cli]") {
    const BlockWitness w1 = sample(kN), w2 = sample(kN + 1);
    FakeNode node([&](uint64_t n) { return n == kN ? node_reply(n, w1) : n == kN + 1 ? node_reply(n, w2) : std::string(kNull); });
    const fs::path store = fresh("node_cli");
    const std::string body = "n=$(basename \"$(dirname \"$2\")\")\nexec " + std::string(ROLLUP_FAKE_GUEST) + " --mfbd \"$2\" --witness-json " + samples().string() +
                             "/$n/witness.json --out \"$6\" --chain-id \"$8\" " + kFakeGuestFlag + " 2>/dev/null";
    const fs::path guest = script(store, body);
    const Run r = cli(args(store, guest, kN, kN + 1, {"--node", node.url()}));
    INFO(r.err);
    REQUIRE(r.code == 0);
    const fs::path job = store / "10200" / "jobs" / "block" / std::to_string(kN);
    CHECK(slurp_text(job / "block.mfbd") == std::string(w1.mfbd.begin(), w1.mfbd.end()));
    CHECK_FALSE(fs::exists(job / "witness.json"));
    CHECK(json::parse(slurp_text(job / "facts.json"))["source"] == "node");
    CHECK(fs::exists(store / "10200" / "ranges" / (std::to_string(kN) + "-" + std::to_string(kN + 1)) / "calldata.json"));
    CHECK(node.other_calls.load() == 0);
}

TEST_CASE("driver stops with a clear error when the node misses a block", "[node][driver][cli]") {
    const BlockWitness w1 = sample(kN);
    FakeNode node([&](uint64_t n) { return n == kN ? node_reply(n, w1) : std::string(kNull); });
    const fs::path store = fresh("node_miss");
    const fs::path guest = script(store, "exit 1");
    const Run r = cli(args(store, guest, kN, kN + 1, {"--witness-source", "node", "--node", node.url()}));
    CHECK(r.code == 1);
    CHECK(r.err.find("not retained by the node") != std::string::npos);
    CHECK(r.err.find("block " + std::to_string(kN + 1)) != std::string::npos);
    CHECK_FALSE(fs::exists(store / "10200" / "ranges" / (std::to_string(kN) + "-" + std::to_string(kN + 1)) / "calldata.json"));
}

TEST_CASE("witness source flags are validated", "[node][cli]") {
    const fs::path store = fresh("node_flags");
    const fs::path guest = script(store, "exit 1");
    FakeNode node([](uint64_t) { return std::string(kNull); });
    auto err_of = [&](std::vector<std::string> src) { return cli(args(store, guest, kN, kN, std::move(src))); };
    CHECK(err_of({"--witness-source", "bogus"}).code == 2);
    CHECK(err_of({"--witness-source", "rpc", "--node", node.url()}).code == 2);
    CHECK(err_of({"--witness-source", "node", "--rpc", "http://127.0.0.1:1"}).code == 2);
    CHECK(err_of({"--witness-source", "dir"}).code == 2);
    CHECK(err_of({"--node", node.url(), "--witness-dir", store.string()}).code == 2);
    CHECK(err_of({"--node", "ftp://x"}).code == 1);
    const Run d = err_of({"--node", node.url()});
    CHECK(d.code == 1);
    CHECK(d.err.find("not retained by the node") != std::string::npos);
    const Run s = err_of({"--witness-source", "node", "--node", node.url()});
    CHECK(s.code == 1);
    CHECK(s.err.find("not retained by the node") != std::string::npos);
    CHECK(node.other_calls.load() == 0);
}

TEST_CASE("driver does not leak sockets into the guest child", "[node][driver][cli]") {
    const BlockWitness w1 = sample(kN);
    FakeNode node([&](uint64_t n) { return n == kN ? node_reply(n, w1) : std::string(kNull); });
    const fs::path store = fresh("node_fds");
    const fs::path marker = store / "fds.txt";
    const std::string body = "for f in /proc/$$/fd/*; do readlink \"$f\"; done > " + marker.string() + "\nn=$(basename \"$(dirname \"$2\")\")\nexec " +
                             std::string(ROLLUP_FAKE_GUEST) + " --mfbd \"$2\" --witness-json " + samples().string() +
                             "/$n/witness.json --out \"$6\" --chain-id \"$8\" " + kFakeGuestFlag + " 2>/dev/null";
    const fs::path guest = script(store, body);
    const Run r = cli(args(store, guest, kN, kN, {"--node", node.url()}));
    INFO(r.err);
    REQUIRE(r.code == 0);
    std::ifstream in(marker);
    std::string all((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    CHECK_FALSE(all.empty());
    CHECK(all.find("socket:") == std::string::npos);
}

TEST_CASE("witness phase does not stall behind idle keep-alive connections (W1)", "[node][driver][cli]") {
    // Node as in W1: 2 workers, 30 s idle hold, one worker pinned by a client posting every 200 ms.
    std::map<uint64_t, BlockWitness> w;
    for (uint64_t n = kN; n < kN + 6; ++n) w.emplace(n, sample(n));
    zilk::rollup::testnode::KeepAliveNode node(
        [&](const std::string& body) {
            const auto at = body.find("\"params\":[");
            if (body.find("z6m_getWitness") == std::string::npos || at == std::string::npos) return std::string(R"({"jsonrpc":"2.0","id":1,"result":true})");
            const uint64_t n = std::strtoull(body.c_str() + at + 10, nullptr, 10);
            const auto it = w.find(n);
            return it == w.end() ? std::string(kNull) : node_reply(n, it->second);
        },
        2, 30, 0, 200);
    REQUIRE(node.ok());
    std::this_thread::sleep_for(std::chrono::milliseconds(300));  // the poster holds its worker
    const fs::path store = fresh("node_keepalive");
    const std::string body = "n=$(basename \"$(dirname \"$2\")\")\nexec " + std::string(ROLLUP_FAKE_GUEST) + " --mfbd \"$2\" --witness-json " + samples().string() +
                             "/$n/witness.json --out \"$6\" --chain-id \"$8\" " + kFakeGuestFlag + " 2>/dev/null";
    const fs::path guest = script(store, body);
    const auto t0 = std::chrono::steady_clock::now();
    const Run r = cli(args(store, guest, kN, kN + 5, {"--node", node.url(), "--rpc-concurrency", "4", "--stop-after", "block"}));
    const auto secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    INFO(r.err);
    REQUIRE(r.code == 0);
    CHECK(secs < 20.0);  // was 30 s per queued connection before the fix
    unsigned fetch_events = 0;
    std::ifstream ev(store / "events.jsonl");
    for (std::string line; std::getline(ev, line);) {
        const json e = json::parse(line);
        if (e.value("kind", "") != "witness" || e.value("result", "") != "done") continue;
        ++fetch_events;
        CHECK(e["witnessFetchMs"].get<uint64_t>() < 10000);
        CHECK(e["fetchedBytes"].get<uint64_t>() > 0);
    }
    CHECK(fetch_events == 6);
}

namespace {

void put_mfbd(const fs::path& dir, uint64_t n, const BlockWitness& w) {
    std::ofstream(dir / (std::to_string(n) + ".mfbd"), std::ios::binary)
        .write(reinterpret_cast<const char*>(w.mfbd.data()), static_cast<std::streamsize>(w.mfbd.size()));
}

std::string index_line(uint64_t n, const std::string& hash, uint64_t bytes) {
    return json{{"block", n}, {"hash", hash}, {"bytes", bytes}, {"asm_us", 1}, {"dump_us", 1}, {"unix_ms", 1}}.dump() + "\n";
}

void append(const fs::path& dir, const std::string& text) { std::ofstream(dir / "index.jsonl", std::ios::app) << text << std::flush; }

DumpSourceOptions dump_opts(const fs::path& dir) {
    DumpSourceOptions o;
    o.dir = dir;
    o.wait = std::chrono::milliseconds(3000);
    o.poll = std::chrono::milliseconds(10);
    return o;
}

}  // namespace

TEST_CASE("dump source tails the index, waits for new blocks and re-reads on a hash change", "[node][dump]") {
    const BlockWitness w0 = sample(kN), w1 = sample(kN + 1);
    const fs::path d = fresh("dump_src");
    put_mfbd(d, kN, w0);
    put_mfbd(d, kN + 1, w1);
    const std::string l1 = index_line(kN + 1, to_hex(w1.facts.hash), w1.mfbd.size());
    append(d, index_line(kN, to_hex(w0.facts.hash), w0.mfbd.size()) + l1.substr(0, 20));  // partial last line
    REQUIRE(DumpWitnessSource::is_dump_dir(d));
    DumpWitnessSource src(dump_opts(d));
    auto a = src.fetch(kN);
    REQUIRE(a.has_value());
    CHECK(a->mfbd == w0.mfbd);
    CHECK(a->source.empty());
    auto h = src.header(kN - 1);  // the parent comes from the dumped child
    REQUIRE(h.has_value());
    CHECK(h->hash == w0.facts.parent_hash);

    std::thread late([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        append(d, l1.substr(20));
    });
    auto b = src.fetch(kN + 1);
    late.join();
    REQUIRE(b.has_value());
    CHECK(b->facts.hash == w1.facts.hash);
    CHECK(b->wait_seconds >= 0.1);

    // A reorg line names a hash the file does not hold yet: the source re-reads until they agree.
    const std::string other = "0x" + std::string(64, 'a');
    append(d, index_line(kN, other, w0.mfbd.size()));
    std::thread fix([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        append(d, index_line(kN, to_hex(w0.facts.hash), w0.mfbd.size()));
    });
    auto c = src.fetch(kN);
    fix.join();
    REQUIRE(c.has_value());
    CHECK(c->facts.hash == w0.facts.hash);

    append(d, index_line(kN + 1, to_hex(w1.facts.hash), w1.mfbd.size() + 1));
    auto bad = src.fetch(kN + 1);
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error().message.find("the index says") != std::string::npos);

    append(d, "not json\n" + json{{"block", kN}, {"removed", true}}.dump() + "\n");
    auto gone = src.fetch(kN);
    REQUIRE_FALSE(gone.has_value());
    CHECK(gone.error().message.find("outside the dump keep window") != std::string::npos);
    CHECK(gone.error().message.find("no fallback") != std::string::npos);
}

TEST_CASE("dump source gives up on a block never dumped and falls back to the node", "[node][dump]") {
    const BlockWitness w0 = sample(kN);
    const fs::path d = fresh("dump_wait");
    append(d, index_line(kN - 5, "0x" + std::string(64, 'b'), 1));
    FakeNode node([&](uint64_t n) { return n == kN ? node_reply(n, w0) : std::string(kNull); });
    auto o = dump_opts(d);
    o.wait = std::chrono::milliseconds(300);
    DumpWitnessSource src(o, [&]() -> WitnessResult<std::unique_ptr<WitnessSource>> {
        NodeSourceOptions no;
        no.url = node.url();
        auto r = NodeWitnessSource::open(no);
        if (!r) return std::unexpected(r.error());
        return std::unique_ptr<WitnessSource>(std::move(*r));
    });
    const auto t0 = std::chrono::steady_clock::now();
    auto w = src.fetch(kN);
    REQUIRE(w.has_value());
    CHECK(std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(300));
    CHECK(w->source == "node");
    CHECK(w->mfbd == w0.mfbd);
}

TEST_CASE("dump source waits for a reorg-removed tip and drops its cached refs", "[node][dump]") {
    const BlockWitness w0 = sample(kN), w1 = sample(kN + 1);
    const fs::path d = fresh("dump_removed_tip");
    put_mfbd(d, kN, w0);
    put_mfbd(d, kN + 1, w1);
    append(d, index_line(kN, to_hex(w0.facts.hash), w0.mfbd.size()) + index_line(kN + 1, to_hex(w1.facts.hash), w1.mfbd.size()));
    DumpWitnessSource src(dump_opts(d));
    REQUIRE(src.fetch(kN + 1).has_value());
    append(d, json{{"block", kN + 1}, {"removed", true}}.dump() + "\n");
    CHECK_FALSE(src.header(kN + 1).has_value());  // no stale cached ref
    std::thread redump([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        append(d, index_line(kN + 1, to_hex(w1.facts.hash), w1.mfbd.size()));
    });
    auto b = src.fetch(kN + 1);
    redump.join();
    REQUIRE(b.has_value());
    CHECK(b->source.empty());
    CHECK(b->wait_seconds >= 0.1);
}

TEST_CASE("dump source falls back to the node for a missing or wrong file", "[node][dump]") {
    const BlockWitness w0 = sample(kN), w1 = sample(kN + 1);
    const fs::path d = fresh("dump_misread");
    put_mfbd(d, kN + 1, w1);
    append(d, index_line(kN, to_hex(w0.facts.hash), w0.mfbd.size()) + index_line(kN + 1, to_hex(w1.facts.hash), w1.mfbd.size() + 1));
    FakeNode node([&](uint64_t n) { return n == kN ? node_reply(n, w0) : n == kN + 1 ? node_reply(n, w1) : std::string(kNull); });
    DumpWitnessSource src(dump_opts(d), [&]() -> WitnessResult<std::unique_ptr<WitnessSource>> {
        NodeSourceOptions no;
        no.url = node.url();
        auto r = NodeWitnessSource::open(no);
        if (!r) return std::unexpected(r.error());
        return std::unique_ptr<WitnessSource>(std::move(*r));
    });
    for (const uint64_t n : {kN, kN + 1}) {
        auto w = src.fetch(n);
        REQUIRE(w.has_value());
        CHECK(w->source == "node");
    }
}

TEST_CASE("dump source treats a block the node pruned silently as absent", "[node][dump]") {
    const BlockWitness w0 = sample(kN), w5 = sample(kN + 5);
    const fs::path d = fresh("dump_pruned");
    put_mfbd(d, kN + 5, w5);
    std::string lines = index_line(kN, to_hex(w0.facts.hash), w0.mfbd.size());
    for (uint64_t n = kN + 1; n < kN + 5; ++n) lines += index_line(n, "0x" + std::string(64, 'c'), 10);
    append(d, lines + index_line(kN + 5, to_hex(w5.facts.hash), w5.mfbd.size()));
    DumpIndex idx(d / "index.jsonl", 4);
    idx.refresh();
    CHECK(idx.window() == std::pair<uint64_t, uint64_t>{kN + 2, kN + 5});
    CHECK_FALSE(idx.entry(kN + 1).has_value());  // dropped with the window
    FakeNode node([&](uint64_t n) { return n == kN ? node_reply(n, w0) : std::string(kNull); });
    auto o = dump_opts(d);
    o.keep = 4;
    o.poll = std::chrono::milliseconds(50);
    DumpWitnessSource src(o, [&]() -> WitnessResult<std::unique_ptr<WitnessSource>> {
        NodeSourceOptions no;
        no.url = node.url();
        auto r = NodeWitnessSource::open(no);
        if (!r) return std::unexpected(r.error());
        return std::unique_ptr<WitnessSource>(std::move(*r));
    });
    auto t0 = std::chrono::steady_clock::now();
    auto w = src.fetch(kN);
    REQUIRE(w.has_value());
    CHECK(w->source == "node");
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::milliseconds(500));  // no misread retries
    t0 = std::chrono::steady_clock::now();
    CHECK_FALSE(src.fetch(kN + 3).has_value());  // in the window: retried, then the node
    CHECK(std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(50 * (DumpWitnessSource::kMaxMisreads - 1)));
    auto top = src.fetch(kN + 5);
    REQUIRE(top.has_value());
    CHECK(top->source.empty());
}

TEST_CASE("driver reads a node witness dump and falls back to the node below its window", "[node][dump][driver][cli]") {
    const BlockWitness w0 = sample(kN), w1 = sample(kN + 1);
    const fs::path d = fresh("dump_cli_dir");
    put_mfbd(d, kN + 1, w1);
    append(d, index_line(kN, to_hex(w0.facts.hash), w0.mfbd.size()) + json{{"block", kN}, {"removed", true}}.dump() + "\n" +
                  index_line(kN + 1, to_hex(w1.facts.hash), w1.mfbd.size()));
    FakeNode node([&](uint64_t n) { return n == kN ? node_reply(n, w0) : std::string(kNull); });
    const fs::path store = fresh("dump_cli");
    const std::string body = "n=$(basename \"$(dirname \"$2\")\")\nexec " + std::string(ROLLUP_FAKE_GUEST) + " --mfbd \"$2\" --witness-json " + samples().string() +
                             "/$n/witness.json --out \"$6\" --chain-id \"$8\" " + kFakeGuestFlag + " 2>/dev/null";
    const fs::path guest = script(store, body);
    const Run r = cli(args(store, guest, kN, kN + 1, {"--witness-source", "dir", "--witness-dir", d.string(), "--node", node.url(), "--stop-after", "block"}));
    INFO(r.err);
    REQUIRE(r.code == 0);
    const fs::path jobs = store / "10200" / "jobs" / "block";
    CHECK(json::parse(slurp_text(jobs / std::to_string(kN) / "facts.json"))["source"] == "node");
    CHECK(json::parse(slurp_text(jobs / std::to_string(kN + 1) / "facts.json"))["source"] == "dump");
    std::map<uint64_t, std::string> by;
    std::ifstream ev(store / "events.jsonl");
    for (std::string line; std::getline(ev, line);) {
        const json e = json::parse(line);
        if (e.value("kind", "") == "witness" && e.value("result", "") == "done") by[e["block"].get<uint64_t>()] = e["witnessSource"].get<std::string>();
    }
    CHECK(by[kN] == "node");
    CHECK(by[kN + 1] == "dump");
    CHECK(node.calls.load() == 1);
}

TEST_CASE("dump source reads a real node dump (env Z6M_DUMP_SMOKE_DIR)", "[.dump-smoke]") {
    const char* env = std::getenv("Z6M_DUMP_SMOKE_DIR");
    REQUIRE(env != nullptr);
    DumpIndex idx(fs::path(env) / "index.jsonl", DumpSourceOptions{}.keep);
    idx.refresh();
    const auto win = idx.window();
    REQUIRE(win.has_value());
    DumpWitnessSource src(dump_opts(env));
    const auto t0 = std::chrono::steady_clock::now();
    auto w = src.fetch(win->second - 1);
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    REQUIRE(w.has_value());
    CHECK(w->facts.number == win->second - 1);
    WARN("window " << win->first << ".." << win->second << ", bad lines " << idx.bad_lines() << ", block " << w->facts.number << " "
                   << to_hex(w->facts.hash) << " " << w->mfbd.size() << " bytes in " << ms << " ms, wait " << w->wait_seconds * 1000 << " ms");
    const auto t1 = std::chrono::steady_clock::now();
    auto pruned = src.fetch(win->first - 1);  // below the window: no retry
    REQUIRE_FALSE(pruned.has_value());
    CHECK(pruned.error().message.find("outside the dump keep window") != std::string::npos);
    CHECK(std::chrono::steady_clock::now() - t1 < std::chrono::milliseconds(200));
}
