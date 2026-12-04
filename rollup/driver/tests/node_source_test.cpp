// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <cstdlib>
#include <fstream>
#include <functional>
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
#include "file_source.hpp"
#include "node_source.hpp"

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

constexpr uint64_t kN = 24294601;  // samples hold 24294600..24295852

fs::path samples() {
    const char* env = std::getenv("ROLLUP_SAMPLES_DIR");
    const std::string dir = env != nullptr && *env != '\0' ? env : ROLLUP_SAMPLES_DIR;
    INFO("set -DZILK_ROLLUP_SAMPLES_DIR=<L4/samples> at configure time, or env ROLLUP_SAMPLES_DIR");
    REQUIRE_FALSE(dir.empty());
    return dir;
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
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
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
                const int c = ::accept(fd_, nullptr, nullptr);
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
    const fs::path p = dir / "leaf.sh";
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

std::vector<std::string> args(const fs::path& store, const fs::path& leaf, uint64_t a, uint64_t b, std::vector<std::string> source) {
    std::vector<std::string> v = {"--chain", "chiado", "--from", std::to_string(a), "--to", std::to_string(b), "--backend", "mock", "--store",
                                  store.string(), "--leaf-cmd", leaf.string(), "--test-keys", "--witness-generator", ROLLUP_WITNESS_GENERATOR};
    v.insert(v.end(), source.begin(), source.end());
    return v;
}

fs::path fresh(const std::string& name) {
    const fs::path d = fs::path(ROLLUP_DRIVER_TMP) / name;
    fs::remove_all(d);
    fs::create_directories(d);
    return d;
}

}  // namespace

TEST_CASE("driver runs a range from a node and never asks Erigon", "[node][driver][cli]") {
    const BlockWitness w1 = sample(kN), w2 = sample(kN + 1);
    FakeNode node([&](uint64_t n) { return n == kN ? node_reply(n, w1) : n == kN + 1 ? node_reply(n, w2) : std::string(kNull); });
    const fs::path store = fresh("node_cli");
    const std::string body = "n=$(basename \"$(dirname \"$2\")\")\nexec " + std::string(ROLLUP_FAKE_LEAF) + " --mfbd \"$2\" --witness-json " + samples().string() +
                             "/$n/witness.json --out \"$6\" --chain-id \"$8\" " + kFakeLeafFlag + " 2>/dev/null";
    const fs::path leaf = script(store, body);
    const Run r = cli(args(store, leaf, kN, kN + 1, {"--node", node.url()}));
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
    const fs::path leaf = script(store, "exit 1");
    const Run r = cli(args(store, leaf, kN, kN + 1, {"--witness-source", "node", "--node", node.url()}));
    CHECK(r.code == 1);
    CHECK(r.err.find("not retained by the node") != std::string::npos);
    CHECK(r.err.find("block " + std::to_string(kN + 1)) != std::string::npos);
    CHECK_FALSE(fs::exists(store / "10200" / "ranges" / (std::to_string(kN) + "-" + std::to_string(kN + 1)) / "calldata.json"));
}

TEST_CASE("witness source flags are validated", "[node][cli]") {
    const fs::path store = fresh("node_flags");
    const fs::path leaf = script(store, "exit 1");
    FakeNode node([](uint64_t) { return std::string(kNull); });
    auto err_of = [&](std::vector<std::string> src) { return cli(args(store, leaf, kN, kN, std::move(src))); };
    CHECK(err_of({"--witness-source", "bogus"}).code == 2);
    CHECK(err_of({"--witness-source", "rpc", "--node", node.url()}).code == 2);
    CHECK(err_of({"--witness-source", "node", "--rpc", "http://127.0.0.1:1"}).code == 2);
    CHECK(err_of({"--witness-source", "dir"}).code == 2);
    CHECK(err_of({"--node", node.url(), "--rpc", "http://127.0.0.1:1"}).code == 2);
    CHECK(err_of({"--node", "ftp://x"}).code == 1);
    const Run d = err_of({"--node", node.url()});
    CHECK(d.code == 1);
    CHECK(d.err.find("not retained by the node") != std::string::npos);
    const Run s = err_of({"--witness-source", "node", "--node", node.url()});
    CHECK(s.code == 1);
    CHECK(s.err.find("not retained by the node") != std::string::npos);
    CHECK(node.other_calls.load() == 0);
}
