// SPDX-License-Identifier: Apache-2.0
#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <sstream>
#include <thread>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <nlohmann/json.hpp>

#include "file_source.hpp"
#include "leaf_executor.hpp"
#include "leaf_input.hpp"
#include "live_rpc.hpp"
#include "rpc_source.hpp"
#include "shaping.hpp"

using namespace zilk::rollup;
using nlohmann::json;
namespace fs = std::filesystem;

namespace {

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    REQUIRE(in.good());
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

fs::path samples_dir() {
    const char* env = std::getenv("ROLLUP_SAMPLES_DIR");
    const std::string dir = env != nullptr && *env != '\0' ? env : ROLLUP_SAMPLES_DIR;
    INFO("set -DZILK_ROLLUP_SAMPLES_DIR=<L4/samples> at configure time, or env ROLLUP_SAMPLES_DIR");
    REQUIRE_FALSE(dir.empty());
    REQUIRE(fs::is_directory(dir));
    return dir;
}

// Six evenly spaced numbers that have all four sample files.
std::vector<uint64_t> sample_numbers() {
    std::vector<uint64_t> all;
    for (const auto& e : fs::directory_iterator(samples_dir())) {
        const auto name = e.path().filename().string();
        if (name.empty() || name.find_first_not_of("0123456789") != std::string::npos) continue;
        bool ok = true;
        for (const char* f : {"block.json", "raw_block.json", "witness_raw.json", "witness.json"}) ok = ok && fs::exists(e.path() / f);
        if (ok) all.push_back(std::stoull(name));
    }
    std::sort(all.begin(), all.end());
    REQUIRE(all.size() >= 6);
    std::vector<uint64_t> pick;
    for (size_t i = 0; i < 6; ++i) pick.push_back(all[i * (all.size() - 1) / 5]);
    return pick;
}

std::string hex_of(const Bytes32& b) { return to_hex(b); }

// Serves canned responses; counts concurrent calls.
class FakeTransport : public RpcTransport {
public:
    std::atomic<unsigned> in_flight{0}, peak{0}, calls{0}, fail_first{0};
    std::chrono::milliseconds delay{0};
    WitnessResult<std::string> call(std::string_view method, std::string_view) override {
        const unsigned now = ++in_flight;
        unsigned p = peak.load();
        while (now > p && !peak.compare_exchange_weak(p, now)) {}
        std::this_thread::sleep_for(delay);
        --in_flight;
        ++calls;
        if (fail_first.load() > 0) {
            --fail_first;
            return witness_fail(WitnessErrorKind::unreachable, "refused");
        }
        if (method == "eth_blockNumber") return std::string(R"({"jsonrpc":"2.0","id":1,"result":"0x10"})");
        if (method == "eth_getBlockByNumber") {
            const std::string h = "0x" + std::string(64, 'a');
            return std::string(R"({"jsonrpc":"2.0","id":1,"result":{"hash":")" + h + R"("}})");
        }
        return std::string(R"({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"nope"}})");
    }
};

// One-thread HTTP server on loopback; every connection gets `response` (or silence when empty).
class LoopbackServer {
public:
    explicit LoopbackServer(std::string response) : response_(std::move(response)) {
        fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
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
                char buf[4096];
                (void)::recv(c, buf, sizeof buf, 0);
                if (response_.empty()) {
                    held_.push_back(c);
                    continue;
                }
                (void)::send(c, response_.data(), response_.size(), MSG_NOSIGNAL);
                ::close(c);
            }
        });
    }
    ~LoopbackServer() {
        stop_ = true;
        th_.join();
        for (int c : held_) ::close(c);
        ::close(fd_);
    }
    HttpEndpoint endpoint() const { return {"127.0.0.1", port_}; }

private:
    std::string response_;
    int fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::vector<int> held_;
    std::thread th_;
};

std::string http_ok(const std::string& body) {
    return "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
}

}  // namespace

TEST_CASE("HttpRpcTransport against a loopback server", "[http]") {
    const std::string body = R"({"jsonrpc":"2.0","id":1,"result":"0x1"})";
    {
        LoopbackServer srv(http_ok(body));
        HttpRpcTransport t(srv.endpoint(), 2);
        auto r = t.call("eth_blockNumber", "[]");
        REQUIRE(r.has_value());
        CHECK(*r == body);
    }
    {
        char hex[32];
        std::snprintf(hex, sizeof hex, "%zx", body.size());
        LoopbackServer srv(std::string("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n") + hex + "\r\n" + body + "\r\n0\r\n\r\n");
        HttpRpcTransport t(srv.endpoint(), 2);
        auto r = t.call("eth_blockNumber", "[]");
        REQUIRE(r.has_value());
        CHECK(*r == body);
    }
    {
        LoopbackServer srv("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        HttpRpcTransport t(srv.endpoint(), 2);
        auto r = t.call("eth_blockNumber", "[]");
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == WitnessErrorKind::unreachable);
    }
    for (const char* cl : {"abc", "99999999999999999999999999"}) {
        LoopbackServer srv(std::string("HTTP/1.1 200 OK\r\nContent-Length: ") + cl + "\r\nConnection: close\r\n\r\n{}");
        HttpRpcTransport t(srv.endpoint(), 2);
        auto r = t.call("eth_blockNumber", "[]");
        REQUIRE_FALSE(r.has_value());
        CHECK((r.error().kind == WitnessErrorKind::bad_json || r.error().kind == WitnessErrorKind::unreachable));
    }
    {
        LoopbackServer srv("");
        HttpRpcTransport t(srv.endpoint(), 1);
        const auto t0 = std::chrono::steady_clock::now();
        auto r = t.call("eth_blockNumber", "[]");
        const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().kind == WitnessErrorKind::unreachable);
        CHECK(s < 6.0);
    }
    {
        LoopbackServer srv(http_ok(body));
        RpcSourceOptions o;
        o.url = "http://127.0.0.1:" + std::to_string(srv.endpoint().port);
        auto src = RpcWitnessSource::open(o);
        REQUIRE(src.has_value());
        auto n = (*src)->latest_block_number();
        REQUIRE(n.has_value());
        CHECK(*n == 1);
    }
}

TEST_CASE("shaping reproduces witness.json and the facts match block.json", "[shape]") {
    const fs::path dir = samples_dir();
    for (const uint64_t n : sample_numbers()) {
        CAPTURE(n);
        const fs::path d = dir / std::to_string(n);
        RpcResponses r{slurp(d / "block.json"), slurp(d / "raw_block.json"), slurp(d / "witness_raw.json")};
        auto bw = build_block_witness(r);
        if (!bw.has_value()) { UNSCOPED_INFO(bw.error().message); }
        REQUIRE(bw.has_value());

        // JSON-equal, not byte-equal: the sample was pretty-printed by jq, ours is compact.
        const json want = json::parse(slurp(d / "witness.json"));
        const json got = json::parse(bw->witness_json);
        CHECK(got == want);
        CHECK(bw->mfbd.size() > 16);
        CHECK(bw->raw_block_bytes > 0);

        const json blk = json::parse(slurp(d / "block.json"))["result"];
        CHECK(bw->facts.number == n);
        CHECK(hex_of(bw->facts.hash) == blk["hash"].get<std::string>());
        CHECK(hex_of(bw->facts.parent_hash) == blk["parentHash"].get<std::string>());
        CHECK(hex_of(bw->facts.state_root) == blk["stateRoot"].get<std::string>());
        CHECK(bw->facts.gas_used == std::stoull(blk["gasUsed"].get<std::string>(), nullptr, 16));
        CHECK(bw->facts.timestamp == std::stoull(blk["timestamp"].get<std::string>(), nullptr, 16));
        CHECK(bw->facts.tx_count == blk["transactions"].size());

        // The block RLP alone yields the same facts.
        auto rlp = parse_raw_block(r.raw_block);
        REQUIRE(rlp.has_value());
        auto f = facts_from_block_rlp(*rlp);
        REQUIRE(f.has_value());
        CHECK(f->number == bw->facts.number);
        CHECK(f->hash == bw->facts.hash);
        CHECK(f->parent_hash == bw->facts.parent_hash);
        CHECK(f->state_root == bw->facts.state_root);
        CHECK(f->gas_used == bw->facts.gas_used);
        CHECK(f->timestamp == bw->facts.timestamp);
        CHECK(f->tx_count == bw->facts.tx_count);

        // witness.json alone, no block.json
        auto from_shaped = build_block_witness_from_shaped(slurp(d / "witness.json"), {});
        REQUIRE(from_shaped.has_value());
        CHECK(from_shaped->facts.hash == bw->facts.hash);
        CHECK(from_shaped->mfbd == bw->mfbd);
    }
}

TEST_CASE("facts that disagree with the block RLP are rejected", "[shape]") {
    const fs::path d = samples_dir() / std::to_string(sample_numbers()[0]);
    json blk = json::parse(slurp(d / "block.json"));
    blk["result"]["gasUsed"] = "0x7777";
    auto bad = build_block_witness({blk.dump(), slurp(d / "raw_block.json"), slurp(d / "witness_raw.json")});
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error().kind == WitnessErrorKind::bad_json);
}

TEST_CASE("FileWitnessSource serves samples through the shaping path", "[file]") {
    FileWitnessSource src(samples_dir());
    const auto nums = sample_numbers();
    auto bw = src.fetch(nums[0]);
    REQUIRE(bw.has_value());
    CHECK(bw->facts.number == nums[0]);
    CHECK_FALSE(bw->witness_json.empty());
    CHECK_FALSE(bw->mfbd.empty());

    auto missing = src.fetch(1);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().kind == WitnessErrorKind::bad_input);
}

TEST_CASE("label_network names the chain in the witness and its MFBD", "[shape][chain]") {
    FileWitnessSource src(samples_dir());
    auto bw = src.fetch(sample_numbers()[0]);
    REQUIRE(bw.has_value());
    REQUIRE_FALSE(json::parse(bw->witness_json).contains("fork"));
    const auto unlabeled = bw->mfbd;
    REQUIRE(label_network(*bw, "chiado").has_value());
    json want = json::parse(bw->witness_json);
    CHECK(want["fork"] == "chiado");
    CHECK(bw->mfbd != unlabeled);
    CHECK(convert_to_mfbd(want.dump()).value() == bw->mfbd);

    const auto labeled = *bw;
    REQUIRE(label_network(*bw, "chiado").has_value());
    CHECK(bw->mfbd == labeled.mfbd);
    CHECK(bw->witness_json == labeled.witness_json);

    auto other = label_network(*bw, "gnosis");
    REQUIRE_FALSE(other.has_value());
    CHECK(other.error().kind == WitnessErrorKind::bad_input);

    BlockWitness node_like;
    node_like.mfbd = labeled.mfbd;
    REQUIRE(label_network(node_like, "gnosis").has_value());
    CHECK(node_like.mfbd == labeled.mfbd);
}

TEST_CASE("RPC responses map to the probe's error classes", "[errors]") {
    CHECK(parse_rpc_response("m", "not json").error().kind == WitnessErrorKind::bad_json);
    CHECK(parse_rpc_response("m", "[1]").error().kind == WitnessErrorKind::bad_json);
    CHECK(parse_rpc_response("m", R"({"error":{"code":1}})").error().kind == WitnessErrorKind::rpc_error);
    CHECK(parse_rpc_response("m", R"({"result":null})").error().kind == WitnessErrorKind::null_result);
    CHECK(parse_rpc_response("m", R"({"result":"0x1"})").has_value());
    CHECK(shape_witness_json(R"({"result":"0xzz"})", "{}").error().kind == WitnessErrorKind::bad_json);
    CHECK(probe_exit_code(WitnessErrorKind::unreachable) == 3);
    CHECK(probe_exit_code(WitnessErrorKind::not_synced) == 9);
    CHECK(convert_to_mfbd("{}").error().kind == WitnessErrorKind::convert_failed);
    CHECK(parse_http_url("http://127.0.0.1:18545/")->port == 18545);
    CHECK_FALSE(parse_http_url("https://x:1").has_value());
}

TEST_CASE("transport errors retry, RPC errors do not", "[retry]") {
    auto t = std::make_shared<FakeTransport>();
    RpcSourceOptions o;
    o.backoff = std::chrono::milliseconds(1);
    RpcWitnessSource src(t, o);

    t->fail_first = 2;
    auto n = src.latest_block_number();
    REQUIRE(n.has_value());
    CHECK(*n == 0x10);
    CHECK(t->calls == 3);

    t->calls = 0;
    t->fail_first = 5;
    auto dead = src.latest_block_number();
    REQUIRE_FALSE(dead.has_value());
    CHECK(dead.error().kind == WitnessErrorKind::unreachable);
    CHECK(t->calls == 3);
    t->fail_first = 0;

    t->calls = 0;
    auto r = src.fetch(5);  // block ok, both raw-block methods answer with an RPC error
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().kind == WitnessErrorKind::no_raw_block);
    CHECK(t->calls == 3);
}

TEST_CASE("never more than 4 requests in flight", "[concurrency]") {
    auto t = std::make_shared<FakeTransport>();
    t->delay = std::chrono::milliseconds(25);
    RpcSourceOptions o;
    o.backoff = std::chrono::milliseconds(1);
    RpcWitnessSource src(t, o);

    std::vector<std::thread> threads;
    for (int i = 0; i < 16; ++i) threads.emplace_back([&, i] { (void)src.fetch(static_cast<uint64_t>(100 + i)); });
    for (auto& th : threads) th.join();
    CHECK(t->peak <= 4);
    CHECK(t->peak >= 2);
    CHECK(src.peak_in_flight() <= 4);

    t->peak = 0;
    auto out = src.fetch_range(1, 20, 64);
    CHECK(out.size() == 20);
    CHECK(t->peak <= 4);
}

TEST_CASE("the cap is shared by all instances", "[concurrency]") {
    auto t = std::make_shared<FakeTransport>();
    t->delay = std::chrono::milliseconds(25);
    RpcSourceOptions o;
    o.backoff = std::chrono::milliseconds(1);
    RpcWitnessSource a(t, o), b(t, o);
    std::vector<std::thread> threads;
    for (int i = 0; i < 16; ++i) {
        threads.emplace_back([&, i] { (void)(i % 2 == 0 ? a : b).fetch(static_cast<uint64_t>(200 + i)); });
    }
    for (auto& th : threads) th.join();
    CHECK(t->peak <= 4);
    CHECK(t->peak >= 2);
}

TEST_CASE("the call deadline stops retries", "[retry]") {
    auto t = std::make_shared<FakeTransport>();
    t->delay = std::chrono::milliseconds(50);
    t->fail_first = 1000;
    RpcSourceOptions o;
    o.backoff = std::chrono::milliseconds(100);
    o.max_attempts = 20;
    o.call_deadline = std::chrono::seconds(1);
    RpcWitnessSource src(t, o);
    const auto t0 = std::chrono::steady_clock::now();
    auto r = src.latest_block_number();
    const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    REQUIRE_FALSE(r.has_value());
    CHECK(s < 2.5);
    CHECK(t->calls < 20);
}

TEST_CASE("live Erigon: two consecutive recent blocks", "[rpc]") {
    auto live = test::live_rpc_or_skip();
    auto& src = live.source;
    const uint64_t from = live.head - 50;  // inside the ~20000-block witness window
    const auto t0 = std::chrono::steady_clock::now();
    auto blocks = src->fetch_range(from, from + 1, 4);
    const double wall = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    REQUIRE(blocks.size() == 2);
    for (size_t i = 0; i < 2; ++i) {
        if (!blocks[i].has_value()) { UNSCOPED_INFO(blocks[i].error().message); }
        REQUIRE(blocks[i].has_value());
        CHECK(blocks[i]->facts.number == from + i);
        CHECK_FALSE(blocks[i]->mfbd.empty());
        CHECK_FALSE(blocks[i]->witness_json.empty());
        WARN("block " << blocks[i]->facts.number << " txs=" << blocks[i]->facts.tx_count << " witness_json=" << blocks[i]->witness_json.size()
                      << " mfbd=" << blocks[i]->mfbd.size() << " fetch_s=" << blocks[i]->fetch_seconds);
    }
    CHECK(blocks[1]->facts.parent_hash == blocks[0]->facts.hash);
    CHECK(src->peak_in_flight() <= 4);
    WARN("wall for 2 blocks, concurrency 2: " << wall << " s");
}

TEST_CASE("frame_mfbd_chain: K single-block files make one K-bundle envelope", "[leaf_input]") {
    constexpr uint64_t kBase = 24301127;
    const std::string a = slurp(samples_dir() / std::to_string(kBase) / "witness.mfbd");
    const std::string b = slurp(samples_dir() / std::to_string(kBase + 1) / "witness.mfbd");
    const std::string c = slurp(samples_dir() / std::to_string(kBase + 2) / "witness.mfbd");
    auto pub = [](const std::string& f) {
        return zilk::rollup::derive_fake_publics_mfbd({reinterpret_cast<const uint8_t*>(f.data()), f.size()}, 10200);
    };

    const auto one = zilk::rollup::frame_mfbd_chain(std::vector<std::string>{a});
    REQUIRE(one);
    CHECK(*one == a);  // K = 1 is the single-block file, byte for byte

    const auto two = zilk::rollup::frame_mfbd_chain(std::vector<std::string>{a, b});
    REQUIRE(two);
    CHECK(two->substr(0, 8) == a.substr(0, 4) + std::string("\x01\0\0\0", 4));
    CHECK(static_cast<uint8_t>((*two)[8]) == 2);
    CHECK(two->size() % 8 == 0);
    CHECK(two->compare(16, a.size() - 16, a, 16, std::string::npos) == 0);

    const auto want_a = pub(a), want_b = pub(b), want_c = pub(c);
    REQUIRE((want_a && want_b && want_c));
    const auto got = pub(*two);
    REQUIRE(got);
    CHECK(got->anchor == want_a->anchor);
    CHECK(got->terminal == want_b->terminal);
    const auto three = zilk::rollup::frame_mfbd_chain(std::vector<std::string>{a, b, c});
    REQUIRE(three);
    CHECK(pub(*three)->anchor == want_a->anchor);
    CHECK(pub(*three)->terminal == want_c->terminal);

    // The ZisK stdin frame of a chain reads the same.
    const std::string framed = zilk::rollup::frame_zisk_input(*three);
    const auto from_frame = zilk::rollup::derive_fake_publics_mfbd({reinterpret_cast<const uint8_t*>(framed.data()), framed.size()}, 10200);
    REQUIRE(from_frame);
    CHECK(from_frame->terminal == want_c.value().terminal);

    // Blocks that do not extend each other are refused by the fake leaf, as the guest refuses them.
    CHECK_FALSE(pub(zilk::rollup::frame_mfbd_chain(std::vector<std::string>{a, c}).value()));
    CHECK_FALSE(pub(zilk::rollup::frame_mfbd_chain(std::vector<std::string>{b, a}).value()));

    // Framing refuses what is not a single-block MFBD file.
    CHECK_FALSE(zilk::rollup::frame_mfbd_chain(std::vector<std::string>{}));
    CHECK_FALSE(zilk::rollup::frame_mfbd_chain(std::vector<std::string>{a, "not an mfbd file at all"}));
    CHECK_FALSE(zilk::rollup::frame_mfbd_chain(std::vector<std::string>{*two}));
}
