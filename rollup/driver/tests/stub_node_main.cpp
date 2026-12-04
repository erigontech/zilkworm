// SPDX-License-Identifier: Apache-2.0
// Measurement stand-in for z6m_node: serves z6m_getWitness from a driver store's block dirs.
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

#include <nlohmann/json.hpp>

#include "hex.hpp"
#include "keepalive_node.hpp"

namespace fs = std::filesystem;
using nlohmann::json;

namespace {

volatile std::sig_atomic_t g_stop = 0;

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

}  // namespace

int main(int argc, char** argv) {
    std::string blocks;
    unsigned port = 0, workers = 2;
    int idle = 30, poster = 200;
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::string k = argv[i], v = argv[i + 1];
        if (k == "--blocks") blocks = v;
        else if (k == "--port") port = static_cast<unsigned>(std::stoul(v));
        else if (k == "--workers") workers = static_cast<unsigned>(std::stoul(v));
        else if (k == "--idle-s") idle = std::stoi(v);
        else if (k == "--poster-ms") poster = std::stoi(v);
    }
    if (blocks.empty()) {
        std::fprintf(stderr, "usage: z6m_stub_node --blocks STORE/<chain>/jobs/block [--port P] [--workers 2] [--idle-s 30] [--poster-ms 200]\n");
        return 2;
    }
    zilk::rollup::testnode::KeepAliveNode node(
        [&](const std::string& body) -> std::string {
            const auto at = body.find("\"params\":[");
            const std::string null = R"({"jsonrpc":"2.0","id":1,"result":null})";
            if (body.find("z6m_getWitness") == std::string::npos || at == std::string::npos) return R"({"jsonrpc":"2.0","id":1,"result":true})";
            const uint64_t n = std::strtoull(body.c_str() + at + 10, nullptr, 10);
            const fs::path d = fs::path(blocks) / std::to_string(n);
            if (!fs::exists(d / "block.mfbd")) return null;
            const std::string m = slurp(d / "block.mfbd");
            const json f = json::parse(slurp(d / "facts.json"));
            const json r = {{"block", n}, {"hash", f["hash"]}, {"bytes", m.size()},
                            {"witness", zilk::rollup::to_hex(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(m.data()), m.size()))}};
            return json{{"jsonrpc", "2.0"}, {"id", 1}, {"result", r}}.dump();
        },
        workers, idle, static_cast<uint16_t>(port), poster);
    if (!node.ok()) {
        std::fprintf(stderr, "z6m_stub_node: cannot listen on 127.0.0.1:%u\n", port);
        return 1;
    }
    std::signal(SIGTERM, [](int) { g_stop = 1; });
    std::signal(SIGINT, [](int) { g_stop = 1; });
    std::printf("z6m_stub_node listening on 127.0.0.1:%u\n", node.port());
    std::fflush(stdout);
    while (!g_stop) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    std::printf("requests %u connections %u\n", node.requests.load(), node.connections.load());
    return 0;
}
