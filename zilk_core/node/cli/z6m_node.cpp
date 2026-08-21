// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The node: an execution client driven by a consensus client over the Engine
// API, with no second EL involved. See docs/host-exec/impl/11.

#include <csignal>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/jwt.hpp>

using namespace zilkworm::host;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

void usage() {
    std::puts(
        "z6m_node --db <path> --jwt-secret <file> [options]\n"
        "\n"
        "  --db <path>            state database (must already be imported)\n"
        "  --jwt-secret <file>    32-byte hex secret shared with the consensus client\n"
        "  --authrpc-port <n>     Engine API port (default 8551)\n"
        "  --authrpc-addr <ip>    bind address (default 127.0.0.1)\n"
        "  --workers <n>          request workers (default 4)\n"
        "  --no-witness           do not emit an MFBD per block\n"
        "\n"
        "No TLS. The Engine API is expected on loopback; put a terminator in\n"
        "front of it if it must not be.\n");
}

}  // namespace

int main(int argc, char** argv) {
    std::string db_path, jwt_path, addr{"127.0.0.1"};
    uint16_t port = 8551;
    size_t workers = 4;
    bool emit_witness = true;

    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&](const char* what) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "%s requires a value\n", what);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--db") db_path = next("--db");
        else if (a == "--jwt-secret") jwt_path = next("--jwt-secret");
        else if (a == "--authrpc-port") port = static_cast<uint16_t>(std::stoi(next("--authrpc-port")));
        else if (a == "--authrpc-addr") addr = next("--authrpc-addr");
        else if (a == "--workers") workers = static_cast<size_t>(std::stoul(next("--workers")));
        else if (a == "--no-witness") emit_witness = false;
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else {
            std::fprintf(stderr, "unknown argument: %s\n", a.c_str());
            usage();
            return 2;
        }
    }
    if (db_path.empty() || jwt_path.empty()) {
        usage();
        return 2;
    }

    auto secret = jwt_secret_from_file(jwt_path);
    if (!secret) {
        std::fprintf(stderr, "cannot read a 32-byte hex secret from %s\n", jwt_path.c_str());
        return 1;
    }

    HostDb::Options dbo{};
    auto db = HostDb::open(db_path, dbo);
    if (!db) {
        std::fprintf(stderr, "cannot open %s\n", db_path.c_str());
        return 1;
    }

    BlockPipeline::Config pc{};
    pc.chain = &silkworm::kMainnetConfig;
    pc.emit_witness = emit_witness;
    BlockPipeline pipe{**db, pc};
    pipe.refresh_head();
    const auto head = pipe.head();
    if (head.number == 0) {
        // Refusing here rather than serving SYNCING forever: a CL pointed at an
        // unimported database gets no useful signal from the latter, and the
        // operator's actual problem is that the import has not been run.
        std::fprintf(stderr,
                     "database has no head; run the snapshot import before starting\n");
        return 1;
    }
    std::printf("head %llu  state_root %s\n", static_cast<unsigned long long>(head.number),
                silkworm::to_hex(silkworm::ByteView{head.state_root.bytes, 32}).c_str());

    EngineApi engine{pipe, **db, silkworm::kMainnetConfig};

    ServerConfig sc{};
    sc.host = addr;
    sc.port = port;
    sc.workers = workers;
    sc.jwt_secret = *secret;
    HttpServer server{sc, [&engine](std::string_view body) { return engine.handle(body); }};
    if (auto r = server.start(); !r) {
        std::fprintf(stderr, "cannot bind %s:%u\n", addr.c_str(), port);
        return 1;
    }
    std::printf("engine api on %s:%u (jwt required)\n", addr.c_str(), server.port());
    std::fflush(stdout);

    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    uint64_t last_valid = 0;
    while (g_stop == 0) {
        std::this_thread::sleep_for(std::chrono::seconds(5));
        const auto v = engine.payloads_valid();
        if (v != last_valid) {
            last_valid = v;
            const auto h = pipe.head();
            std::printf("head %llu  valid=%llu invalid=%llu syncing=%llu auth_fail=%llu\n",
                        static_cast<unsigned long long>(h.number),
                        static_cast<unsigned long long>(v),
                        static_cast<unsigned long long>(engine.payloads_invalid()),
                        static_cast<unsigned long long>(engine.payloads_syncing()),
                        static_cast<unsigned long long>(server.auth_failures()));
            std::fflush(stdout);
        }
    }
    server.stop();
    std::puts("stopped");
    return 0;
}
