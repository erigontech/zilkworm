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
#include <zilk_core/node/cl_fetch.hpp>
#include <zilk_core/node/el_fetch.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/jwt.hpp>

#include <zilk_core/core/rlp/decode.hpp>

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
    std::string catchup, catchup_cl;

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
        else if (a == "--catchup-el") catchup = next("--catchup-el");
        else if (a == "--catchup-cl") catchup_cl = next("--catchup-cl");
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

    // The chain comes from the database, not a flag. The import recorded it, and
    // a flag that could disagree with the state it is applied to is a way to run
    // mainnet rules over a testnet's state.
    uint64_t chain_id = 0;
    {
        auto rtxn = (*db)->begin_read();
        if (!rtxn) {
            std::fprintf(stderr, "cannot read %s\n", db_path.c_str());
            return 1;
        }
        chain_id = (*db)->get_meta(*rtxn).chain_id;
    }
    const auto* cfg = silkworm::kKnownChainConfigs.find(chain_id);
    if (cfg == nullptr) {
        std::fprintf(stderr, "database has chain id %llu, which this build has no config for\n",
                     static_cast<unsigned long long>(chain_id));
        return 1;
    }

    BlockPipeline::Config pc{};
    pc.chain = *cfg;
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
    std::printf("chain %llu  head %llu  state_root %s\n",
                static_cast<unsigned long long>(chain_id),
                static_cast<unsigned long long>(head.number),
                silkworm::to_hex(silkworm::ByteView{head.state_root.bytes, 32}).c_str());

    EngineApi engine{pipe, **db, **cfg};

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

    // Catch-up. Walks the chain forward from a peer EL, one block at a time,
    // through the same pipeline and the same lock the Engine API uses -- so a
    // payload arriving mid-catch-up is serialised rather than racing. Stops as
    // soon as the head is within a block or two of the peer's, at which point
    // the consensus client's payloads take over and this thread idles.
    // Backfill from the consensus client. Preferred over --catchup-el because it
    // needs no second execution client, which is the whole point of running
    // without one.
    std::thread cl_catcher;
    if (!catchup_cl.empty()) {
        cl_catcher = std::thread([&] {
            const auto colon = catchup_cl.find(':');
            HttpClient::Options ho{};
            ho.host = catchup_cl.substr(0, colon);
            ho.port = static_cast<uint16_t>(std::stoi(catchup_cl.substr(colon + 1)));
            ho.io_timeout_s = 60;
            ClFetch cl{ho};
            while (g_stop == 0) {
                const auto h = engine.head_locked();
                auto chain = cl.backfill_after(h.hash, 4096);
                if (!chain) {
                    // Either the CL is unreachable or our head is further back
                    // than the walk budget. Both are worth retrying rather than
                    // exiting: the CL may still be starting, and a head that is
                    // too far back is a permanent condition an operator has to
                    // see in the log.
                    std::this_thread::sleep_for(std::chrono::seconds(6));
                    continue;
                }
                if (chain->empty() || chain->size() == 1) {
                    // Nothing to do but the tip itself; let newPayload have it.
                    std::this_thread::sleep_for(std::chrono::seconds(4));
                    continue;
                }
                std::printf("cl-catchup: %zu payloads from %llu\n", chain->size(),
                            static_cast<unsigned long long>(chain->front().number));
                std::fflush(stdout);
                bool bad = false;
                for (const auto& cp : *chain) {
                    if (g_stop != 0) break;
                    evmc::bytes32 claimed{};
                    auto blk = payload_to_block(cp.engine_json, cp.parent_beacon_block_root,
                                                cp.requests_hash, claimed);
                    if (!blk) {
                        std::fprintf(stderr, "cl-catchup: block %llu did not rebuild\n",
                                     static_cast<unsigned long long>(cp.number));
                        bad = true;
                        break;
                    }
                    auto out = engine.execute_locked(std::move(*blk));
                    if (out.status != BlockPipeline::Outcome::Status::kValid) {
                        std::fprintf(stderr, "cl-catchup: block %llu not valid (%s)\n",
                                     static_cast<unsigned long long>(cp.number),
                                     out.validation_error.c_str());
                        bad = true;
                        break;
                    }
                }
                if (bad) std::this_thread::sleep_for(std::chrono::seconds(10));
            }
        });
    }

    std::thread catcher;
    if (!catchup.empty()) {
        catcher = std::thread([&] {
            const auto colon = catchup.find(':');
            HttpClient::Options ho{};
            ho.host = catchup.substr(0, colon);
            ho.port = static_cast<uint16_t>(std::stoi(catchup.substr(colon + 1)));
            ElFetch el{ho};
            uint64_t reported = 0;
            while (g_stop == 0) {
                auto peer = el.block_number();
                if (!peer) {
                    std::this_thread::sleep_for(std::chrono::seconds(5));
                    continue;
                }
                auto h = engine.head_locked();
                if (h.number + 1 > *peer) {
                    std::this_thread::sleep_for(std::chrono::seconds(4));
                    continue;
                }
                const uint64_t next_n = h.number + 1;
                auto raw = el.raw_block(next_n);
                if (!raw) {
                    std::this_thread::sleep_for(std::chrono::seconds(2));
                    continue;
                }
                silkworm::Block blk;
                silkworm::ByteView v{raw->data(), raw->size()};
                if (!silkworm::rlp::decode(v, blk, silkworm::rlp::Leftover::kProhibit)) {
                    std::fprintf(stderr, "catchup: block %llu did not decode\n",
                                 static_cast<unsigned long long>(next_n));
                    std::this_thread::sleep_for(std::chrono::seconds(5));
                    continue;
                }
                if (blk.header.parent_hash != h.hash) {
                    // The peer is on a different branch at our head. Stopping is
                    // right: silently following it would reorg our state without
                    // the consensus client having asked for it.
                    std::fprintf(stderr,
                                 "catchup: parent mismatch at %llu; stopping\n",
                                 static_cast<unsigned long long>(next_n));
                    return;
                }
                auto out = engine.execute_locked(std::move(blk));
                if (out.status != BlockPipeline::Outcome::Status::kValid) {
                    std::fprintf(stderr, "catchup: block %llu not valid (%s)\n",
                                 static_cast<unsigned long long>(next_n),
                                 out.validation_error.c_str());
                    return;
                }
                if (next_n - reported >= 100 || *peer - next_n < 4) {
                    reported = next_n;
                    std::printf("catchup %llu / %llu\n",
                                static_cast<unsigned long long>(next_n),
                                static_cast<unsigned long long>(*peer));
                    std::fflush(stdout);
                }
            }
        });
    }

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
    if (catcher.joinable()) catcher.join();
    if (cl_catcher.joinable()) cl_catcher.join();
    std::puts("stopped");
    return 0;
}
