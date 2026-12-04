// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_witness_service -- follow another execution client and generate a witness
// for every block it produces.
//
//   z6m_witness_service [--el host:port] [--from N] [--to N] [--poll SECS]
//                       [--db PATH] [--out DIR] [--keep-failures DIR]
//
// For each block: fetch the raw block and the parent-state witness from the EL,
// rebuild that pre-state in a HostDb, execute through BlockPipeline, and require
// the header's state root. The MFBD witness the pipeline records is the product;
// the root match is the check.
//
// A continuously running validator of the HOST_EXEC path, not the finished node: it sources its pre-state from a third party's
// witness, not from its own full state, so it cannot serve debug_executionWitness for arbitrary history, and the witness it receives is
// minimal for the producer's traversal, so any divergence in ours shows up as a missing node. That is why it stays after full-state sync
// lands: it is the only configuration where the absent-slot class of bug is observable (against a complete node store the damage is
// self-correcting and invisible). See docs/host-exec/impl/STATUS.md.

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/test_util.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/el_fetch.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/network_name.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop = true; }

struct Args {
    std::string el_host{"127.0.0.1"};
    uint16_t el_port{8545};
    uint64_t from{0};   // 0 = start a few blocks behind the tip
    uint64_t to{0};     // 0 = run until stopped
    uint32_t poll_s{4};
    uint32_t lag{4};    // stay this far behind the tip; reorgs near the head are common
    std::string db_path{"/tmp/z6m_witness_service.mdbx"};
    std::string out_dir;
    std::string fail_dir;
};

bool parse_args(int argc, char** argv, Args& a) {
    for (int i = 1; i < argc; ++i) {
        const std::string k = argv[i];
        const char* v = (i + 1 < argc) ? argv[i + 1] : nullptr;
        auto need = [&]() -> const char* {
            if (v == nullptr) return nullptr;
            ++i;
            return v;
        };
        if (k == "--el") {
            const char* s = need();
            if (s == nullptr) return false;
            const std::string hp = s;
            const auto colon = hp.rfind(':');
            if (colon == std::string::npos) return false;
            a.el_host = hp.substr(0, colon);
            a.el_port = static_cast<uint16_t>(std::stoi(hp.substr(colon + 1)));
        } else if (k == "--from") {
            const char* s = need(); if (!s) return false; a.from = std::stoull(s);
        } else if (k == "--to") {
            const char* s = need(); if (!s) return false; a.to = std::stoull(s);
        } else if (k == "--poll") {
            const char* s = need(); if (!s) return false; a.poll_s = static_cast<uint32_t>(std::stoul(s));
        } else if (k == "--lag") {
            const char* s = need(); if (!s) return false; a.lag = static_cast<uint32_t>(std::stoul(s));
        } else if (k == "--db") {
            const char* s = need(); if (!s) return false; a.db_path = s;
        } else if (k == "--out") {
            const char* s = need(); if (!s) return false; a.out_dir = s;
        } else if (k == "--keep-failures") {
            const char* s = need(); if (!s) return false; a.fail_dir = s;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", k.c_str());
            return false;
        }
    }
    return true;
}

void write_file(const std::string& path, ByteView bytes) {
    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

struct Totals {
    uint64_t ok{0}, invalid{0}, internal{0}, syncing{0}, fetch_err{0};
    uint64_t txs{0}, gas{0}, witness_bytes{0};
};

}  // namespace

int main(int argc, char** argv) {
    Args args;
    if (!parse_args(argc, argv, args)) {
        std::fprintf(stderr,
                     "usage: z6m_witness_service [--el host:port] [--from N] [--to N]\n"
                     "                           [--poll SECS] [--lag N] [--db PATH]\n"
                     "                           [--out DIR] [--keep-failures DIR]\n");
        return 2;
    }
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    if (!args.out_dir.empty()) std::filesystem::create_directories(args.out_dir);
    if (!args.fail_dir.empty()) std::filesystem::create_directories(args.fail_dir);

    HttpClient::Options http{};
    http.host = args.el_host;
    http.port = args.el_port;
    ElFetch el{http};

    const auto chain_id = el.chain_id();
    if (!chain_id) {
        std::fprintf(stderr, "cannot reach the EL at %s:%u\n", args.el_host.c_str(), args.el_port);
        return 2;
    }
    const auto* const chain_cfg = silkworm::kKnownChainConfigs.find(*chain_id);
    if (chain_cfg == nullptr) {
        std::fprintf(stderr, "unknown chain id %llu\n", static_cast<unsigned long long>(*chain_id));
        return 2;
    }
    const char* const network = network_name_for_chain(*chain_id);
    if (network == nullptr) {
        std::fprintf(stderr, "chain id %llu has no bundle network\n", static_cast<unsigned long long>(*chain_id));
        return 2;
    }

    uint64_t next = args.from;
    if (next == 0) {
        auto head = el.block_number();
        if (!head) {
            std::fprintf(stderr, "cannot reach the EL at %s:%u\n", args.el_host.c_str(),
                         args.el_port);
            return 2;
        }
        next = *head > args.lag ? *head - args.lag : *head;
    }
    std::printf("z6m_witness_service: el=%s:%u from=%llu lag=%u db=%s\n", args.el_host.c_str(),
                args.el_port, static_cast<unsigned long long>(next), args.lag,
                args.db_path.c_str());
    std::fflush(stdout);

    Totals t{};
    while (!g_stop) {
        if (args.to != 0 && next > args.to) break;

        auto head = el.block_number();
        if (!head) {
            ++t.fetch_err;
            std::printf("block %-9llu FETCH_ERR  el unreachable\n",
                        static_cast<unsigned long long>(next));
            std::fflush(stdout);
            ::sleep(args.poll_s);
            continue;
        }
        // Stay behind the tip: a block at the very head can be reorged out from
        // under the witness fetch, which would look like a spurious failure.
        if (next + args.lag > *head) {
            ::sleep(args.poll_s);
            continue;
        }

        auto raw = el.raw_block(next);
        auto wit = el.execution_witness(next);
        if (!raw || !wit) {
            ++t.fetch_err;
            std::printf("block %-9llu FETCH_ERR  %s\n", static_cast<unsigned long long>(next),
                        to_string(raw ? wit.error() : raw.error()));
            std::fflush(stdout);
            ::sleep(args.poll_s);
            continue;
        }

        silkworm::Block block;
        {
            ByteView v{*raw};
            if (!silkworm::rlp::decode(v, block, silkworm::rlp::Leftover::kAllow)) {
                ++t.fetch_err;
                std::printf("block %-9llu FETCH_ERR  rlp decode\n",
                            static_cast<unsigned long long>(next));
                std::fflush(stdout);
                ++next;
                continue;
            }
        }
        const BlockHeader& parent = wit->headers.back();
        if (parent.number + 1 != block.header.number ||
            parent.hash() != block.header.parent_hash) {
            // The witness is for a different block than the one fetched, which
            // means the chain moved underneath us. Retry rather than record it.
            std::printf("block %-9llu RETRY      witness parent mismatch (reorg?)\n",
                        static_cast<unsigned long long>(next));
            std::fflush(stdout);
            ::sleep(args.poll_s);
            continue;
        }

        // A fresh store per block: the pre-state comes from this block's
        // witness, so carrying the previous block's over would only mask a gap.
        std::error_code ec;
        std::filesystem::remove(args.db_path, ec);
        std::filesystem::remove(args.db_path + "-lck", ec);

        HostDb::Options dbo{};
        dbo.map_size = 8ull << 30;
        auto db_res = HostDb::open(args.db_path, dbo);
        if (!db_res) {
            std::fprintf(stderr, "cannot open db: %s\n", to_string(db_res.error()));
            return 2;
        }
        auto& db = **db_res;

        auto st = import_witness(db, *wit, parent, *chain_id);
        if (!st) {
            ++t.internal;
            std::printf("block %-9llu IMPORT_ERR %s\n", static_cast<unsigned long long>(next),
                        to_string(st.error()));
            std::fflush(stdout);
            ++next;
            continue;
        }

        BlockPipeline::Config cfg{};
        cfg.chain = *chain_cfg;
        cfg.network = network;
        cfg.emit_witness = true;
        cfg.ancestors = 256;
        BlockPipeline pipeline{db, cfg};

        const size_t n_txs = block.transactions.size();
        const uint64_t gas = block.header.gas_used;
        const auto expected = block.header.state_root;
        const auto outcome = pipeline.execute(std::move(block));

        const char* status = "?";
        switch (outcome.status) {
            case BlockPipeline::Outcome::Status::kValid: status = "VALID"; ++t.ok; break;
            case BlockPipeline::Outcome::Status::kInvalid: status = "INVALID"; ++t.invalid; break;
            case BlockPipeline::Outcome::Status::kSyncing: status = "SYNCING"; ++t.syncing; break;
            case BlockPipeline::Outcome::Status::kInternalError:
                status = "INTERNAL"; ++t.internal; break;
        }
        const bool ok = outcome.status == BlockPipeline::Outcome::Status::kValid &&
                        outcome.state_root == expected;
        if (ok) {
            t.txs += n_txs;
            t.gas += gas;
            t.witness_bytes += outcome.witness_bytes;
        }

        std::printf("block %-9llu %-8s txs=%-4zu gas=%-9llu witness=%-9zu acc=%-5zu slots=%-5zu "
                    "hash=%-6zu pos=%-6zu pathchk=%-7llu pathbad=%llu drift=%llu src=%zu/%zu/%zu acc_trie=%zu/%zu/%zu%s\n",
                    static_cast<unsigned long long>(next), status, n_txs,
                    static_cast<unsigned long long>(gas), outcome.witness_bytes, st->accounts,
                    st->slots, outcome.nodes_put, outcome.node_positions,
                    static_cast<unsigned long long>(outcome.path_checks),
                    static_cast<unsigned long long>(outcome.path_bad),
                    static_cast<unsigned long long>(outcome.consumed_drift),
                    outcome.node_path_hits, outcome.node_hash_fallbacks, outcome.node_path_bad,
                    outcome.acc_trie_agree, outcome.acc_trie_disagree, outcome.acc_trie_unresolved,
                    ok ? "" : """  <-- ROOT MISMATCH OR FAILURE");
        if (!ok) {
            std::printf("    expected %s\n    computed %s\n    missing_nodes=%u  %s%s\n",
                        silkworm::to_hex(expected).c_str(),
                        silkworm::to_hex(outcome.state_root).c_str(), outcome.missing_nodes,
                        outcome.validation_error.c_str(),
                        outcome.status == BlockPipeline::Outcome::Status::kInternalError
                            ? to_string(outcome.internal)
                            : "");
            for (const auto& h : outcome.missing_node_hashes) {
                std::printf("    missing node %s\n", silkworm::to_hex(h).c_str());
            }
            if (!args.fail_dir.empty()) {
                // Keep enough to reproduce offline without a running EL.
                const std::string base = args.fail_dir + "/" + std::to_string(next);
                write_file(base + ".block.rlp", ByteView{*raw});
                std::ofstream meta(base + ".txt");
                meta << "expected " << silkworm::to_hex(expected) << "\ncomputed "
                     << silkworm::to_hex(outcome.state_root) << "\nmissing "
                     << outcome.missing_nodes << "\n" << outcome.validation_error << "\n";
                std::printf("    saved to %s.*\n", base.c_str());
            }
        } else if (!args.out_dir.empty() && outcome.witness_bytes > 0) {
            // The pipeline already stored the MFBD in the db's witness table;
            // copy it out so a consumer does not need the store.
            auto r = db.begin_read();
            if (r) {
                if (auto w = db.get_witness(*r, next); w) {
                    write_file(args.out_dir + "/" + std::to_string(next) + ".mfbd", *w);
                }
            }
        }
        std::fflush(stdout);

        if (t.ok > 0 && (t.ok % 25) == 0) {
            std::printf("-- totals: ok=%llu invalid=%llu internal=%llu fetch_err=%llu | "
                        "txs=%llu gas=%llu avg_witness=%llu\n",
                        static_cast<unsigned long long>(t.ok), static_cast<unsigned long long>(t.invalid),
                        static_cast<unsigned long long>(t.internal), static_cast<unsigned long long>(t.fetch_err),
                        static_cast<unsigned long long>(t.txs), static_cast<unsigned long long>(t.gas),
                        static_cast<unsigned long long>(t.witness_bytes / t.ok));
            std::fflush(stdout);
        }
        ++next;
    }

    std::printf("stopped. ok=%llu invalid=%llu internal=%llu syncing=%llu fetch_err=%llu\n",
                static_cast<unsigned long long>(t.ok), static_cast<unsigned long long>(t.invalid),
                static_cast<unsigned long long>(t.internal), static_cast<unsigned long long>(t.syncing),
                static_cast<unsigned long long>(t.fetch_err));
    return (t.invalid == 0 && t.internal == 0) ? 0 : 1;
}
