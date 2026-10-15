// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The node: an execution client driven by a consensus client over the Engine
// API, with no second EL involved. See docs/host-exec/impl/11.

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <memory>
#include <optional>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/diff_api.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/cl_fetch.hpp>
#include <zilk_core/node/reorg.hpp>
#include <zilk_core/node/txpool.hpp>
#include <zilk_core/node/el_fetch.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/jwt.hpp>

#include <zilk_core/core/rlp/decode.hpp>

using namespace zilkworm::host;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

//! Erigon's name for a chain, as its integration tool's --chain wants it.
const char* erigon_chain_name(uint64_t chain_id) {
    switch (chain_id) {
        case 1: return "mainnet";
        case 560048: return "hoodi";
        case 11155111: return "sepolia";
        case 17000: return "holesky";
        default: return nullptr;
    }
}

//! The Erigon integration tool, kept resident in `dump_state_diff --serve`
//! mode so its datadir is opened once: mapping ~26 M blocks' snapshot indices
//! cost 25-90 s per cold start against a 9-23 s dump. One line per range on
//! its stdin, "OK"/"ERR" back on its stdout; its log goes to a file. No shell.
class DumpServer {
  public:
    DumpServer(std::string bin, std::string datadir, std::string chain, std::string log_path)
        : bin_{std::move(bin)}, datadir_{std::move(datadir)}, chain_{std::move(chain)},
          log_{std::move(log_path)} {}
    ~DumpServer() { stop(); }

    bool alive() const noexcept { return pid_ > 0; }

    bool start() {
        stop();
        int to_child[2], from_child[2];
        if (pipe(to_child) != 0 || pipe(from_child) != 0) return false;
        std::vector<std::string> args{bin_, "dump_state_diff", "--datadir=" + datadir_,
                                      "--chain=" + chain_, "--serve"};
        std::vector<char*> argv;
        for (auto& a : args) argv.push_back(a.data());
        argv.push_back(nullptr);
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_adddup2(&fa, to_child[0], 0);
        posix_spawn_file_actions_adddup2(&fa, from_child[1], 1);
        posix_spawn_file_actions_addopen(&fa, 2, log_.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
        for (int fd : {to_child[0], to_child[1], from_child[0], from_child[1]}) {
            posix_spawn_file_actions_addclose(&fa, fd);
        }
        const int rc = posix_spawnp(&pid_, bin_.c_str(), &fa, nullptr, argv.data(), environ);
        posix_spawn_file_actions_destroy(&fa);
        close(to_child[0]);
        close(from_child[1]);
        if (rc != 0) {
            std::fprintf(stderr, "catchup-diff: cannot start %s: %s\n", bin_.c_str(), std::strerror(rc));
            close(to_child[1]);
            close(from_child[0]);
            pid_ = -1;
            return false;
        }
        in_fd_ = to_child[1];
        out_ = fdopen(from_child[0], "r");
        std::string line;
        // The tool logs its startup to stderr; stdout carries only the protocol.
        while (read_line(line)) {
            if (line == "READY") return true;
        }
        std::fprintf(stderr, "catchup-diff: %s exited before READY, see %s\n", bin_.c_str(), log_.c_str());
        stop();
        return false;
    }

    //! One range. False with `err` set on failure; the server is left running
    //! unless it died, in which case alive() turns false.
    bool dump(uint64_t from, uint64_t to, const std::string& prefix, std::string& err) {
        if (!alive()) { err = "not running"; return false; }
        const std::string req = std::to_string(from) + " " + std::to_string(to) + " " + prefix + "\n";
        if (write(in_fd_, req.data(), req.size()) != static_cast<ssize_t>(req.size())) {
            err = "write to dump server failed";
            stop();
            return false;
        }
        std::string line;
        while (read_line(line)) {
            if (line.rfind("OK ", 0) == 0) return true;
            if (line.rfind("ERR ", 0) == 0) { err = line.substr(4); return false; }
        }
        err = "dump server exited";
        stop();
        return false;
    }

    void stop() {
        if (pid_ <= 0) return;
        if (in_fd_ >= 0) { (void)!write(in_fd_, "quit\n", 5); close(in_fd_); in_fd_ = -1; }
        if (out_) { fclose(out_); out_ = nullptr; }
        int status = 0;
        waitpid(pid_, &status, 0);
        pid_ = -1;
    }

  private:
    bool read_line(std::string& line) {
        if (!out_) return false;
        char* buf = nullptr;
        size_t cap = 0;
        const ssize_t n = getline(&buf, &cap, out_);
        if (n < 0) { free(buf); return false; }
        line.assign(buf, static_cast<size_t>(n));
        free(buf);
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
        return true;
    }

    std::string bin_, datadir_, chain_, log_;
    pid_t pid_{-1};
    int in_fd_{-1};
    FILE* out_{nullptr};
};

void usage() {
    std::puts(
        "z6m_node --db <path> --jwt-secret <file> [options]\n"
        "\n"
        "  --db <path>            state database (must already be imported)\n"
        "  --jwt-secret <file>    32-byte hex secret shared with the consensus client\n"
        "  --authrpc-port <n>     Engine API port (default 8551)\n"
        "  --authrpc-addr <ip>    bind address (default 127.0.0.1)\n"
        "  --workers <n>          request workers (default 4)\n"
        "  --retention <n>        blocks of undo journal, witnesses and headers\n"
        "                         kept (default 512). This is also how far back\n"
        "                         --diff-port can serve: a diff is built from the\n"
        "                         undo journal, so a peer bridging a gap of N\n"
        "                         blocks needs a serving node whose retention\n"
        "                         covers N.\n"
        "  --blobs-el <host:port> authrpc of a node with a txpool (Erigon) to\n"
        "                         answer the CL's engine_getBlobs calls from;\n"
        "                         reuses --jwt-secret. Off by default (z6m then\n"
        "                         does not advertise getBlobs and the CL uses p2p).\n"
        "  --no-witness           do not emit an MFBD per block\n"
        "  --keep-witness <n>     keep the last <n> witnesses in memory and dump\n"
        "                         them to disk every <n> blocks (replacing the\n"
        "                         old), instead of writing each into the db on the\n"
        "                         commit path. Default 128 (~1-2 GB); 0 = in-db.\n"
        "  --no-hash-nodes        stop writing the hash-keyed node table, so a\n"
        "                         position the path store is missing fails instead\n"
        "                         of being answered from content. Only on a\n"
        "                         database z6m_dbstat --walk reports clean: any\n"
        "                         existing hole becomes a failure at once.\n"
        "  --catchup-el <host:port>\n"
        "                         JSON-RPC of a peer execution client to walk the\n"
        "                         chain forward from, block by block\n"
        "  --catchup-erigon <datadir>\n"
        "                         with --catchup-el: when more than twice\n"
        "                         --catchup-threshold behind, replay that Erigon's\n"
        "                         state history in ranges instead of executing --\n"
        "                         no execution, one trie fold per range, root-\n"
        "                         verified at the range end. Runs the Erigon\n"
        "                         integration tool's dump_state_diff as a child.\n"
        "  --catchup-dump-bin <path>\n"
        "                         that tool (default: integration-371 on PATH);\n"
        "                         kept resident (--serve) across ranges\n"
        "  --catchup-range <n>    blocks per range (default 2048)\n"
        "  --catchup-threshold <n>\n"
        "                         stay this many blocks short of the peer's tip in\n"
        "                         range mode and execute the rest block by block;\n"
        "                         a diff-applied block has no undo record and\n"
        "                         cannot be unwound (default 64)\n"
        "  --catchup-dir <path>   where ranges are materialised\n"
        "                         (default <db>/../catchup)\n"
        "  --prefetch-threads <n> readers that pull a block's touched trie paths\n"
        "                         into the page cache before the fold (default\n"
        "                         16; 0 = off)\n"
        "  --key-prefetch-threads <n>\n"
        "                         readers that pull the flat state a block is certain\n"
        "                         to touch (recipients and their code, withdrawals, the\n"
        "                         system contracts, senders) into the page cache from\n"
        "                         decode on (default 0 = off)\n"
        "  --node-cache-mb <n>    keep trie nodes across blocks, up to <n> MiB\n"
        "                         (default 0 = off)\n"
        "  --key-prefetch-trie    also walk each key's trie path (off: the workers\n"
        "                         and the fold already walk them)\n"
        "  --prewarm-threads <n>  speculatively execute the block's transactions on\n"
        "                         <n> threads first, to pull its read set into\n"
        "                         memory (default 16; 0 = off)\n"
        "  --exec-start-frac <f>  start the serial execution once this fraction of\n"
        "                         the speculated transactions has run (default 1.0)\n"
        "  --exec-start-cap-ms <n> ...or after the speculation has run <n> ms\n"
        "                         (default 0 = no cap)\n"
        "  --pipeline-walk        with reuse: start the serial pass at once and let\n"
        "                         it wait for each capture (default off)\n"
        "  --pool-nice <n>        nice value for the shared helper threads\n"
        "                         (default 0 = unchanged)\n"
        "  --engine-cpu <n>       pin the block-executing thread to CPU <n>\n"
        "  --reuse-deltas         with reuse: rebase every unobserved balance and\n"
        "                         nonce as a delta, not only the beneficiary's\n"
        "  --shared-code-cache    one code-analysis cache for every EVM, across\n"
        "                         blocks and threads (default: per block)\n"
        "  --pool-cpus <list>     keep the helper threads on these CPUs (\"2-15\")\n"
        "  --reuse-speculation <off|shadow|on>\n"
        "                         keep the speculative pass's per-transaction\n"
        "                         results; shadow validates and compares them\n"
        "                         against the real execution, on applies them\n"
        "                         (default off)\n"
        "  --mdbx-augment-limit <pages>\n"
        "                         how far mdbx scans its free list for a contiguous\n"
        "                         run before growing the file (default 1048576;\n"
        "                         0 = mdbx's own, 1/3 of the database)\n"
        "  --mdbx-lifo            reclaim newest-freed pages first (MDBX_LIFORECLAIM);\n"
        "                         with a small augment limit this skirts a damaged\n"
        "                         GC record, but leaks space on a healthy file\n"
        "  --no-txpool            do not keep a pending-transaction pool (default on;\n"
        "                         fed via z6m_pendingTransactions on the diff port,\n"
        "                         serves engine_getBlobs, pre-executes between blocks)\n"
        "  --txpool-max <n>       pool size (default 50000)\n"
        "  --sync-commit          commit each block before answering VALID, instead\n"
        "                         of on a background thread (the default)\n"
        "  --verify-account-trie  cross-check every account read against the trie\n"
        "                         (diagnostic, ~7 extra random reads per account)\n"
        "  --diff-port <n>        serve state diffs to other nodes on this port\n"
        "                         (0 = off, the default)\n"
        "  --diff-addr <ip>       bind address for the diff API (default 127.0.0.1)\n"
        "  --diff-cache <path>    where prepared diffs are materialised\n"
        "                         (default <db>/../diffcache)\n"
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
    size_t keep_witness = 128;  // in-memory witnesses + batched dump; 0 = in-db
    uint32_t retention = 0;  // 0 = the database default
    bool write_hash_nodes = true;
    std::string catchup, catchup_cl, diff_addr{"127.0.0.1"}, diff_cache, blobs_el;
    std::string catchup_erigon, catchup_dump_bin{"integration-371"}, catchup_dir;
    uint64_t catchup_range = 2048, catchup_threshold = 64;
    unsigned prefetch_threads = 16;
    unsigned prewarm_threads = 16;
    unsigned key_prefetch_threads = 0;
    size_t node_cache_mb = 0;
    bool key_prefetch_trie = false;
    double exec_start_frac = 1.0;
    uint32_t exec_start_cap_ms = 0;
    uint8_t reuse_mode = 0;
    bool pipeline_walk = false;
    bool reuse_general_deltas = false;
    uint32_t reuse_fallback_every = 0;
    int pool_nice = 0;
    int engine_cpu = -1;
    std::string pool_cpus;
    unsigned pool_prewarm_threads = 4;
    // mdbx defaults. --mdbx-lifo and a small --mdbx-augment-limit were the
    // workaround for a damaged GC record (2026-10-14/15); on a healthy file
    // they stop free pages from being reused and the file grew 16 GB/h.
    // 1 M pages (4 GB of free pages per allocation scan): measured on the
    // rebuilt file 2026-10-15 -- commits 1.1 s -> 0.2 s against mdbx's own
    // limit (1/3 of the database), file growth 0.13 GB over 30 blocks.
    size_t mdbx_augment_limit = 1u << 20;
    bool mdbx_lifo = false;
    uint64_t catchup_log_every = 50;
    bool sync_commit = false;
    bool txpool_on = true;
    size_t txpool_max = 50000;
    bool verify_account_trie = false;
    uint16_t diff_port = 0;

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
        else if (a == "--retention") retention = static_cast<uint32_t>(std::stoul(next("--retention")));
        else if (a == "--keep-witness") keep_witness = static_cast<size_t>(std::stoul(next("--keep-witness")));
        else if (a == "--no-witness") emit_witness = false;
        else if (a == "--no-hash-nodes") write_hash_nodes = false;
        else if (a == "--diff-port") diff_port = static_cast<uint16_t>(std::stoi(next("--diff-port")));
        else if (a == "--diff-addr") diff_addr = next("--diff-addr");
        else if (a == "--diff-cache") diff_cache = next("--diff-cache");
        else if (a == "--blobs-el") blobs_el = next("--blobs-el");
        else if (a == "--catchup-el") catchup = next("--catchup-el");
        else if (a == "--catchup-cl") catchup_cl = next("--catchup-cl");
        else if (a == "--catchup-erigon") catchup_erigon = next("--catchup-erigon");
        else if (a == "--catchup-dump-bin") catchup_dump_bin = next("--catchup-dump-bin");
        else if (a == "--catchup-range") catchup_range = std::stoull(next("--catchup-range"));
        else if (a == "--catchup-threshold") catchup_threshold = std::stoull(next("--catchup-threshold"));
        else if (a == "--catchup-dir") catchup_dir = next("--catchup-dir");
        else if (a == "--prefetch-threads") prefetch_threads = static_cast<unsigned>(std::stoul(next("--prefetch-threads")));
        else if (a == "--key-prefetch-threads") key_prefetch_threads = static_cast<unsigned>(std::stoul(next("--key-prefetch-threads")));
        else if (a == "--key-prefetch-trie") key_prefetch_trie = true;
        else if (a == "--node-cache-mb") node_cache_mb = static_cast<size_t>(std::stoul(next("--node-cache-mb")));
        else if (a == "--sync-commit") sync_commit = true;
        else if (a == "--no-txpool") txpool_on = false;
        else if (a == "--txpool-max") txpool_max = std::stoull(next("--txpool-max"));
        else if (a == "--mdbx-augment-limit") mdbx_augment_limit = std::stoull(next("--mdbx-augment-limit"));
        else if (a == "--mdbx-fifo") mdbx_lifo = false;
        else if (a == "--mdbx-lifo") mdbx_lifo = true;
        else if (a == "--prewarm-threads") prewarm_threads = static_cast<unsigned>(std::stoul(next("--prewarm-threads")));
        else if (a == "--exec-start-frac") exec_start_frac = std::stod(next("--exec-start-frac"));
        else if (a == "--exec-start-cap-ms") exec_start_cap_ms = static_cast<uint32_t>(std::stoul(next("--exec-start-cap-ms")));
        else if (a == "--pipeline-walk") pipeline_walk = true;
        else if (a == "--reuse-deltas") reuse_general_deltas = true;
        else if (a == "--reuse-fallback-every") reuse_fallback_every = static_cast<uint32_t>(std::stoul(next("--reuse-fallback-every")));
        else if (a == "--pool-nice") pool_nice = std::stoi(next("--pool-nice"));
        else if (a == "--engine-cpu") engine_cpu = std::stoi(next("--engine-cpu"));
        else if (a == "--shared-code-cache") silkworm::set_shared_code_cache(true);
        else if (a == "--pool-cpus") pool_cpus = next("--pool-cpus");
        else if (a == "--reuse-speculation") {
            const std::string v = next("--reuse-speculation");
            if (v == "off") reuse_mode = 0;
            else if (v == "shadow") reuse_mode = 1;
            else if (v == "on") reuse_mode = 2;
            else { std::fprintf(stderr, "--reuse-speculation: off, shadow or on\n"); return 2; }
        }
        else if (a == "--pool-prewarm-threads") pool_prewarm_threads = static_cast<unsigned>(std::stoul(next("--pool-prewarm-threads")));
        else if (a == "--catchup-log-every") catchup_log_every = std::stoull(next("--catchup-log-every"));
        else if (a == "--verify-account-trie") verify_account_trie = true;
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
    if (!catchup_erigon.empty() && catchup.empty()) {
        std::fprintf(stderr, "--catchup-erigon needs --catchup-el for the peer's tip\n");
        return 2;
    }
    if (catchup_range == 0 || catchup_threshold == 0) {
        std::fprintf(stderr, "--catchup-range and --catchup-threshold must be positive\n");
        return 2;
    }
    if (catchup_dir.empty()) {
        catchup_dir = (std::filesystem::path{db_path}.parent_path() / "catchup").string();
    }

    auto secret = jwt_secret_from_file(jwt_path);
    if (!secret) {
        std::fprintf(stderr, "cannot read a 32-byte hex secret from %s\n", jwt_path.c_str());
        return 1;
    }

    HostDb::Options dbo{};
    if (retention != 0) dbo.retention = retention;
    dbo.write_hash_nodes = write_hash_nodes;
    // A range apply dirties millions of pages in one transaction; past mdbx's
    // default limit (65,536) they spill to disk one at a time. 16 GB of 4 KB
    // pages covers a 2048-block mainnet range in memory.
    if (!catchup_erigon.empty()) dbo.dirty_pages_limit = 4u << 20;
    dbo.rp_augment_limit = mdbx_augment_limit;
    dbo.lifo_reclaim = mdbx_lifo;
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
    pc.keep_witness = keep_witness;
    pc.witness_dir = std::filesystem::path{db_path}.parent_path() / "witnesses";
    pc.prefetch_threads = prefetch_threads;
    pc.prewarm_threads = prewarm_threads;
    pc.key_prefetch_threads = key_prefetch_threads;
    pc.key_prefetch_trie = key_prefetch_trie;
    pc.shared_node_cache_bytes = node_cache_mb << 20;
    pc.exec_start_frac = exec_start_frac;
    pc.exec_start_cap_ms = exec_start_cap_ms;
    pc.reuse_mode = reuse_mode;
    pc.pipeline_walk = pipeline_walk;
    pc.reuse_general_deltas = reuse_general_deltas;
    pc.reuse_fallback_every = reuse_fallback_every;
    pc.pool_nice = pool_nice;
    pc.engine_cpu = engine_cpu;
    pc.pool_cpus = pool_cpus;
    pc.pool_prewarm_threads = pool_prewarm_threads;
    pc.async_commit = !sync_commit;
    std::optional<TxPool> txpool;
    if (txpool_on) {
        txpool.emplace(**db, TxPool::Config{.chain_id = chain_id, .max_txs = txpool_max, .max_per_sender = 64});
        pc.after_commit = [&txpool](uint64_t) { txpool->sweep(); };
        // Warm start: the pool from the last run, re-validated against the
        // state as it is now.
        const auto pool_file = std::filesystem::path{db_path}.parent_path() / "txpool.dat";
        if (const size_t n = txpool->load(pool_file); n > 0) {
            std::printf("txpool: %zu transactions reloaded from %s\n", n, pool_file.string().c_str());
        }
    }
    pc.verify_account_trie = verify_account_trie;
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
    // The trie on disk must agree with the head the meta names. Starting on a
    // database where they disagree does not fail -- the hash-keyed table answers
    // the reads the path store gets wrong -- it just accumulates stale positions
    // until a fold asks for a node neither store has, hours later and nowhere
    // near the cause. Refusing here costs one read.
    {
        auto rtxn = (*db)->begin_read();
        if (rtxn) {
            if (auto v = (*db)->verify_head_root(*rtxn); !v) {
                std::fprintf(stderr,
                             "database's trie does not match its head: meta says block %llu "
                             "root %s, but the account trie's root position holds a different "
                             "node.\nThis is what a reorg over undo records without a node "
                             "journal leaves behind. Re-import, or unwind to a block whose "
                             "trie is intact.\nz6m_dbstat --db %s says which.\n",
                             static_cast<unsigned long long>((*db)->get_meta(*rtxn).head),
                             silkworm::to_hex(silkworm::ByteView{
                                 (*db)->get_meta(*rtxn).state_root.bytes, 32}).c_str(),
                             db_path.c_str());
                return 1;
            }
        }
    }
    std::printf("chain %llu  head %llu  state_root %s\n",
                static_cast<unsigned long long>(chain_id),
                static_cast<unsigned long long>(head.number),
                silkworm::to_hex(silkworm::ByteView{head.state_root.bytes, 32}).c_str());

    EngineApi engine{pipe, **db, **cfg};
    if (txpool) {
        engine.set_txpool(&*txpool);
        pipe.set_txpool(&*txpool);
        std::printf("txpool on (max %zu); feed it with z6m_pendingTransactions on the diff port\n", txpool_max);
    }

    // getBlobs passthrough: z6m keeps no txpool, so it answers the CL's blob
    // requests from a node that does -- Erigon's authrpc, which serves them from
    // its pool. Reuses --jwt-secret, correct where the stack shares one secret
    // (our hoodi/mainnet layout). Off unless --blobs-el is given.
    if (!blobs_el.empty()) {
        const auto colon = blobs_el.rfind(':');
        if (colon == std::string::npos) {
            std::fprintf(stderr, "--blobs-el must be host:port\n");
            return 2;
        }
        engine.set_blob_passthrough(blobs_el.substr(0, colon),
                                    static_cast<uint16_t>(std::stoi(blobs_el.substr(colon + 1))),
                                    *secret);
        std::printf("getBlobs passthrough -> %s\n", blobs_el.c_str());
    }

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

    // The diff API gets its own port and no JWT. It serves state a peer could
    // also get by syncing, so it is not privileged the way the Engine API is --
    // but it does read the disk and pin files, so it stays off unless asked for
    // and on loopback unless bound elsewhere deliberately.
    std::optional<DiffApi> diff_api;
    std::optional<HttpServer> diff_server;
    if (diff_port != 0) {
        DiffApiConfig dc{};
        dc.cache_dir = diff_cache.empty()
                           ? std::filesystem::path{db_path}.parent_path() / "diffcache"
                           : std::filesystem::path{diff_cache};
        diff_api.emplace(**db, dc);
        if (txpool) diff_api->set_txpool(&*txpool);
        // keep_witness 0 keeps witnesses in the database, which this does not
        // read yet: those come back null.
        diff_api->set_witness_source([&pipe](uint64_t n) { return pipe.witness(n); });
        ServerConfig dsc{};
        dsc.host = diff_addr;
        dsc.port = diff_port;
        dsc.workers = 2;
        diff_server.emplace(dsc, [&diff_api](std::string_view b) { return diff_api->handle(b); });
        diff_server->set_get_handler([&diff_api](std::string_view t) { return diff_api->get(t); });
        if (auto r = diff_server->start(); !r) {
            std::fprintf(stderr, "cannot bind diff api on %s:%u\n", diff_addr.c_str(), diff_port);
            return 1;
        }
        std::printf("state diff api on %s:%u (cache %s)\n", diff_addr.c_str(),
                    diff_server->port(), dc.cache_dir.c_str());
    }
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
            uint64_t slot = 0;
            uint64_t reported = 0;
            // Every branch below that waits used to wait silently, and three of
            // them can wait forever. A backfill that stops has spent two
            // debugging sessions being mistaken for a backfill that is slow, so
            // each stall now says what it is waiting for -- once when it starts,
            // not once per retry.
            const char* stalled_on = nullptr;
            uint64_t stall_head = 0;
            auto stall = [&](const char* why, uint64_t at, int seconds) {
                if (stalled_on != why || stall_head != at) {
                    stalled_on = why;
                    stall_head = at;
                    std::fprintf(stderr, "cl-catchup: at %llu, waiting: %s\n",
                                 static_cast<unsigned long long>(at), why);
                }
                std::this_thread::sleep_for(std::chrono::seconds(seconds));
            };
            auto progressed = [&] { stalled_on = nullptr; };

            while (g_stop == 0) {
                const auto h = engine.head_locked();

                // Locate our position once, then walk forward. The earlier
                // design walked back from the CL head every round, which is
                // O(gap) full-block fetches repeated each time and cannot
                // converge if the chain outruns the walk -- and it applied
                // nothing until the whole gap was in memory.
                if (slot == 0) {
                    auto s = cl.slot_for_block(h.number + 1);
                    if (!s) {
                        stall("the CL is not answering", h.number, 6);
                        continue;
                    }
                    if (!s->has_value()) {
                        // At or ahead of the CL head: newPayload has it from here.
                        stall("nothing past our head on the CL yet", h.number, 4);
                        continue;
                    }
                    slot = **s;
                    std::printf("cl-catchup: block %llu is at slot %llu\n",
                                static_cast<unsigned long long>(h.number + 1),
                                static_cast<unsigned long long>(slot));
                    std::fflush(stdout);
                }

                auto got = cl.payload_at_slot(slot);
                if (!got) {
                    // Not an empty slot -- that is the has_value() case below.
                    // This is the CL refusing, and the refusal that matters is
                    // HTTP 500: it rebuilds payloads by asking ITS execution
                    // client, and when that client is this node the request is
                    // circular and will never succeed. Say which, and re-locate
                    // rather than asking the same slot forever.
                    if (cl.last_status() == 500) {
                        stall("the CL cannot rebuild that payload (its execution "
                              "client is us, and we do not have the block)",
                              h.number, 15);
                    } else {
                        stall("the CL request failed", h.number, 4);
                    }
                    slot = 0;
                    continue;
                }
                if (!got->has_value()) {
                    ++slot;  // empty slot, ordinary
                    continue;
                }
                const auto& cp = **got;
                if (cp.parent_hash != h.hash) {
                    // Lost our place. One case we can fix ourselves: our head is
                    // a fork block (newPayload executed a side-chain block the
                    // CL then dropped). Ask the CL for the canonical block at
                    // OUR height; if it is not ours and its parent is a block we
                    // hold, unwind to that parent and let the loop execute the
                    // canonical one. Without this the node sat on a dropped
                    // branch until another execution client was brought up.
                    bool recovered = false;
                    if (auto s2 = cl.slot_for_block(h.number); s2 && *s2) {
                        if (auto got2 = cl.payload_at_slot(**s2); got2 && *got2 &&
                            (*got2)->number == h.number && (*got2)->block_hash != h.hash) {
                            auto rtxn = (*db)->begin_read();
                            std::optional<uint64_t> pnum;
                            if (rtxn) {
                                pnum = (*db)->block_number_by_hash(*rtxn, (*got2)->parent_hash);
                                rtxn->abort();
                            }
                            if (pnum && *pnum < h.number) {
                                std::printf("cl-catchup: our %llu is not the CL's; unwinding to %llu\n",
                                            static_cast<unsigned long long>(h.number),
                                            static_cast<unsigned long long>(*pnum));
                                std::fflush(stdout);
                                if (engine.unwind_locked(*pnum)) recovered = true;
                            }
                        }
                    }
                    if (!recovered) {
                        stall("the next block's parent is not our head (reorg, or the "
                              "Engine API moved us)", h.number, 2);
                    }
                    slot = 0;
                    continue;
                }

                evmc::bytes32 claimed{};
                auto blk = payload_to_block(cp.engine_json, cp.parent_beacon_block_root,
                                            cp.requests_hash, claimed);
                if (!blk) {
                    std::fprintf(stderr, "cl-catchup: block %llu did not rebuild\n",
                                 static_cast<unsigned long long>(cp.number));
                    std::this_thread::sleep_for(std::chrono::seconds(10));
                    slot = 0;
                    continue;
                }
                const uint64_t gas_used = blk->header.gas_used;
                auto out = engine.execute_locked(std::move(*blk));
                if (out.status != BlockPipeline::Outcome::Status::kValid) {
                    std::fprintf(stderr, "cl-catchup: block %llu not valid (%s%s)\n",
                                 static_cast<unsigned long long>(cp.number),
                                 out.validation_error.c_str(),
                                 out.status == BlockPipeline::Outcome::Status::kInternalError
                                     ? to_string(out.internal) : "");
                    std::this_thread::sleep_for(std::chrono::seconds(10));
                    slot = 0;
                    continue;
                }
                ++slot;
                progressed();
                if (cp.number - reported >= catchup_log_every) {
                    reported = cp.number;
                    // Where node reads came from, not just how far we got. A
                    // fallback is the path store missing a position the fold
                    // asked for, answered from content instead -- which is the
                    // one number that says whether the hash-keyed write can go
                    // (unit 17 §17.12). It was never surfaced here, which is why
                    // the gap it measures went unnoticed for as long as it did.
                    const auto nr = engine.node_reads();
                    std::printf("cl-catchup %llu  reads: %llu by position, %llu stale, "
                                "%llu by hash  ms: anc=%u snd=%u pre=%u exec=%u pf=%u root=%u wit=%u "
                                "prev_commit=%u  db: acct=%zu/%ums slot=%zu/%ums code=%zu/%ums "
                                "gas=%llu\n",
                                static_cast<unsigned long long>(cp.number),
                                static_cast<unsigned long long>(nr.path_hits),
                                static_cast<unsigned long long>(nr.path_bad),
                                static_cast<unsigned long long>(nr.hash_fallbacks),
                                out.ancestors_ms, out.senders_ms, out.prewarm_ms, out.exec_ms, out.prefetch_ms,
                                out.root_ms, out.witness_ms, out.commit_ms, out.db_accounts,
                                out.db_account_ms, out.db_slots, out.db_slot_ms, out.db_codes,
                                out.db_code_ms,
                                static_cast<unsigned long long>(gas_used));
                    std::fflush(stdout);
                }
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
            uint64_t path_hits = 0, fallbacks = 0, stale = 0;
            evmc::bytes32 last_unplannable{};
            // Range mode is on until an apply fails. A failed apply changed
            // nothing (it is one transaction), so per-block execution from
            // the same head is always a valid way forward.
            bool diff_ok = !catchup_erigon.empty();
            const char* chain_name = erigon_chain_name(chain_id);
            if (diff_ok && chain_name == nullptr) {
                std::fprintf(stderr, "catchup-diff: no Erigon chain name for id %llu; "
                                     "executing block by block\n",
                             static_cast<unsigned long long>(chain_id));
                diff_ok = false;
            }
            std::unique_ptr<DumpServer> dumper;
            if (diff_ok) {
                std::error_code ec;
                std::filesystem::create_directories(catchup_dir, ec);
                dumper = std::make_unique<DumpServer>(
                    catchup_dump_bin, catchup_erigon, chain_name,
                    (std::filesystem::path{catchup_dir} / "dump.log").string());
            }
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
                // Is the CL asking for a branch we are not on? Checked before
                // fetching the next block, because on an abandoned branch there
                // is no next block to fetch and the node would otherwise sit
                // there forever -- which is exactly what happened on hoodi.
                if (auto want = engine.wanted_head(); want && *want != h.hash) {
                    struct ElHeaders final : HeaderSource {
                        ElFetch* el;
                        // The peer indexes by number, so the fork point is found
                        // by binary search rather than by walking back from the
                        // peer's head -- which on a node far behind is tens of
                        // thousands of fetches to locate a fork one block deep.
                        std::optional<evmc::bytes32> canonical_at(uint64_t n) override {
                            auto raw = el->raw_block(n);
                            if (!raw) return std::nullopt;
                            silkworm::Block b;
                            silkworm::ByteView v{raw->data(), raw->size()};
                            if (!silkworm::rlp::decode(v, b, silkworm::rlp::Leftover::kProhibit)) {
                                return std::nullopt;
                            }
                            return b.header.hash();
                        }
                        std::optional<silkworm::BlockHeader> by_hash(
                            const evmc::bytes32& hash) override {
                            auto raw = el->raw_block_by_hash(hash);
                            if (!raw) return std::nullopt;
                            silkworm::Block b;
                            silkworm::ByteView v{raw->data(), raw->size()};
                            if (!silkworm::rlp::decode(v, b, silkworm::rlp::Leftover::kProhibit)) {
                                return std::nullopt;
                            }
                            return b.header;
                        }
                    } hs;
                    hs.el = &el;

                    auto rtxn = (*db)->begin_read();
                    std::optional<ReorgPlan> plan;
                    if (rtxn) {
                        auto p = plan_reorg(**db, *rtxn, hs, *want, dbo.retention);
                        if (p) {
                            plan = *p;
                        } else if (*want != last_unplannable) {
                            // Log once per distinct target. Silence here is what
                            // made this hard to see: the branch was entered and
                            // gave up without a word.
                            last_unplannable = *want;
                            std::fprintf(stderr,
                                         "reorg: cannot locate a fork point for %s "
                                         "(unknown to the peer, or deeper than %u blocks)\n",
                                         silkworm::to_hex(
                                             silkworm::ByteView{want->bytes, 32}).c_str(),
                                         dbo.retention);
                        }
                        rtxn->abort();
                    }
                    if (plan && !plan->is_extension && plan->depth > 0) {
                        std::printf("reorg: unwinding %llu blocks to %llu to follow the CL\n",
                                    static_cast<unsigned long long>(plan->depth),
                                    static_cast<unsigned long long>(plan->common_ancestor));
                        std::fflush(stdout);
                        if (auto u = engine.unwind_locked(plan->common_ancestor); !u) {
                            std::fprintf(stderr, "reorg: unwind to %llu failed\n",
                                         static_cast<unsigned long long>(plan->common_ancestor));
                            std::this_thread::sleep_for(std::chrono::seconds(30));
                        }
                        continue;  // re-read the head and walk forward on the new branch
                    }
                }

                // Range mode: far behind, replay the peer's state history in
                // ranges rather than executing block by block (design review,
                // docs/host-exec/design-review-catchup-throughput.md). No
                // execution, no undo journal, no witness; one trie fold per
                // range, verified by the root at its end. It stops `threshold`
                // blocks short of the peer's tip because a diff-applied block
                // cannot be unwound, so the tail -- where a reorg can still
                // reach -- is left to per-block execution, which can.
                if (diff_ok && *peer > h.number + 2 * catchup_threshold) {
                    const uint64_t from = h.number;
                    const uint64_t to = std::min(from + catchup_range, *peer - catchup_threshold);
                    const std::string prefix =
                        (std::filesystem::path{catchup_dir} /
                         ("d-" + std::to_string(from) + "-" + std::to_string(to))).string();
                    const auto t0 = std::chrono::steady_clock::now();
                    if (!dumper->alive() && !dumper->start()) {
                        std::this_thread::sleep_for(std::chrono::seconds(30));
                        continue;
                    }
                    const auto t_ready = std::chrono::steady_clock::now();
                    std::string derr;
                    const bool dumped = dumper->dump(from, to, prefix, derr);
                    const auto t1 = std::chrono::steady_clock::now();
                    if (!dumped) {
                        std::fprintf(stderr, "catchup-diff: dump %llu..%llu failed: %s (log: %s/dump.log)\n",
                                     static_cast<unsigned long long>(from),
                                     static_cast<unsigned long long>(to), derr.c_str(),
                                     catchup_dir.c_str());
                        std::this_thread::sleep_for(std::chrono::seconds(30));
                        continue;
                    }
                    const double open_s = std::chrono::duration<double>(t_ready - t0).count();
                    auto rep = engine.apply_diff_locked(prefix);
                    const auto t2 = std::chrono::steady_clock::now();
                    if (!rep) {
                        std::fprintf(stderr, "catchup-diff: apply %llu..%llu failed (%s); "
                                             "falling back to per-block execution\n",
                                     static_cast<unsigned long long>(from),
                                     static_cast<unsigned long long>(to), to_string(rep.error()));
                        diff_ok = false;
                        continue;
                    }
                    const double dump_s = std::chrono::duration<double>(t1 - t_ready).count();
                    const double apply_s = std::chrono::duration<double>(t2 - t1).count();
                    std::printf("catchup-diff %llu -> %llu  %llu blocks  open %.1fs  dump %.1fs  apply %.1fs  "
                                "%.1f blocks/s  accounts=%llu slots=%llu codes=%llu nodes=%llu\n",
                                static_cast<unsigned long long>(from),
                                static_cast<unsigned long long>(to),
                                static_cast<unsigned long long>(to - from), open_s, dump_s, apply_s,
                                static_cast<double>(to - from) / std::max(open_s + dump_s + apply_s, 1e-9),
                                static_cast<unsigned long long>(rep->accounts + rep->accounts_gone),
                                static_cast<unsigned long long>(rep->slots + rep->slots_gone),
                                static_cast<unsigned long long>(rep->codes),
                                static_cast<unsigned long long>(rep->nodes));
                    std::fflush(stdout);
                    for (const char* ext : {".dacct", ".dstor", ".dcode", ".dhdrs", ".dmeta.json"}) {
                        std::error_code ec;
                        std::filesystem::remove(prefix + ext, ec);
                    }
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
                    // The peer is on a different branch at our head. Do not
                    // follow it on our own -- that would reorg our state without
                    // the consensus client having asked -- but do NOT exit
                    // either. Exiting here is what left the node stranded: the
                    // reorg check above needs a forkchoice from the CL to act
                    // on, and a thread that has returned can never see one.
                    std::fprintf(stderr,
                                 "catchup: parent mismatch at %llu; waiting for the CL\n",
                                 static_cast<unsigned long long>(next_n));
                    std::this_thread::sleep_for(std::chrono::seconds(5));
                    continue;
                }
                const uint64_t gas_used = blk.header.gas_used;
                auto out = engine.execute_locked(std::move(blk));
                if (out.status != BlockPipeline::Outcome::Status::kValid) {
                    // Also a wait rather than an exit: an invalid block here may
                    // be one the CL is about to reorg away from, and a thread
                    // that has returned cannot follow it when that happens.
                    std::fprintf(stderr, "catchup: block %llu not valid (%s%s)\n",
                                 static_cast<unsigned long long>(next_n),
                                 out.validation_error.c_str(),
                                 out.status == BlockPipeline::Outcome::Status::kInternalError
                                     ? to_string(out.internal) : "");
                    std::this_thread::sleep_for(std::chrono::seconds(10));
                    continue;
                }
                // Where the trie reads came from. A nonzero fallback count means
                // the path-keyed store did not answer on its own and the
                // hash-keyed table covered for it -- the exact condition that
                // stayed invisible for 49,400 blocks (unit 17 §17.9).
                path_hits += out.node_path_hits;
                fallbacks += out.node_hash_fallbacks;
                stale += out.node_path_bad;
                if (next_n - reported >= catchup_log_every || *peer - next_n < 4) {
                    reported = next_n;
                    std::printf("catchup %llu / %llu  path=%llu stale=%llu fallback=%llu"
                                "  ms: anc=%u snd=%u pre=%u exec=%u pf=%u root=%u wit=%u "
                                "prev_commit=%u  db: acct=%zu/%ums slot=%zu/%ums code=%zu/%ums "
                                "gas=%llu\n",
                                static_cast<unsigned long long>(next_n),
                                static_cast<unsigned long long>(*peer),
                                static_cast<unsigned long long>(path_hits),
                                static_cast<unsigned long long>(stale),
                                static_cast<unsigned long long>(fallbacks),
                                out.ancestors_ms, out.senders_ms, out.prewarm_ms, out.exec_ms,
                                out.prefetch_ms, out.root_ms, out.witness_ms, out.commit_ms,
                                out.db_accounts, out.db_account_ms, out.db_slots, out.db_slot_ms,
                                out.db_codes, out.db_code_ms,
                                static_cast<unsigned long long>(gas_used));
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
            // Node reads belong on the steady-state line, not only on the
            // catch-up one. A node driven by its consensus client never prints
            // the catch-up line at all, and that is exactly the configuration
            // this number has to be watched in (unit 17 §17.12).
            const auto nr = engine.node_reads();
            if (txpool) {
                const auto ps = txpool->stats();
                const auto pp = pipe.pool_prewarm_stats();
                std::printf("txpool pending=%zu blobs=%zu accepted=%llu rejected=%llu included=%llu stale=%llu expired=%llu  "
                            "prewarm rounds=%llu txs=%llu positions=%llu ms=%llu interrupted=%llu\n",
                            ps.pending, ps.blobs, static_cast<unsigned long long>(ps.accepted),
                            static_cast<unsigned long long>(ps.rejected),
                            static_cast<unsigned long long>(ps.included),
                            static_cast<unsigned long long>(ps.stale),
                            static_cast<unsigned long long>(ps.expired),
                            static_cast<unsigned long long>(pp.rounds),
                            static_cast<unsigned long long>(pp.txs),
                            static_cast<unsigned long long>(pp.positions),
                            static_cast<unsigned long long>(pp.ms),
                            static_cast<unsigned long long>(pp.interrupted));
            }
            std::printf("head %llu  valid=%llu invalid=%llu syncing=%llu reorg=%llu "
                        "auth_fail=%llu  reads: %llu by position, %llu stale, %llu by hash\n",
                        static_cast<unsigned long long>(h.number),
                        static_cast<unsigned long long>(v),
                        static_cast<unsigned long long>(engine.payloads_invalid()),
                        static_cast<unsigned long long>(engine.payloads_syncing()),
                        static_cast<unsigned long long>(engine.shallow_reorgs()),
                        static_cast<unsigned long long>(server.auth_failures()),
                        static_cast<unsigned long long>(nr.path_hits),
                        static_cast<unsigned long long>(nr.path_bad),
                        static_cast<unsigned long long>(nr.hash_fallbacks));
            std::fflush(stdout);
        }
    }
    server.stop();
    if (txpool) {
        const auto pool_file = std::filesystem::path{db_path}.parent_path() / "txpool.dat";
        if (txpool->save(pool_file)) {
            std::printf("txpool: %zu transactions saved\n", txpool->stats().pending);
        }
    }
    if (catcher.joinable()) catcher.join();
    if (cl_catcher.joinable()) cl_catcher.join();
    std::puts("stopped");
    return 0;
}
