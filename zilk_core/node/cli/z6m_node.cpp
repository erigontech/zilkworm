// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The node: an execution client driven by a consensus client over the Engine
// API, with no second EL involved. See docs/host-exec/impl/11.

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cmath>
#include <csignal>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sched.h>
#endif

extern char** environ;

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/diff_api.hpp>
#include <zilk_core/node/diff_saver.hpp>
#include <zilk_core/node/engine_api.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/cl_catchup.hpp>
#include <zilk_core/node/cl_fetch.hpp>
#include <zilk_core/node/reorg.hpp>
#include <zilk_core/node/txpool.hpp>
#include <zilk_core/node/el_fetch.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/jwt.hpp>
#include <zilk_core/node/pool_fold.hpp>

#include <zilk_core/core/rlp/decode.hpp>

using namespace zilkworm::host;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

// Leaf-stub counters (unit 18): how many leaf writes became stubs, how many
// reads synthesized a leaf, and the two faults -- a stub whose flat row is
// gone and, with --verify-stub-reads, a synthesized leaf whose keccak is not
// the stored hash.
void print_stub_stats(const zilkworm::host::HostDb& db) {
    const auto ss = db.stub_stats();
    std::printf("stubs: written=%llu full=%llu probed=%llu  reads=%llu unresolved=%llu hash_bad=%llu  "
                "faults by site: other=%llu prefetch=%llu backend=%llu walk=%llu\n",
                static_cast<unsigned long long>(ss.leaves_stubbed),
                static_cast<unsigned long long>(ss.leaves_full_no_preimage),
                static_cast<unsigned long long>(ss.leaves_probed),
                static_cast<unsigned long long>(ss.stub_reads),
                static_cast<unsigned long long>(ss.stub_unresolved),
                static_cast<unsigned long long>(ss.stub_hash_bad),
                static_cast<unsigned long long>(ss.faults_by_site[0]),
                static_cast<unsigned long long>(ss.faults_by_site[1]),
                static_cast<unsigned long long>(ss.faults_by_site[2]),
                static_cast<unsigned long long>(ss.faults_by_site[3]));
}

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

// Flag values. Every numeric flag goes through these. std::sto* took "512MiB" for
// 512, turned -1 into 4294967295 threads, wrapped a port past 65535, and on
// anything else threw out of main(), which has no handler: std::terminate, a core
// file and no usage text. These take the whole string or nothing, inside the
// range the flag can hold, and say which flag and why; the caller returns 2.

constexpr uint64_t kAnyValue = std::numeric_limits<uint64_t>::max();
//! Beyond this a thread count is a typo, not a configuration.
constexpr uint64_t kMaxThreads = 256;
//! glibc's CPU_SETSIZE - 1.
constexpr uint64_t kMaxCpu = 1023;

bool bad_flag(const char* flag, const std::string& v, const char* why) {
    std::fprintf(stderr, "%s: '%s' %s\n", flag, v.c_str(), why);
    return false;
}

//! An unsigned decimal in [lo, hi] (hi is also capped at what T holds).
template <class T>
bool uint_flag(const char* flag, const std::string& v, uint64_t lo, uint64_t hi, T& out) {
    static_assert(std::is_unsigned_v<T>);
    hi = std::min<uint64_t>(hi, std::numeric_limits<T>::max());
    if (!v.empty() && v[0] == '-') return bad_flag(flag, v, "must not be negative");
    uint64_t x = 0;
    const char* const last = v.data() + v.size();
    const auto [stop, ec] = std::from_chars(v.data(), last, x);
    if (ec == std::errc::result_out_of_range) return bad_flag(flag, v, "is too large");
    if (ec != std::errc{} || stop != last) return bad_flag(flag, v, "is not a whole number");
    if (x < lo || x > hi) {
        std::fprintf(stderr, "%s: '%s' is out of range (%llu to %llu)\n", flag, v.c_str(),
                     static_cast<unsigned long long>(lo), static_cast<unsigned long long>(hi));
        return false;
    }
    out = static_cast<T>(x);
    return true;
}

//! A number in [0, 1]. "nan" and "inf" parse as doubles, and a NaN would reach a
//! size_t cast in the pipeline.
bool fraction_flag(const char* flag, const std::string& v, double& out) {
    double x = 0;
    const char* const last = v.data() + v.size();
    const auto [stop, ec] = std::from_chars(v.data(), last, x);
    if (ec == std::errc::result_out_of_range) return bad_flag(flag, v, "is out of range (0 to 1)");
    if (ec != std::errc{} || stop != last || !std::isfinite(x)) return bad_flag(flag, v, "is not a number");
    if (x < 0.0 || x > 1.0) return bad_flag(flag, v, "is out of range (0 to 1)");
    out = x;
    return true;
}

//! "host:port", the port being what follows the last colon.
bool endpoint_flag(const char* flag, const std::string& v, std::string& hostname, uint16_t& port) {
    const auto colon = v.rfind(':');
    if (colon == std::string::npos || colon == 0) return bad_flag(flag, v, "must be host:port");
    const std::string label = std::string{flag} + " port";
    if (!uint_flag(label.c_str(), v.substr(colon + 1), 1, 65535, port)) return false;
    hostname = v.substr(0, colon);
    return true;
}

//! "2-15,17": the CPUs a list names. The pipeline's own parser skips a part it
//! cannot read and says nothing, so a typo became "no pinning".
bool cpu_list_flag(const char* flag, const std::string& v, std::vector<unsigned>& cpus) {
    cpus.clear();
    size_t pos = 0;
    for (;;) {
        size_t comma = v.find(',', pos);
        if (comma == std::string::npos) comma = v.size();
        const std::string part = v.substr(pos, comma - pos);
        const size_t dash = part.find('-');
        unsigned a = 0, b = 0;
        if (!uint_flag(flag, part.substr(0, dash), 0, kMaxCpu, a)) return false;
        if (dash == std::string::npos) b = a;
        else if (!uint_flag(flag, part.substr(dash + 1), 0, kMaxCpu, b)) return false;
        if (a > b) return bad_flag(flag, v, "has a range that runs backwards");
        for (unsigned c = a; c <= b; ++c) cpus.push_back(c);
        if (comma == v.size()) break;
        pos = comma + 1;
    }
    return true;
}

#ifdef __linux__
//! Whether the kernel lets a thread of this process pin itself to one of `cpus`, which
//! is what the pipeline does and ignores the failure of: --engine-cpu 99 pinned
//! nothing, on every block, silently. A throwaway thread tries it, so no thread that
//! lives on inherits a changed mask. The mask this thread started with is not the
//! answer: taskset narrows it, and a thread can still move itself to any CPU the
//! cpuset allows.
bool can_pin_to_any(const std::vector<unsigned>& cpus) {
    bool ok = false;
    std::thread probe([&] {
        for (const unsigned c : cpus) {
            cpu_set_t one;
            CPU_ZERO(&one);
            CPU_SET(static_cast<size_t>(c), &one);
            if (sched_setaffinity(0, sizeof one, &one) == 0) {
                ok = true;
                break;
            }
        }
    });
    probe.join();
    return ok;
}
#endif

void usage() {
    std::puts(
        "z6m_node --db <path> --jwt-secret <file> [options]\n"
        "\n"
        "  --db <path>            state database (must already be imported)\n"
        "  --jwt-secret <file>    32-byte hex secret shared with the consensus client\n"
        "  --authrpc-port <n>     Engine API port (default 8551)\n"
        "  --authrpc-addr <ip>    bind address (default 127.0.0.1)\n"
        "  --workers <n>          request workers, 1 to 256 (default 4)\n"
        "  --retention <n>        blocks of undo journal, witnesses and headers\n"
        "                         kept (default 512). This is also how far back\n"
        "                         --diff-port can serve: a diff is built from the\n"
        "                         undo journal, so a peer bridging a gap of N\n"
        "                         blocks needs a serving node whose retention\n"
        "                         covers N. With --save-diff on and no --retention\n"
        "                         passed, retention is raised to every + lag + 64\n"
        "                         on its own; a value passed here that is smaller\n"
        "                         than that is refused (exit 2).\n"
        "  --save-diff <dir>      write the collapsed diff of every (b - every, b]\n"
        "                         the head crosses, as dir/diff-<from>-<to>.z6s, once\n"
        "                         the head is --save-diff-lag past b (unit 19 §19.3);\n"
        "                         needs --retention >= every + lag + 64. Off by default\n"
        "  --save-diff-every <n>  the boundary spacing (default 1000)\n"
        "  --save-diff-lag <n>    blocks past a boundary before its file is written\n"
        "                         (default 96)\n"
        "  --blobs-el <host:port> authrpc of a node with a txpool (Erigon) to\n"
        "                         answer the CL's engine_getBlobs calls from;\n"
        "                         reuses --jwt-secret. Off by default (z6m then\n"
        "                         does not advertise getBlobs and the CL uses p2p).\n"
        "  --no-witness           do not emit an MFBD per block\n"
        "  --witness-dir <path>   where the witness log lives (default: next to the\n"
        "                         database); another drive keeps its writes off\n"
        "                         the database's\n"
        "  --keep-witness <n>     keep the last <n> witnesses in memory and dump\n"
        "                         them to disk every <n> blocks (replacing the\n"
        "                         old), instead of writing each into the db on the\n"
        "                         commit path. Default 128 (~1-2 GB); 0 = in-db.\n"
        "  --stub-storage-leaves  write storage leaves as stubs too (schema 3 stores\n"
        "                         converted with --storage-stubs run with this on)\n"
        "  --mdbx-writemap        open mdbx with MDBX_WRITEMAP (dirty pages in the\n"
        "                         mapping, not malloc'd copies): write-path experiment\n"
        "  --mdbx-nordahead       open mdbx with MDBX_NORDAHEAD (no kernel readahead)\n"
        "  --no-extent-prefault   fault a region extent page by page instead of one\n"
        "                         madvise per lookup (measurement)\n"
        "  --verify-stub-reads    recompute keccak of every leaf synthesized from a\n"
        "                         stub row and refuse one that does not match the\n"
        "                         stored hash (unit 18; counted as stub_hash_bad)\n"
        "  --extent-dir <dir>     the extent region of a split store (unit 18 §18.5):\n"
        "                         required for, and only for, a store converted with\n"
        "                         z6m_dbcopy --extent-dir\n"
        "  --no-hash-nodes        stop writing the hash-keyed node table, so a\n"
        "                         position the path store is missing fails instead\n"
        "                         of being answered from content. Only on a\n"
        "                         database z6m_dbstat --walk reports clean: any\n"
        "                         existing hole becomes a failure at once.\n"
        "  --catchup-el <host:port>\n"
        "                         JSON-RPC of a peer execution client to walk the\n"
        "                         chain forward from, block by block\n"
        "  --catchup-cl <host:port>\n"
        "                         beacon API of the consensus client to walk the chain\n"
        "                         forward from, block by block: needs no second\n"
        "                         execution client, but reaches back only as far as the\n"
        "                         CL keeps full payloads. When our head is not on the\n"
        "                         CL's chain it finds the fork point in the CL's blocks\n"
        "                         and unwinds to it; what the CL cannot serve (HTTP\n"
        "                         500/404 for blocks it has blinded) is reported once a\n"
        "                         minute with the remedy (CATCHUP=el)\n"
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
        "  --catchup-log-every <n>\n"
        "                         blocks between catch-up progress lines (default 50)\n"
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
        "  --cache-persist <dir>  write the cross-block trie nodes (--node-cache-mb)\n"
        "                         to <dir> at a clean shutdown and read them back\n"
        "                         at startup, so a restart that lands on the head\n"
        "                         the dump was taken at resumes warm. One file per\n"
        "                         head, older ones deleted; any other head, a bad\n"
        "                         checksum or a missing file starts cold, as before\n"
        "                         (default off)\n"
        "  --flat-cache-mb <n>    keep flat state (accounts, storage slots, code)\n"
        "                         across blocks, up to <n> MiB: reads ask it before\n"
        "                         mdbx, each commit updates it, an unwind or a diff\n"
        "                         drops it (default 0 = off)\n"
        "  --key-prefetch-trie    also walk each key's trie path (off: the workers\n"
        "                         and the fold already walk them)\n"
        "  --parallel-folds <n>   fold the storage tries of a block on <n> helper\n"
        "                         threads instead of one after another (default 0 =\n"
        "                         off); the state root, the write set and the witness\n"
        "                         are the same. A block whose root check fails is run\n"
        "                         again with serial folds before any verdict. At most\n"
        "                         the helper pool's size is used\n"
        "  --parallel-account-fold <on|off|alternate>\n"
        "                         also fold the account trie on those threads, split\n"
        "                         over the 16 children of its root: the state root, the\n"
        "                         rows written and their order, the witness are the\n"
        "                         same. Needs --parallel-folds. A block with too few\n"
        "                         account updates, a deleted account or a root that is\n"
        "                         not a branch is folded on the engine thread as before.\n"
        "                         off (the default); alternate: on for the blocks whose\n"
        "                         number has bit 3 set, to compare both in one run\n"
        "                         (acct_fold_mode, acct_fold_parts on the VALID line)\n"
        "  --witness-overlap <on|off|alternate>\n"
        "                         build the part of the witness that needs no trie node\n"
        "                         (code store, pre-state, ancestors, the block's RLP) on\n"
        "                         a helper thread from the end of the serial pass, beside\n"
        "                         the root check, instead of after it; the MFBD is the\n"
        "                         same bytes. off (the default); alternate: on for the\n"
        "                         blocks whose number has bit 4 set (wit_overlap_mode,\n"
        "                         wit_overlap_us on the VALID line)\n"
        "  --prefetch-skip-warmed <on|off>\n"
        "                         the trie-path prefetch after the speculative pass skips\n"
        "                         the paths the shared warming already walked into the\n"
        "                         node cache (only when it walked every path it was\n"
        "                         given). off (the default); pf_skip on the VALID line\n"
        "  --witness-defer <on|off>\n"
        "                         reply VALID once the root and receipts are checked and\n"
        "                         build the witness after it, on the commit thread; it is\n"
        "                         servable a few ms after the reply. A witness that fails\n"
        "                         to assemble then leaves the block without one. off (the\n"
        "                         default); not with --witness-overlap on (wit_defer,\n"
        "                         wit_defer_mode/us/bytes on the VALID line)\n"
        "  --prewarm-threads <n>  speculatively execute the block's transactions on\n"
        "                         <n> threads first, to pull its read set into\n"
        "                         memory (default 16; 0 = off)\n"
        "  --warm-shared <on|off|alternate>\n"
        "                         how the speculative workers warm the trie paths of\n"
        "                         what they touched: on (the default) puts them on one\n"
        "                         queue, each published as soon as the transaction that\n"
        "                         touched it has run, a path two workers touched warmed\n"
        "                         once, and every worker that is done (or had no\n"
        "                         transaction) warms from it until it is empty; off: each\n"
        "                         worker warms its own list, alone, after its last\n"
        "                         transaction; alternate: on for odd-numbered blocks, off\n"
        "                         for even ones, to compare the two in one run (warm_mode\n"
        "                         on the VALID line)\n"
        "  --warm-width <n>       with --warm-shared on: at most <n> threads warm paths at\n"
        "                         the same moment, the others that are done wait (default\n"
        "                         24; 0 = all of them). Each has a read on the drive: the\n"
        "                         NVMe answers at its usual latency to some 16-32 reads in\n"
        "                         flight and slowly past that (docs/host-exec/speed-loop.md)\n"
        "  --warm-io-threads <n>  with --warm-shared on: <n> more helper-pool threads that\n"
        "                         run no transaction and only warm from the queue, from\n"
        "                         the first path published (default 0). Each holds a\n"
        "                         reader slot for life; they count in --warm-width\n"
        "  --warm-barrier <on|off|alternate>\n"
        "                         with --warm-shared on: while the engine thread still\n"
        "                         waits for the last speculated transaction of the block to\n"
        "                         publish what it read (ms.prewarm), narrow the warmers to\n"
        "                         --warm-barrier-width and hand the whole --warm-width back\n"
        "                         when that wait ends, so that the drive is left to the\n"
        "                         transactions still running; alternate: on odd-numbered\n"
        "                         blocks, off on the others, to compare the two in one run\n"
        "                         (kWarmBarrierBit: one block on, one off, because the\n"
        "                         drive's slow states span tens of blocks; the same bit as\n"
        "                         --warm-shared alternate, which the two cannot share)\n"
        "  --warm-barrier-width <n>\n"
        "                         with --warm-barrier on or alternate: how many threads may\n"
        "                         warm paths during that wait (default 0: off)\n"
        "  --spec-schedule <static|chains|alternate>\n"
        "                         how the speculative workers are given the block's\n"
        "                         transactions: static: each sender's transactions go to the\n"
        "                         bucket its address hashes to, with whatever else hashed\n"
        "                         there, before the workers start; chains: each sender's\n"
        "                         transactions are a chain, the chains are sorted heaviest\n"
        "                         first (by the sum of their gas limits) and each worker takes\n"
        "                         the next that fits its share of the block's gas limit as soon\n"
        "                         as it is free, so the slowest worker ends about when the\n"
        "                         heaviest chain does (the default: speculation -10 % on\n"
        "                         mainnet, matched by gas); alternate: chains on\n"
        "                         blocks whose number has bit 1 set, static on the others, to\n"
        "                         compare the two in one run (spec_sched on the VALID line; it\n"
        "                         composes with --warm-shared alternate, which splits on bit 0)\n"
        "  --spec-chain-order <gas|weighted>\n"
        "                         the order the chains are claimed in: gas (the default) by\n"
        "                         the sum of their gas limits; weighted by the heavier of\n"
        "                         that and 300,000 a transaction, so that a chain of many\n"
        "                         small transactions -- whose gas says little of what\n"
        "                         running it costs, and which is claimed last and run back\n"
        "                         to back -- is claimed in the first wave. It matters only\n"
        "                         while the chains are claimed (--spec-schedule chains or\n"
        "                         alternate)\n"
        "  --respec <on|off|alternate>\n"
        "                         run the transactions whose speculative capture the serial\n"
        "                         pass is predicted to find stale (a hot token balance, a pool,\n"
        "                         the fee recipient) again, on threads of their own, against\n"
        "                         the state the earlier transactions are predicted to leave,\n"
        "                         and let the serial pass try that second capture first (its\n"
        "                         checks are the same: only the work moves). on (the default:\n"
        "                         the serial pass -17 % on mainnet, matched by gas); off;\n"
        "                         alternate: on for the blocks whose number has bit\n"
        "                         2 set, to compare both in one run (respec_mode on the VALID\n"
        "                         line). Needs --reuse-speculation shadow or on, --reuse-deltas\n"
        "                         and no --pipeline-walk or --exec-start-frac below 1\n"
        "  --respec-chain <on|off>\n"
        "                         on (the default): a transaction that reads what another\n"
        "                         predicted conflict wrote waits for that one's second capture\n"
        "                         and runs on it, link by link along a chain (swaps through one\n"
        "                         pool, transfers to one balance); off: such a transaction is\n"
        "                         left to the serial pass, and only the first link of a chain\n"
        "                         is resolved\n"
        "  --respec-threads <n>   threads for it (default 8), kept for life, each with a reader\n"
        "                         slot\n"
        "  --respec-wait-us <n>   the serial pass waits for a second capture that a thread is\n"
        "                         making at most <n> us (default 1000), and 6 times that in all\n"
        "                         for a block, then executes the transaction itself; one that no\n"
        "                         thread has started is not waited for\n"
        "  --respec-rounds <2|3>  how many rounds the re-speculation runs (default 2, which is\n"
        "                         what it has always done). 3: the second captures the serial pass\n"
        "                         is predicted to find stale are run again too, against the state\n"
        "                         the second captures leave (the twice-updated overlay), and the\n"
        "                         serial pass tries that third capture where the second one failed,\n"
        "                         before it falls back to executing the transaction. The third\n"
        "                         round runs on the same threads as the second, once they have\n"
        "                         drained it, and its waits share the second's budget, so nothing\n"
        "                         here can stretch a payload beyond that budget; a third capture\n"
        "                         that fails or is missing falls back exactly as without it\n"
        "  --exec-start-frac <f>  start the serial execution once this fraction (0 to 1)\n"
        "                         of the speculated transactions has run (default 1.0)\n"
        "  --exec-start-cap-ms <n> ...or after the speculation has run <n> ms\n"
        "                         (default 0 = no cap)\n"
        "  --pipeline-walk        with reuse: start the serial pass at once and let\n"
        "                         it wait for each capture (default off)\n"
        "  --spec-race <on|off>   with --reuse-speculation on: release the serial pass\n"
        "                         at the cap (--exec-start-cap-ms, 4 ms when unset)\n"
        "                         and let it run beside the workers still going: it\n"
        "                         takes each capture as it is published, waits -- at\n"
        "                         most --spec-race-wait-us, and a budget for the block\n"
        "                         -- for one that is still being made, and executes\n"
        "                         what no worker has begun. The re-speculation plans\n"
        "                         on the captures that have published; the runs it\n"
        "                         starts for the rest are wasted, never wrong\n"
        "                         (default off)\n"
        "  --spec-race-wait-us <n>\n"
        "                         the most the serial pass waits for one capture that\n"
        "                         a worker is still making (default 2000), and thrice\n"
        "                         that in all for a block, then it executes the\n"
        "                         transaction itself\n"
        "  --spec-race-reexec-max-gas <gas>\n"
        "                         with --spec-race on: from this gas limit up, a\n"
        "                         transaction nobody has begun is waited for too, and\n"
        "                         a capture a worker is making is waited for with no\n"
        "                         limit but a safety cap (200 ms, which a bug alone\n"
        "                         can reach), none of it charged to the block's\n"
        "                         budget: the pass's re-execution of what a worker is\n"
        "                         running or about to run is what made the race cost\n"
        "                         more than it saved. Lighter transactions nobody has\n"
        "                         begun are still executed at once (default 0 = the\n"
        "                         bounded waits above)\n"
        "  --pool-nice <n>        nice value (0 to 19) for the shared helper threads\n"
        "                         (default 0 = unchanged)\n"
        "  --engine-cpu <n>       pin the block-executing thread to CPU <n>. That thread\n"
        "                         is a request worker, which stays pinned, and the\n"
        "                         txpool's pre-execution is not kept off the CPU: it is\n"
        "                         not the engine's alone\n"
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
        "  --reuse-fallback-every <n>\n"
        "                         test only: run every <n>th block whose execution\n"
        "                         applied reuse results (on), used the node cache,\n"
        "                         the flat cache, or folded on the helper threads\n"
        "                         (--parallel-folds) again without them, as after a\n"
        "                         failed check\n"
        "                         (default 0 = never)\n"
        "  --mdbx-augment-limit <pages>\n"
        "                         how far mdbx scans its free list for a contiguous\n"
        "                         run before growing the file (default 1048576;\n"
        "                         0 = mdbx's own, 1/3 of the database)\n"
        "  --mdbx-lifo            reclaim newest-freed pages first (MDBX_LIFORECLAIM);\n"
        "                         with a small augment limit this skirts a damaged\n"
        "                         GC record, but leaks space on a healthy file\n"
        "  --no-bal               do not record the block access list (unit 19 §19.3;\n"
        "                         default on: one list per block in the `bal` table)\n"
        "  --no-txpool            do not keep a pending-transaction pool (default on;\n"
        "                         fed via z6m_pendingTransactions on the diff port,\n"
        "                         serves engine_getBlobs, pre-executes between blocks)\n"
        "  --txpool-max <n>       pool size (default 50000)\n"
        "  --pool-prewarm-threads <n>\n"
        "                         threads for the pool's pre-execution between blocks\n"
        "                         (default 4)\n"
        "  --coalesce-meter <on|off>\n"
        "                         meter, for every block that lands, how many of its\n"
        "                         trie-node, account and slot row writes the 8 and the 32\n"
        "                         blocks before it also made (what a node that commits\n"
        "                         every K blocks would not write), and print it as\n"
        "                         \"coalesce\" on the next VALID line. Runs on the commit\n"
        "                         thread: about 1 ms and 10-20 MB, which the next block\n"
        "                         waits for when blocks come back to back (default off)\n"
        "  --serial-meter <on|off>\n"
        "                         meter the serial pass of a block that has captures\n"
        "                         (--reuse-speculation shadow or on): the time of its\n"
        "                         transaction loop lap by lap (validate, the capture's\n"
        "                         read-set check, rebase, apply, re-execution) and what\n"
        "                         each lap read from the database, as \"ser_*\" in\n"
        "                         \"us\".\"parts\" on the VALID line. A few clock reads per\n"
        "                         transaction (default on)\n"
        "  --sync-commit          commit each block before answering VALID, instead\n"
        "                         of on a background thread (the default); the txpool's\n"
        "                         sweep after each commit then runs before VALID too\n"
        "  --no-reaper            free what a block held (its state, node cache and\n"
        "                         reuse table) before answering VALID, instead of on\n"
        "                         a background thread after it (the default)\n"
        "  --verify-account-trie  cross-check every account read against the trie\n"
        "                         (diagnostic, ~7 extra random reads per account)\n"
        "  --diff-port <n>        serve state diffs to other nodes on this port\n"
        "                         (0 = off, the default)\n"
        "  --diff-addr <ip>       bind address for the diff API (default 127.0.0.1)\n"
        "  --diff-cache <path>    where prepared diffs are materialised\n"
        "                         (default <db>/../diffcache)\n"
        "\n"
        "Numeric flags take a whole number: no sign, no unit (--node-cache-mb and\n"
        "--flat-cache-mb are in MiB), thread counts at most 256. A flag that cannot take effect with the others\n"
        "is refused (exit 2) when it would change what the node does, and warned about\n"
        "when it is merely ignored.\n"
        "\n"
        "No TLS. The Engine API is expected on loopback; put a terminator in\n"
        "front of it if it must not be.\n");
}

}  // namespace

int main(int argc, char** argv) {
    std::string db_path, jwt_path, addr{"127.0.0.1"}, extent_dir;
    uint16_t port = 8551;
    size_t workers = 4;
    bool emit_witness = true;
    size_t keep_witness = 128;  // in-memory witnesses + batched dump; 0 = in-db
    std::string witness_dir;    // default: <db dir>/witnesses
    uint32_t retention = 0;  // 0 = the database default; raised by --save-diff when no value was passed
    bool retention_given = false;
    std::string save_diff_dir;  // empty = off
    uint64_t save_diff_every = 1000, save_diff_lag = 96;
    bool write_hash_nodes = true;
    bool verify_stub_reads = false;
    bool stub_storage_leaves = false;
    bool extent_prefault = true;
    bool mdbx_writemap = false, mdbx_nordahead = false;
    std::string catchup, catchup_cl, diff_addr{"127.0.0.1"}, diff_cache, blobs_el;
    // The host:port flags, split once at the command line: the catch-up threads used
    // to parse theirs with std::stoi, where a throw is std::terminate.
    std::string blobs_host, catchup_host, catchup_cl_host;
    uint16_t blobs_port = 0, catchup_port = 0, catchup_cl_port = 0;
    std::string catchup_erigon, catchup_dump_bin{"integration-371"}, catchup_dir;
    uint64_t catchup_range = 2048, catchup_threshold = 64;
    unsigned prefetch_threads = 16;
    bool prefetch_skip_warmed = false;  // --prefetch-skip-warmed: the prefetch leaves out what the warming walked
    unsigned prewarm_threads = 16;
    bool warm_shared = true;
    bool warm_alternate = false;  // --warm-shared alternate
    SpecSchedule spec_schedule = SpecSchedule::kChains;  // the node's default; Config's stays kAlternate
    bool spec_schedule_given = false;
    bool spec_chain_weighted = false;  // --spec-chain-order weighted: chains claimed by 300,000 a transaction too
    unsigned warm_width = 24;  // BlockPipeline::Config::warm_width
    bool warm_width_given = false;
    unsigned warm_io_threads = 0;
    uint8_t warm_barrier = 0;        // --warm-barrier: 0 off, 1 on, 2 alternate
    unsigned warm_barrier_width = 0;  // --warm-barrier-width: the threads that warm while the barrier waits
    uint8_t respec_mode = 1;  // --respec: 0 off, 1 on (the node's default; Config's is off), 2 alternate
    bool respec_given = false;  // the warnings below are for an explicit --respec only: it is on by default
    unsigned respec_threads = 8;
    bool respec_threads_given = false;
    unsigned respec_wait_us = 1000;
    bool respec_chain = true;
    bool respec_chain_given = false;
    unsigned respec_rounds = 2;  // --respec-rounds: how many rounds the re-speculation runs (respec.hpp)
    bool respec_rounds_given = false;
    unsigned key_prefetch_threads = 0;
    size_t node_cache_mb = 0;
    std::string cache_persist;  // --cache-persist <dir>; empty = off
    unsigned parallel_folds = 0;
    uint8_t parallel_account_fold = 0;  // --parallel-account-fold: 0 off, 1 on, 2 alternate
    uint8_t witness_overlap = 0;        // --witness-overlap: 0 off, 1 on, 2 alternate
    bool witness_defer = false;         // --witness-defer: the witness built after VALID, on the commit thread
    size_t flat_cache_mb = 0;
    bool key_prefetch_trie = false;
    double exec_start_frac = 1.0;
    uint32_t exec_start_cap_ms = 0;
    uint8_t reuse_mode = 0;
    bool pipeline_walk = false;
    bool spec_race = false;             // --spec-race: the serial pass released at the cap, running beside the workers
    unsigned spec_race_wait_us = 2000;  // --spec-race-wait-us: its wait for one capture that is being made
    uint64_t spec_race_reexec_max_gas = 0;  // --spec-race-reexec-max-gas: queued from this gas limit up are waited for
    bool reuse_general_deltas = false;
    uint32_t reuse_fallback_every = 0;
    int pool_nice = 0;
    int engine_cpu = -1;
    std::string pool_cpus;
    std::vector<unsigned> pool_cpu_list;  // pool_cpus, parsed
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
    bool coalesce_meter = false;
    bool no_reaper = false;
    bool serial_meter = true;
    bool txpool_on = true;
    bool record_bal = true;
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
        // A numeric flag: its next argument, checked, into `dst` (see uint_flag).
        auto num = [&](const char* flag, auto& dst, uint64_t lo, uint64_t hi) {
            return uint_flag(flag, next(flag), lo, hi, dst);
        };
        if (a == "--db") db_path = next("--db");
        else if (a == "--jwt-secret") jwt_path = next("--jwt-secret");
        else if (a == "--authrpc-port") { if (!num("--authrpc-port", port, 0, 65535)) return 2; }
        else if (a == "--authrpc-addr") addr = next("--authrpc-addr");
        else if (a == "--workers") { if (!num("--workers", workers, 1, kMaxThreads)) return 2; }
        else if (a == "--retention") {
            if (!num("--retention", retention, 0, kAnyValue)) return 2;
            retention_given = true;
        }
        else if (a == "--save-diff") save_diff_dir = next("--save-diff");
        else if (a == "--save-diff-every") { if (!num("--save-diff-every", save_diff_every, 1, kAnyValue)) return 2; }
        else if (a == "--save-diff-lag") { if (!num("--save-diff-lag", save_diff_lag, 0, kAnyValue)) return 2; }
        else if (a == "--keep-witness") { if (!num("--keep-witness", keep_witness, 0, kAnyValue)) return 2; }
        else if (a == "--witness-dir") witness_dir = next("--witness-dir");
        else if (a == "--no-witness") emit_witness = false;
        else if (a == "--no-hash-nodes") write_hash_nodes = false;
        else if (a == "--extent-dir") extent_dir = next("--extent-dir");
        else if (a == "--verify-stub-reads") verify_stub_reads = true;
        else if (a == "--stub-storage-leaves") stub_storage_leaves = true;
        else if (a == "--no-extent-prefault") extent_prefault = false;
        else if (a == "--mdbx-writemap") mdbx_writemap = true;
        else if (a == "--mdbx-nordahead") mdbx_nordahead = true;
        else if (a == "--diff-port") { if (!num("--diff-port", diff_port, 0, 65535)) return 2; }
        else if (a == "--diff-addr") diff_addr = next("--diff-addr");
        else if (a == "--diff-cache") diff_cache = next("--diff-cache");
        else if (a == "--blobs-el") {
            blobs_el = next("--blobs-el");
            if (!blobs_el.empty() && !endpoint_flag("--blobs-el", blobs_el, blobs_host, blobs_port)) return 2;
        }
        else if (a == "--catchup-el") {
            catchup = next("--catchup-el");
            if (!catchup.empty() && !endpoint_flag("--catchup-el", catchup, catchup_host, catchup_port)) return 2;
        }
        else if (a == "--catchup-cl") {
            catchup_cl = next("--catchup-cl");
            if (!catchup_cl.empty() &&
                !endpoint_flag("--catchup-cl", catchup_cl, catchup_cl_host, catchup_cl_port)) return 2;
        }
        else if (a == "--catchup-erigon") catchup_erigon = next("--catchup-erigon");
        else if (a == "--catchup-dump-bin") catchup_dump_bin = next("--catchup-dump-bin");
        else if (a == "--catchup-range") { if (!num("--catchup-range", catchup_range, 0, kAnyValue)) return 2; }
        else if (a == "--catchup-threshold") { if (!num("--catchup-threshold", catchup_threshold, 0, kAnyValue)) return 2; }
        else if (a == "--catchup-dir") catchup_dir = next("--catchup-dir");
        else if (a == "--prefetch-threads") { if (!num("--prefetch-threads", prefetch_threads, 0, kMaxThreads)) return 2; }
        else if (a == "--key-prefetch-threads") { if (!num("--key-prefetch-threads", key_prefetch_threads, 0, kMaxThreads)) return 2; }
        else if (a == "--key-prefetch-trie") key_prefetch_trie = true;
        else if (a == "--parallel-folds") { if (!num("--parallel-folds", parallel_folds, 0, kMaxThreads)) return 2; }
        else if (a == "--parallel-account-fold") {
            const std::string v = next("--parallel-account-fold");
            if (v == "off") parallel_account_fold = 0;
            else if (v == "on") parallel_account_fold = 1;
            else if (v == "alternate") parallel_account_fold = 2;
            else { std::fprintf(stderr, "--parallel-account-fold: on, off or alternate\n"); return 2; }
        }
        else if (a == "--witness-defer") {
            const std::string v = next("--witness-defer");
            if (v == "off") witness_defer = false;
            else if (v == "on") witness_defer = true;
            else { std::fprintf(stderr, "--witness-defer: on or off\n"); return 2; }
        }
        else if (a == "--witness-overlap") {
            const std::string v = next("--witness-overlap");
            if (v == "off") witness_overlap = 0;
            else if (v == "on") witness_overlap = 1;
            else if (v == "alternate") witness_overlap = 2;
            else { std::fprintf(stderr, "--witness-overlap: on, off or alternate\n"); return 2; }
        }
        else if (a == "--node-cache-mb") {
            // In MiB, and shifted into bytes below: past this the shift wraps.
            if (!num("--node-cache-mb", node_cache_mb, 0, std::numeric_limits<size_t>::max() >> 20)) return 2;
        }
        else if (a == "--cache-persist") cache_persist = next("--cache-persist");
        else if (a == "--flat-cache-mb") {
            // In MiB, and shifted into bytes below: past this the shift wraps.
            if (!num("--flat-cache-mb", flat_cache_mb, 0, std::numeric_limits<size_t>::max() >> 20)) return 2;
        }
        else if (a == "--coalesce-meter") {
            const std::string v = next("--coalesce-meter");
            if (v == "on") coalesce_meter = true;
            else if (v == "off") coalesce_meter = false;
            else { std::fprintf(stderr, "--coalesce-meter: on or off\n"); return 2; }
        }
        else if (a == "--serial-meter") {
            const std::string v = next("--serial-meter");
            if (v == "on") serial_meter = true;
            else if (v == "off") serial_meter = false;
            else { std::fprintf(stderr, "--serial-meter: on or off\n"); return 2; }
        }
        else if (a == "--sync-commit") sync_commit = true;
        else if (a == "--no-reaper") no_reaper = true;
        else if (a == "--no-txpool") txpool_on = false;
        else if (a == "--no-bal") record_bal = false;
        else if (a == "--txpool-max") { if (!num("--txpool-max", txpool_max, 0, kAnyValue)) return 2; }
        else if (a == "--mdbx-augment-limit") { if (!num("--mdbx-augment-limit", mdbx_augment_limit, 0, kAnyValue)) return 2; }
        else if (a == "--mdbx-fifo") mdbx_lifo = false;
        else if (a == "--mdbx-lifo") mdbx_lifo = true;
        else if (a == "--prewarm-threads") { if (!num("--prewarm-threads", prewarm_threads, 0, kMaxThreads)) return 2; }
        else if (a == "--prefetch-skip-warmed") {
            const std::string v = next("--prefetch-skip-warmed");
            if (v == "on") prefetch_skip_warmed = true;
            else if (v == "off") prefetch_skip_warmed = false;
            else { std::fprintf(stderr, "--prefetch-skip-warmed: on or off\n"); return 2; }
        }
        else if (a == "--warm-shared") {
            const std::string v = next("--warm-shared");
            if (v == "on") warm_shared = true;
            else if (v == "off") warm_shared = false;
            else if (v == "alternate") warm_shared = warm_alternate = true;
            else { std::fprintf(stderr, "--warm-shared: on, off or alternate\n"); return 2; }
        }
        else if (a == "--warm-width") {
            if (!num("--warm-width", warm_width, 0, kMaxThreads)) return 2;
            warm_width_given = true;
        }
        else if (a == "--warm-io-threads") { if (!num("--warm-io-threads", warm_io_threads, 0, kMaxThreads)) return 2; }
        else if (a == "--warm-barrier") {
            const std::string v = next("--warm-barrier");
            if (v == "off") warm_barrier = 0;
            else if (v == "on") warm_barrier = 1;
            else if (v == "alternate") warm_barrier = 2;
            else { std::fprintf(stderr, "--warm-barrier: on, off or alternate\n"); return 2; }
        }
        else if (a == "--warm-barrier-width") {
            if (!num("--warm-barrier-width", warm_barrier_width, 0, kMaxThreads)) return 2;
        }
        else if (a == "--spec-schedule") {
            const std::string v = next("--spec-schedule");
            if (v == "static") spec_schedule = SpecSchedule::kStatic;
            else if (v == "chains") spec_schedule = SpecSchedule::kChains;
            else if (v == "alternate") spec_schedule = SpecSchedule::kAlternate;
            else { std::fprintf(stderr, "--spec-schedule: static, chains or alternate\n"); return 2; }
            spec_schedule_given = true;
        }
        else if (a == "--spec-chain-order") {
            const std::string v = next("--spec-chain-order");
            if (v == "gas") spec_chain_weighted = false;
            else if (v == "weighted") spec_chain_weighted = true;
            else { std::fprintf(stderr, "--spec-chain-order: gas or weighted\n"); return 2; }
        }
        else if (a == "--respec") {
            const std::string v = next("--respec");
            if (v == "off") respec_mode = 0;
            else if (v == "on") respec_mode = 1;
            else if (v == "alternate") respec_mode = 2;
            else { std::fprintf(stderr, "--respec: on, off or alternate\n"); return 2; }
            respec_given = true;
        }
        else if (a == "--respec-threads") {
            if (!num("--respec-threads", respec_threads, 0, kMaxThreads)) return 2;
            respec_threads_given = true;
        }
        else if (a == "--respec-chain") {
            const std::string v = next("--respec-chain");
            if (v == "on") respec_chain = true;
            else if (v == "off") respec_chain = false;
            else { std::fprintf(stderr, "--respec-chain: on or off\n"); return 2; }
            respec_chain_given = true;
        }
        else if (a == "--respec-wait-us") { if (!num("--respec-wait-us", respec_wait_us, 0, 1000000)) return 2; }
        else if (a == "--respec-rounds") {
            if (!num("--respec-rounds", respec_rounds, 2, 3)) return 2;
            respec_rounds_given = true;
        }
        else if (a == "--exec-start-frac") {
            if (!fraction_flag("--exec-start-frac", next("--exec-start-frac"), exec_start_frac)) return 2;
        }
        else if (a == "--exec-start-cap-ms") { if (!num("--exec-start-cap-ms", exec_start_cap_ms, 0, kAnyValue)) return 2; }
        else if (a == "--pipeline-walk") pipeline_walk = true;
        else if (a == "--spec-race") {
            const std::string v = next("--spec-race");
            if (v == "on") spec_race = true;
            else if (v == "off") spec_race = false;
            else { std::fprintf(stderr, "--spec-race: on or off\n"); return 2; }
        }
        else if (a == "--spec-race-wait-us") { if (!num("--spec-race-wait-us", spec_race_wait_us, 0, 1000000)) return 2; }
        else if (a == "--spec-race-reexec-max-gas") {
            if (!num("--spec-race-reexec-max-gas", spec_race_reexec_max_gas, 0, kAnyValue)) return 2;
        }
        else if (a == "--reuse-deltas") reuse_general_deltas = true;
        else if (a == "--reuse-fallback-every") { if (!num("--reuse-fallback-every", reuse_fallback_every, 0, kAnyValue)) return 2; }
        else if (a == "--pool-nice") {
            // The pipeline applies only a positive value; a negative one would need privileges.
            unsigned n = 0;
            if (!num("--pool-nice", n, 0, 19)) return 2;
            pool_nice = static_cast<int>(n);
        }
        else if (a == "--engine-cpu") {
            unsigned n = 0;
            if (!num("--engine-cpu", n, 0, kMaxCpu)) return 2;
            engine_cpu = static_cast<int>(n);
        }
        else if (a == "--shared-code-cache") silkworm::set_shared_code_cache(true);
        else if (a == "--pool-cpus") {
            pool_cpus = next("--pool-cpus");
            if (!pool_cpus.empty() && !cpu_list_flag("--pool-cpus", pool_cpus, pool_cpu_list)) return 2;
        }
        else if (a == "--reuse-speculation") {
            const std::string v = next("--reuse-speculation");
            if (v == "off") reuse_mode = 0;
            else if (v == "shadow") reuse_mode = 1;
            else if (v == "on") reuse_mode = 2;
            else { std::fprintf(stderr, "--reuse-speculation: off, shadow or on\n"); return 2; }
        }
        else if (a == "--pool-prewarm-threads") { if (!num("--pool-prewarm-threads", pool_prewarm_threads, 0, kMaxThreads)) return 2; }
        else if (a == "--catchup-log-every") { if (!num("--catchup-log-every", catchup_log_every, 0, kAnyValue)) return 2; }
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
    if (!save_diff_dir.empty()) {
        // A boundary's diff is built from the undo journal once the head is
        // `lag` past it, and the journal is pruned at head - retention: the
        // range's first block must still be there, with room for the worker
        // to be late.
        const uint64_t need = save_diff_every + save_diff_lag + 64;
        // The diff window is the reason a saving node keeps a journal at all,
        // so with --save-diff on and --retention never passed the default
        // window (the database's 512) is raised to what the saver needs rather
        // than refused here. A value that was passed is the operator's, and
        // one too small for it stays fatal. A window past 32 bits cannot be
        // expressed as --retention anyway; it falls to the check below.
        if (!retention_given && retention == 0 && need <= std::numeric_limits<uint32_t>::max()) {
            retention = static_cast<uint32_t>(need);
            std::printf("--save-diff: no --retention given; raising retention to %llu (every + lag + 64)\n",
                        static_cast<unsigned long long>(retention));
        }
        const uint64_t effective_retention = retention != 0 ? retention : HostDb::Options{}.retention;
        if (effective_retention < need) {
            std::printf("{\"fatal\":\"--save-diff needs --retention >= %llu\"}\n", static_cast<unsigned long long>(need));
            return 2;
        }
        std::error_code ec;
        std::filesystem::create_directories(save_diff_dir, ec);
        if (ec) {
            std::printf("{\"fatal\":\"--save-diff: cannot create %s: %s\"}\n", save_diff_dir.c_str(), ec.message().c_str());
            return 2;
        }
    }
    if (catchup_range == 0 || catchup_threshold == 0) {
        std::fprintf(stderr, "--catchup-range and --catchup-threshold must be positive\n");
        return 2;
    }
    if (catchup_dir.empty()) {
        catchup_dir = (std::filesystem::path{db_path}.parent_path() / "catchup").string();
    }

    // Flags that cannot take effect with the others. Each of these used to run the
    // node as something other than what was asked, without a word. What would change
    // what the node does is refused here, before the database or a port is touched;
    // a flag that is merely ignored is warned about, so a command line that started
    // before keeps starting.
    const auto warn = [](const char* what) { std::fprintf(stderr, "warning: %s\n", what); };
    if (reuse_mode != 0 && prewarm_threads <= 1) {
        std::fprintf(stderr,
                     "--reuse-speculation %s reuses the speculative pass, which --prewarm-threads %u "
                     "turns off (it needs 2 or more)\n",
                     reuse_mode == 1 ? "shadow" : "on", prewarm_threads);
        return 2;
    }
    if (reuse_mode == 0) {
        if (pipeline_walk) warn("--pipeline-walk has no effect without --reuse-speculation shadow or on");
        if (reuse_general_deltas) warn("--reuse-deltas has no effect without --reuse-speculation shadow or on");
    }
    if (spec_race && reuse_mode != 2) {
        std::fprintf(stderr,
                     "--spec-race races the serial pass against the captures the workers publish, which "
                     "--reuse-speculation %s does not keep: it needs on\n",
                     reuse_mode == 0 ? "off" : "shadow");
        return 2;
    }
    if (spec_race && pipeline_walk) {
        warn("--spec-race has no effect with --pipeline-walk, whose serial pass starts at once and waits for "
             "every capture");
    }
    if (spec_race_reexec_max_gas != 0 && !spec_race) {
        warn("--spec-race-reexec-max-gas has no effect without --spec-race on, whose waits it shapes");
    }
    if (reuse_fallback_every != 0 && reuse_mode != 2 && node_cache_mb == 0 && parallel_folds == 0 &&
        flat_cache_mb == 0) {
        warn("--reuse-fallback-every has no effect without --reuse-speculation on, --node-cache-mb, "
             "--flat-cache-mb or --parallel-folds");
    }
    if (exec_start_frac < 1.0 || exec_start_cap_ms != 0) {
        if (prewarm_threads <= 1) {
            warn("--exec-start-frac and --exec-start-cap-ms have no effect without a speculative "
                 "pass (--prewarm-threads above 1)");
        } else if (reuse_mode != 0 && pipeline_walk) {
            warn("--exec-start-frac and --exec-start-cap-ms have no effect with --pipeline-walk, "
                 "whose serial pass starts at once");
        }
    }
    if (spec_schedule_given && prewarm_threads <= 1) {
        warn("--spec-schedule has no effect without a speculative pass (--prewarm-threads above 1)");
    }
    if (spec_chain_weighted && prewarm_threads <= 1) {
        warn("--spec-chain-order has no effect without a speculative pass (--prewarm-threads above 1)");
    } else if (spec_chain_weighted && spec_schedule == SpecSchedule::kStatic) {
        warn("--spec-chain-order has no effect while the chains are not claimed (--spec-schedule static)");
    }
    if (spec_schedule != SpecSchedule::kStatic && prewarm_threads > 1 && reuse_mode != 0 &&
        (pipeline_walk || exec_start_frac < 1.0 || exec_start_cap_ms != 0 || spec_race)) {
        warn("--spec-schedule chains claims the chains heaviest first, not in index order, while a serial pass "
             "that starts before every worker is done (--pipeline-walk, --exec-start-frac, --exec-start-cap-ms, "
             "--spec-race) wants the captures of the first transactions first: --spec-schedule static fits that better");
    }
    if (key_prefetch_trie && key_prefetch_threads == 0) {
        warn("--key-prefetch-trie has no effect without --key-prefetch-threads");
    }
    if (warm_width_given && (!warm_shared || prewarm_threads <= 1)) {
        warn("--warm-width has no effect without --warm-shared on and a speculative pass "
             "(--prewarm-threads above 1)");
    }
    if (warm_io_threads != 0 && (!warm_shared || prewarm_threads <= 1)) {
        warn("--warm-io-threads has no effect without --warm-shared on and a speculative pass "
             "(--prewarm-threads above 1)");
    }
    // The barrier cap is a cap on the shared warm queue, so it needs the queue: a run of it that is off warms nothing
    // shared to narrow. The mode and its width are each the other's precondition, and either alone is a silent no-op.
    if (warm_barrier_width != 0 && (!warm_shared || prewarm_threads <= 1)) {
        warn("--warm-barrier-width has no effect without --warm-shared on and a speculative pass "
             "(--prewarm-threads above 1)");
    } else if (warm_barrier != 0 && warm_barrier_width == 0) {
        warn("--warm-barrier has no effect without --warm-barrier-width: it says how far to narrow the drain, "
             "which is --warm-width wide otherwise");
    } else if (warm_barrier == 0 && warm_barrier_width != 0) {
        warn("--warm-barrier-width has no effect without --warm-barrier on or alternate");
    }
    // WarmQueue::limit() is the smaller of the cap and the width, so a cap that is not below --warm-width narrows nothing
    // and the arm that was to be treated runs the queue exactly as its control does. The line says so afterwards
    // (us.parts.warm_barrier is the limit that bound, not the cap that was asked for), but a window that cannot answer its
    // question should not have to be read to find that out -- "no effect" and "no change" look the same in the figures.
    if (warm_barrier != 0 && warm_barrier_width != 0 && warm_width != 0 && warm_barrier_width >= warm_width) {
        warn("--warm-barrier-width is not below --warm-width, so the arm that narrows the drain warms at the width the "
             "other arm warms at: lower the cap or raise --warm-width, or the A/B measures one arm twice");
    }
    // --warm-shared alternate and --warm-barrier alternate both alternate on the block number's bit 0 (kWarmBarrierBit),
    // and the barrier is a cap on the very queue that withholds on half the blocks: the treated arm would be a subset of
    // the odd blocks, and the control would contain blocks with no shared queue to narrow at all. That is an A/B of two
    // things at once, and every figure in it would still look like one. Refused, not warned.
    if (warm_alternate && warm_barrier == 2) {
        std::fprintf(stderr,
                     "--warm-shared alternate and --warm-barrier alternate alternate on the same bit of the block number, "
                     "and the barrier caps the queue that withholds on half the blocks: run one of the two in alternate "
                     "and the other on or off\n");
        return 2;
    }
    if (!cache_persist.empty() && node_cache_mb == 0) {
        warn("--cache-persist has no effect without --node-cache-mb, the cache it persists");
    }
    // The re-speculation needs the captures of every worker before the serial pass starts, and general deltas (it predicts with
    // the same comparisons the serial pass makes).
    const bool respec_active = respec_mode != 0 && respec_threads > 0 && reuse_mode != 0 && prewarm_threads > 1;
    if (respec_given && respec_mode != 0 && reuse_mode == 0) {
        warn("--respec has no effect without --reuse-speculation shadow or on");
    } else if (respec_given && respec_mode != 0 && prewarm_threads <= 1) {
        warn("--respec has no effect without a speculative pass (--prewarm-threads above 1)");
    } else if (respec_mode != 0 && respec_threads == 0 && respec_threads_given) {
        warn("--respec has no effect with --respec-threads 0");
    } else if (respec_active) {
        if (!reuse_general_deltas) warn("--respec runs no block without --reuse-deltas (respec_mode 2 on the VALID line)");
        if (pipeline_walk) warn("--respec runs no block with --pipeline-walk, whose serial pass starts before the captures exist");
        if (spec_race) {
            warn("--spec-race releases the serial pass at the cap, so --respec plans on the captures that have "
                 "published (the runs it starts for the rest are wasted, never wrong)");
        } else if (exec_start_frac < 1.0 || exec_start_cap_ms != 0) {
            warn("--respec runs only the blocks whose speculative workers have all run when the serial pass starts "
                 "(--exec-start-frac 1.0 and no --exec-start-cap-ms)");
        }
    }
    if (respec_mode == 0 && (respec_threads_given || respec_wait_us != 1000 || respec_chain_given || respec_rounds_given)) {
        warn("--respec-threads, --respec-chain, --respec-wait-us and --respec-rounds have no effect without --respec on or alternate");
    } else if (respec_rounds_given && respec_rounds >= 3 && !respec_active) {
        warn("--respec-rounds 3 has no effect without the re-speculation (--respec on or alternate, --reuse-speculation, "
             "--reuse-deltas, --prewarm-threads above 1, --respec-threads above 0)");
    }
    // The helper pool: the speculative workers and, beside them, the threads that only warm from the shared queue.
    const unsigned warm_helpers = warm_shared && prewarm_threads > 1 ? warm_io_threads : 0u;
    if (parallel_folds > std::max({prewarm_threads + warm_helpers, prefetch_threads, 2u})) {
        warn("--parallel-folds is more than the helper pool (the larger of --prewarm-threads, with "
             "--warm-io-threads on top, and --prefetch-threads), which is the most it can use");
    }
    if (parallel_account_fold != 0 && parallel_folds == 0) {
        warn("--parallel-account-fold has no effect without --parallel-folds (its workers are those threads): "
             "acct_fold_mode 2 on the VALID line");
    }
    if (witness_overlap != 0 && !emit_witness) warn("--witness-overlap has no effect with --no-witness");
    if (witness_defer && !emit_witness) warn("--witness-defer has no effect with --no-witness");
    if (witness_defer && witness_overlap == 1) warn("--witness-defer has no effect with --witness-overlap on");
    parallel_folds_setting().store(parallel_folds);
    if (sync_commit && txpool_on) {
        warn("--sync-commit also runs the txpool's sweep (its nonce re-checks read the database) "
             "on the engine thread before VALID; --no-txpool measures the commit alone");
    }
#ifdef __linux__
    if (engine_cpu >= 0 && !can_pin_to_any({static_cast<unsigned>(engine_cpu)})) {
        std::fprintf(stderr, "--engine-cpu %d: this process cannot be pinned to that CPU (not present, offline "
                             "or outside its cpuset)\n", engine_cpu);
        return 2;
    }
    if (!pool_cpu_list.empty() && !can_pin_to_any(pool_cpu_list)) {
        std::fprintf(stderr, "--pool-cpus %s: this process cannot be pinned to any of them (not present, offline "
                             "or outside its cpuset)\n", pool_cpus.c_str());
        return 2;
    }
#endif
    if (engine_cpu >= 0 &&
        std::find(pool_cpu_list.begin(), pool_cpu_list.end(), static_cast<unsigned>(engine_cpu)) !=
            pool_cpu_list.end()) {
        warn("--pool-cpus includes the --engine-cpu CPU, so the helper threads compete with the "
             "engine thread for it");
    }
    HostDb::Options dbo{};
    {
        // Reader slots (HostDb::Options::max_readers). libmdbx binds one to every thread
        // that has begun a read transaction -- the environment is opened without
        // MDBX_NOTLS -- and keeps it until the thread exits. The helper pool, the request
        // workers, the diff API's two, the pool's pre-execution thread, this one and the
        // catch-up threads hold theirs for life; the per-block and per-round threads (key
        // prefetch, pool rounds, the commit thread, a range apply's warmers) while they
        // run. A reader that finds the table full skips its work without a word: a
        // speculative worker drops out, TxPool::add() discards the feeder's batch.
        const uint64_t slots = dbo.max_readers;
        const uint64_t helpers = std::max({prewarm_threads + warm_helpers, prefetch_threads, 2u});
        const uint64_t respec_held = respec_active ? respec_threads : 0u;  // kept for life, like the helper pool's
        const uint64_t held = helpers + respec_held + workers + (diff_port != 0 ? 2u : 0u) + (txpool_on ? 1u : 0u) + 1u +
                              (catchup_cl.empty() ? 0u : 1u) + (catchup.empty() ? 0u : 1u) +
                              (save_diff_dir.empty() ? 0u : 1u);  // the diff saver's worker
        const uint64_t passing = key_prefetch_threads + (txpool_on ? std::max(2u, pool_prewarm_threads) : 0u) + 1u +
                                 (catchup_erigon.empty() ? 0u : 16u);
        if (held > slots) {
            std::fprintf(stderr,
                         "reader slots: this configuration keeps %llu threads reading the database for "
                         "life (helper pool %llu, re-speculation %llu, request workers %zu, the rest %llu) but it has "
                         "%llu slots: lower --prewarm-threads, --warm-io-threads, --respec-threads, --prefetch-threads "
                         "or --workers\n",
                         static_cast<unsigned long long>(held), static_cast<unsigned long long>(helpers),
                         static_cast<unsigned long long>(respec_held), workers,
                         static_cast<unsigned long long>(held - helpers - respec_held - workers),
                         static_cast<unsigned long long>(slots));
            return 2;
        }
        if (held + passing > slots) {
            std::fprintf(stderr,
                         "warning: reader slots: up to %llu threads may read the database at once (%llu "
                         "for life, %llu per block) against %llu slots; a reader that finds none skips "
                         "its work silently\n",
                         static_cast<unsigned long long>(held + passing), static_cast<unsigned long long>(held),
                         static_cast<unsigned long long>(passing), static_cast<unsigned long long>(slots));
        }
    }

    auto secret = jwt_secret_from_file(jwt_path);
    if (!secret) {
        std::fprintf(stderr, "cannot read a 32-byte hex secret from %s\n", jwt_path.c_str());
        return 1;
    }

    if (retention != 0) dbo.retention = retention;
    dbo.write_hash_nodes = write_hash_nodes;
    dbo.extent_dir = extent_dir;
    dbo.verify_stub_reads = verify_stub_reads;
    dbo.stub_storage_leaves = stub_storage_leaves;
    dbo.extent_prefault = extent_prefault;
    dbo.mdbx_writemap = mdbx_writemap;
    dbo.mdbx_nordahead = mdbx_nordahead;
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
    pc.mismatch_dir = std::filesystem::path{db_path}.parent_path() / "root-mismatch";
    pc.witness_dir = witness_dir.empty() ? std::filesystem::path{db_path}.parent_path() / "witnesses"
                                         : std::filesystem::path{witness_dir};
    pc.prefetch_threads = prefetch_threads;
    pc.prewarm_threads = prewarm_threads;
    pc.warm_shared = warm_shared;
    pc.prefetch_skip_warmed = prefetch_skip_warmed;
    pc.warm_alternate = warm_alternate;
    pc.warm_width = warm_width;
    pc.warm_io_threads = warm_io_threads;
    pc.warm_barrier = warm_barrier;
    pc.warm_barrier_width = warm_barrier_width;
    pc.spec_schedule = spec_schedule;
    pc.spec_chain_weighted = spec_chain_weighted;
    pc.respec_mode = respec_mode;
    pc.respec_threads = respec_threads;
    pc.respec_chain = respec_chain;
    pc.respec_rounds = static_cast<uint8_t>(respec_rounds);
    pc.respec_wait_limit_us = respec_wait_us;
    pc.respec_wait_budget_us = 6 * respec_wait_us;
    pc.key_prefetch_threads = key_prefetch_threads;
    pc.key_prefetch_trie = key_prefetch_trie;
    pc.shared_node_cache_bytes = node_cache_mb << 20;
    pc.record_bal = record_bal;
    pc.flat_cache_bytes = flat_cache_mb << 20;
    pc.exec_start_frac = exec_start_frac;
    pc.exec_start_cap_ms = exec_start_cap_ms;
    pc.reuse_mode = reuse_mode;
    pc.pipeline_walk = pipeline_walk;
    pc.spec_race = spec_race;
    pc.spec_race_wait_us = spec_race_wait_us;
    pc.spec_race_budget_us = 3 * spec_race_wait_us;  // thrice the limit, as the defaults are
    pc.spec_race_reexec_max_gas = spec_race ? spec_race_reexec_max_gas : 0;
    pc.reuse_general_deltas = reuse_general_deltas;
    pc.reuse_fallback_every = reuse_fallback_every;
    pc.pool_nice = pool_nice;
    pc.engine_cpu = engine_cpu;
    pc.pool_cpus = pool_cpus;
    pc.pool_prewarm_threads = pool_prewarm_threads;
    pc.async_commit = !sync_commit;
    pc.coalesce_meter = coalesce_meter;
    pc.reap_teardown = !no_reaper;
    pc.serial_meter = serial_meter;
    pc.parallel_account_fold = parallel_account_fold;
    pc.witness_overlap = witness_overlap;
    pc.witness_defer = witness_defer;
    // Before the pipeline, so that the commit thread (which calls notify) is
    // gone before the saver's worker is joined, and the database outlives both.
    std::optional<DiffSaver> diff_saver;
    if (!save_diff_dir.empty()) {
        diff_saver.emplace(**db, DiffSaverOptions{save_diff_dir, save_diff_every, save_diff_lag});
        std::printf("diff-saver: every %llu blocks, %llu behind the head, into %s\n",
                    static_cast<unsigned long long>(save_diff_every), static_cast<unsigned long long>(save_diff_lag),
                    save_diff_dir.c_str());
    }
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
    if (diff_saver) {
        // The saver's notify first (it only enqueues), then whatever was there.
        auto prev = std::move(pc.after_commit);
        pc.after_commit = [&diff_saver, prev = std::move(prev)](uint64_t n) {
            diff_saver->notify(n);
            if (prev) prev(n);
        };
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

    // Resume warm: the cross-block trie nodes the last clean shutdown wrote, if
    // they are for exactly this head. Before the engine exists, so no payload
    // can be served from a cache that is being filled -- and a load that fails
    // part-way leaves it empty, the state a cold start has.
    if (!cache_persist.empty()) {
        const auto r = pipe.load_shared_nodes(cache_persist);
        if (r.ok) {
            std::printf("shared-node-cache: loaded %llu of %llu entries (%.1f MB) in %u ms from %s"
                        " (its dump took %u ms)\n",
                        static_cast<unsigned long long>(r.entries),
                        static_cast<unsigned long long>(r.entries_seen),
                        static_cast<double>(r.bytes) / (1024.0 * 1024.0), r.ms,
                        cache_persist.c_str(), r.dump_ms);
        } else {
            std::printf("shared-node-cache: %s; starting cold\n", r.why.c_str());
        }
        std::fflush(stdout);
    }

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
        engine.set_blob_passthrough(blobs_host, blobs_port, *secret);
        std::printf("getBlobs passthrough -> %s\n", blobs_el.c_str());
    }

    // statelessInputBytes is answered from the pipeline's witness store: the
    // same retention the diff port's witness source reads. Handed over here,
    // the one point where the node holds both ends -- the engine does not own
    // the store (the unwind reaches it without the node, through the static
    // WitnessStore::unwound_to). Null when witnesses are off or kept in the
    // database (--keep-witness 0), which the method reports as no witness
    // source, the way the diff port answers null there.
    engine.set_witness_store(pipe.witness_store());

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
            HttpClient::Options ho{};
            ho.host = catchup_cl_host;
            ho.port = catchup_cl_port;
            ho.io_timeout_s = 60;
            ClFetch cl{ho};
            // The loop is ClCatchup's (cl_catchup.hpp): it finds our place on the CL's chain, follows it past a fork by
            // unwinding to the fork point (through the engine's lock, and only if the head is still the one it decided
            // about), and names what the CL cannot do for us, once a minute, instead of waiting without a word.
            ClCatchup::Options co{};
            co.log_every = catchup_log_every;
            co.retention = dbo.retention;
            co.cl_name = catchup_cl;
            ClCatchup catcher_loop{cl, engine, **db, std::move(co)};
            catcher_loop.run([] { return g_stop != 0; });
        });
    }

    std::thread catcher;
    if (!catchup.empty()) {
        catcher = std::thread([&] {
            HttpClient::Options ho{};
            ho.host = catchup_host;
            ho.port = catchup_port;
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
                            "prewarm rounds=%llu txs=%llu positions=%llu ms=%llu interrupted=%llu  "
                            "warm_skip fit=%llu fee=%llu\n",
                            ps.pending, ps.blobs, static_cast<unsigned long long>(ps.accepted),
                            static_cast<unsigned long long>(ps.rejected),
                            static_cast<unsigned long long>(ps.included),
                            static_cast<unsigned long long>(ps.stale),
                            static_cast<unsigned long long>(ps.expired),
                            static_cast<unsigned long long>(pp.rounds),
                            static_cast<unsigned long long>(pp.txs),
                            static_cast<unsigned long long>(pp.positions),
                            static_cast<unsigned long long>(pp.ms),
                            static_cast<unsigned long long>(pp.interrupted),
                            static_cast<unsigned long long>(ps.warm_skip_fit),
                            static_cast<unsigned long long>(ps.warm_skip_fee));
            }
            std::printf("head %llu  valid=%llu invalid=%llu syncing=%llu accepted=%llu reorg=%llu "
                        "auth_fail=%llu  reads: %llu by position, %llu stale, %llu by hash\n",
                        static_cast<unsigned long long>(h.number),
                        static_cast<unsigned long long>(v),
                        static_cast<unsigned long long>(engine.payloads_invalid()),
                        static_cast<unsigned long long>(engine.payloads_syncing()),
                        static_cast<unsigned long long>(engine.payloads_accepted()),
                        static_cast<unsigned long long>(engine.shallow_reorgs()),
                        static_cast<unsigned long long>(server.auth_failures()),
                        static_cast<unsigned long long>(nr.path_hits),
                        static_cast<unsigned long long>(nr.path_bad),
                        static_cast<unsigned long long>(nr.hash_fallbacks));
            if (diff_saver) {
                const auto ds = diff_saver->stats();
                std::printf("diff-saver written=%llu skipped=%llu failed=%llu\n",
                            static_cast<unsigned long long>(ds.written), static_cast<unsigned long long>(ds.skipped),
                            static_cast<unsigned long long>(ds.failed));
            }
            print_stub_stats(**db);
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
    if (diff_saver) {
        diff_saver->stop();
        const auto ds = diff_saver->stats();
        std::printf("diff-saver: written=%llu skipped=%llu failed=%llu\n", static_cast<unsigned long long>(ds.written),
                    static_cast<unsigned long long>(ds.skipped), static_cast<unsigned long long>(ds.failed));
    }
    // The engine has stopped serving: nothing executes a block or answers a
    // payload from here on. The dump point of --cache-persist, the last thing
    // before exit on this clean-shutdown path (SIGINT, SIGTERM). A node that
    // dies any other way leaves no dump and starts cold, as before.
    if (!cache_persist.empty()) {
        if (diff_server) diff_server->stop();
        const auto r = pipe.dump_shared_nodes(cache_persist);
        if (r.ok) {
            std::printf("shared-node-cache: dumped %llu entries (%.1f MB) in %u ms to %s\n",
                        static_cast<unsigned long long>(r.entries),
                        static_cast<double>(r.bytes) / (1024.0 * 1024.0), r.ms,
                        cache_persist.c_str());
        } else {
            std::printf("shared-node-cache: nothing dumped (%s)\n", r.why.c_str());
        }
        std::fflush(stdout);
    }
    print_stub_stats(**db);
    std::puts("stopped");
    return 0;
}
