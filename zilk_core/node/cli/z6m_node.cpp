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
#include <string_view>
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
#include <zilk_core/print.hpp>  // --log-level
#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/db_trace.hpp>  // --db-trace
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
#include <zilk_core/node/node_defaults.hpp>
#include <zilk_core/node/pool_fold.hpp>
#include <zilk_core/node/host_cpu/host_cpu.hpp>
#include <zilk_core/node/cli/uint_flag.hpp>

#include <zilk_core/core/rlp/decode.hpp>
#ifdef ZILK_BN254_MCL
#include <zilk_core/core/crypto/bn254_mcl.hpp>
#endif
#ifdef ZILK_SECP256K1_LIBSECP
#include <zilk_core/core/crypto/ecdsa_backends.hpp>
#endif
#ifdef ZILK_MODEXP_X86
#include <evmone_precompiles/modexp_x86.hpp>
#include <zilk_core/core/crypto/modexp_native.hpp>
#endif
#ifdef ZILK_BLAKE2F_FAST
#include <zilk_core/core/crypto/blake2f_simd.hpp>
#endif

#include "version_gen.h"

using namespace zilkworm::host;
using zilkworm::host::cli::bad_flag;
using zilkworm::host::cli::dbl_flag;
using zilkworm::host::cli::uint_flag;

namespace {

volatile std::sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

// The clean-stop batch drain's bound: well under test1's 180 s swap wait and the 200 s container stop.
constexpr std::chrono::seconds kStopDrainBound{60};
constexpr uint64_t kWarmRefillPaths = 262'144;  // --warm-refill-paths on: keys walked (~8 nodes each)

// Leaf-stub counters (unit 18): how many leaf writes became stubs, how many
// reads synthesized a leaf, and the two faults -- a stub whose flat row is
// gone and, with --verify-stub-reads, a synthesized leaf whose keccak is not
// the stored hash.
std::string stub_stats_line(const zilkworm::host::HostDb& db) {
    const auto ss = db.stub_stats();
    char buf[320];
    std::snprintf(buf, sizeof buf,
                "stubs: written=%llu full=%llu probed=%llu  reads=%llu unresolved=%llu hash_bad=%llu  "
                "faults by site: other=%llu prefetch=%llu backend=%llu walk=%llu",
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
    return buf;
}

void print_stub_stats(const zilkworm::host::HostDb& db) { std::printf("%s\n", stub_stats_line(db).c_str()); }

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

//! A flag that was removed. Start scripts written for an older node still pass it: given with the value production
//! ran (`accepted`, or `also` for another spelling of the same value the old help wrote -- "1.0" where the value
//! is "1"; nullptr for a switch that takes no value), it is warned about once and ignored, because the node
//! now does exactly that; given with any other value the node refuses to start (exit 2), because that behaviour no
//! longer exists. Every flag a simplification step deletes gets a row here in the same commit.
struct RetiredFlag {
    const char* name;
    const char* accepted;  // the value that still starts the node, or nullptr for a valueless switch
    const char* also;      // another spelling of `accepted` an old script may pass, or nullptr
    const char* why;       // one line: what the node does now
    const char* removed_in;  // the commit that removed it (12-10 rows); nullptr for the older rows
};
constexpr RetiredFlag kRetiredFlags[] = {
    {"--spec-pcore-lane", "0", nullptr, "the P-core lane was measured neutral and removed"},
    {"--witness-overlap", "off", nullptr,
     "the witness's first half beside the fold was measured a net harm and removed; the witness is built after the fold, deferred with --witness-defer"},
    {"--spec-schedule", "chains", nullptr,
     "chains are the only schedule: static and alternate measured worse, and are removed"},
    {"--spec-chain-order", "gas", nullptr,
     "chains are claimed by their gas limits alone: weighted measured neutral, and is removed"},
    {"--warm-shared", "on", nullptr, "the shared warm list is the only one"},
    {"--warm-barrier", "off", nullptr, "the warm barrier was measured a loser and removed"},
    {"--warm-barrier-width", "0", nullptr, "the warm barrier was removed"},
    {"--warm-io-threads", "0", nullptr, "measured a loser and removed"},
    {"--reuse-deltas", nullptr, nullptr, "the general-deltas capture check is the only one"},
    {"--key-prefetch-threads", "0", nullptr,
     "the early flat-state readers were measured to add queue depth on the drive without saving time and removed; the speculative workers and the fold's prefetch read the same keys"},
    {"--exec-start-frac", "1", "1.0",
     "the serial pass waits for all the speculated transactions again (--exec-start-cap-ms and --spec-race release it early)"},
    {"--reuse-fallback-every", "0", nullptr, "a test hook, set by the tests only"},
    {"--respec-chain", "on", nullptr,
     "chain mode is the only one: a transaction that reads what a predicted conflict wrote waits for that writer's second capture"},
    {"--respec-early", "off", nullptr,
     "the plan made during the speculation was measured to stand apart from the synchronous one (a second capture its threads put in the map while its sweep still ran is the design's own, inherent), and is removed: the plan is made on the engine thread after the barrier, as --respec-early off ran"},
    {"--pool-nice", "0", nullptr, "the helper threads keep their default priority (measured no gain)"},
    {"--pool-cpus", "", nullptr,
     "the pool's workers keep the startup mask; only the launcher, commit, reaper and BAL threads leave the engine's CPU (--engine-cpu)"},
    {"--respec-plan", "engine", nullptr,
     "the plan's sweep runs on the engine thread before the serial pass starts: worker lost +1.04 ms matched on node "
     "A and nothing on node B (12-10), and its random arm is removed", "9254f114"},
    {"--exec-start", "barrier", nullptr,
     "the serial pass starts at the release; pipelined measured no gain in three calls (12-09/12-10) and its "
     "random arm is removed", "9254f114"},
    {"--crit-read-gate", "0", nullptr,
     "the gate measured flat on node A and a loss on node B, and is removed; the device inflight meter it carried "
     "is now --read-meter", "c5290e39"},
    {"--slice-mode", "off", nullptr,
     "the P3 slice policy is parked and removed: slices were 1-3% of blocks under load, 0% idle (12-09 probe)",
     "c5290e39"},
    {"--slice-on-us", "4000", nullptr, "the slice detector is removed (--slice-mode)", "c5290e39"},
    {"--slice-off-us", "2500", nullptr, "the slice detector is removed (--slice-mode)", "c5290e39"},
    {"--slice-read-budget-ms", "10", nullptr, "the slice policy is removed (--slice-mode)", "c5290e39"},
    {"--slice-min-width", "2", nullptr, "the slice policy is removed (--slice-mode)", "c5290e39"},
    {"--slice-idle-exit-ms", "90000", nullptr, "the slice detector is removed (--slice-mode)", "c5290e39"},
    {"--slice-scout-budget", "16", nullptr, "the slice policy is removed (--slice-mode)", "c5290e39"},
    {"--hot-warm", "off", nullptr,
     "the hot-contract warmer is off on both nodes and removed (12-10 review: drop it now)", "c5290e39"},
    {"--hot-warm-gib", "20", nullptr, "the hot-contract warmer is removed (--hot-warm)", "c5290e39"},
    {"--hot-warm-top-frac", "0.2", nullptr, "the hot-contract warmer is removed (--hot-warm)", "c5290e39"},
    {"--hot-warm-halflife-s", "600", nullptr, "the hot-contract warmer is removed (--hot-warm)", "c5290e39"},
    {"--hot-warm-rewarm-s", "1800", nullptr, "the hot-contract warmer is removed (--hot-warm)", "c5290e39"},
    {"--hot-warm-report-s", "600", nullptr, "the hot-contract warmer is removed (--hot-warm)", "c5290e39"},
    {"--hot-warm-prune-s", "0", nullptr, "the hot-contract warmer is removed (--hot-warm)", "c5290e39"},
    {"--hot-warm-prune-mode", "cold", nullptr, "the hot-contract warmer is removed (--hot-warm)", "c5290e39"},
    {"--hot-warm-persist", "", nullptr, "the hot-contract warmer is removed (--hot-warm)", "c5290e39"},
};

const RetiredFlag* retired_flag(const std::string& a) {
    for (const auto& r : kRetiredFlags)
        if (a == r.name) return &r;
    return nullptr;
}

// bad_flag and uint_flag moved to cli/uint_flag.hpp, shared with z6m_import.

//! "host:port", the port being what follows the last colon.
bool endpoint_flag(const char* flag, const std::string& v, std::string& hostname, uint16_t& port) {
    const auto colon = v.rfind(':');
    if (colon == std::string::npos || colon == 0) return bad_flag(flag, v, "must be host:port");
    const std::string label = std::string{flag} + " port";
    if (!uint_flag(label.c_str(), v.substr(colon + 1), 1, 65535, port)) return false;
    hostname = v.substr(0, colon);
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
        "  --version              print the version string and exit\n"
        "  --db <path>            state database (must already be imported)\n"
        "  --jwt-secret <file>    32-byte hex secret shared with the consensus client\n"
        "  --print-effective-config  print the resolved feature settings (key=value)\n"
        "                         and exit before the secret or the store is read\n"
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
        "  --extent-prefault <m>  a region lookup's read advice: on = one WILLNEED for\n"
        "                         the whole extent, slots = the header page and the slot\n"
        "                         table, off = none, random = per block (on/slots/off);\n"
        "                         VALID line extent_prefault 0/1/2, us.parts ext_lookups/\n"
        "                         ext_willneed_kib\n"
        "  --no-extent-prefault   the same as --extent-prefault off\n"
        "  --extent-map-random <m>  MADV_RANDOM over the region's mapping at open, so\n"
        "                         a fault reads one page, not 128 KiB around it\n"
        "                         (restart-level; off by default)\n"
        "  --verify-stub-reads    recompute keccak of every leaf synthesized from a\n"
        "                         stub row and refuse one that does not match the\n"
        "                         stored hash (unit 18; counted as stub_hash_bad; default on)\n"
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
        "  --catchup-commit-batch <n>\n"
        "                         catch-up blocks between database commits, executed\n"
        "                         back to back on an in-memory overlay of the writes\n"
        "                         they have not landed yet (catchup_batch.hpp).\n"
        "                         'auto' (the default) sets the cap to 1024 blocks\n"
        "                         and the bound to the machine's live memory: the\n"
        "                         memory bound is the real limit, the cap only bounds\n"
        "                         how far the batch may run ahead of the database (a\n"
        "                         crash replays at most 1024 blocks). A number N\n"
        "                         lands batches of N in the background, in chunks\n"
        "                         of 64, while the next blocks execute on the\n"
        "                         overlay: the flush may lag execution freely (the\n"
        "                         byte bound below is what holds the overlay), and\n"
        "                         no block start waits for a chunk's commit -- the\n"
        "                         cap-wait is the auto shape's promise, not this\n"
        "                         flag's. A payload the CL sends at the head commits\n"
        "                         per block, after the pending batch has landed. 1\n"
        "                         commits every block, as the node did before this\n"
        "                         default. 0 is no-commit mode: every block --\n"
        "                         catch-up and newPayload alike -- joins the overlay\n"
        "                         and NOTHING is ever written to the database, on\n"
        "                         exit or kill either; the node says so loudly at\n"
        "                         startup. It is the A/B rig: kill, swap images, run\n"
        "                         the same payloads again.\n"
        "  --catchup-commit-mem-gb <g>\n"
        "                         with batching: the overlay's accounted bytes that\n"
        "                         force a commit before the block count does. 'auto'\n"
        "                         (the default, with the auto batch) derives the\n"
        "                         bound from the machine's live memory as the\n"
        "                         catch-up runs (memory_budget.hpp): a quarter of\n"
        "                         the cgroup limit, or MemTotal when none applies,\n"
        "                         less the process's RssAnon and a reserve, clamped\n"
        "                         to [256 MiB, 32 GiB]; it drops to the floor while\n"
        "                         the kernel reports memory-pressure stalls. Tight,\n"
        "                         the batch lands early and the page cache execution\n"
        "                         reads through survives; with memory to spare the\n"
        "                         catch-up keeps batching. A number sets a fixed\n"
        "                         bound (8 unless the batch is auto; 0 = unbounded).\n"
        "                         'auto' here alone -- --catchup-commit-batch\n"
        "                         never passed -- turns batching on at the auto\n"
        "                         cap (1024); an explicit batch keeps its value\n"
        "                         (0 no-commit, 1 per-block, N batches of N).\n"
        "  --prefetch-threads <n> readers that pull a block's touched trie paths\n"
        "                         into the page cache before the fold (default\n"
        "                         64; 0 = off)\n"
        "  --node-cache-mb <n>    keep trie nodes across blocks, up to <n> MiB\n"
        "                         (default 2048; 0 = off)\n"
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
        "                         drops it (default 2048; 0 = off)\n"
        "  --db-trace <dir>\n"
        "                         record state-store reads and write sets to\n"
        "                         <dir>/z6t-<pid>.z6t (docs/host-exec/db-trace.md); needs\n"
        "                         per-block commit\n"
        "                         (default off)\n"
        "  --db-trace-level <full|light>\n"
        "                         full: every read with times; light: no times,\n"
        "                         each (thread,key) once a block (default full)\n"
        "  --db-trace-faults <on|off>\n"
        "                         getrusage around each read (default off)\n"
        "  --flat-cache-persist <dir>\n"
        "                         write the flat state cache (--flat-cache-mb) to\n"
        "                         <dir> at a clean shutdown and read it back at\n"
        "                         startup, so a restart that lands on the head the\n"
        "                         dump was taken at resumes warm. One file per head;\n"
        "                         any other head or a bad checksum starts cold, as\n"
        "                         before (default off). Measured 2026-11-27 with\n"
        "                         the other hot-state flags on (below): +3.4 ms per\n"
        "                         payload median; off stays the default\n"
        "  --state-cache-gb <n>   set both caches at once: <n> GiB split as the\n"
        "                         design does (55 percent trie nodes, 36 percent\n"
        "                         flat state and its code; 22 gives 12.1 + 7.9,\n"
        "                         together less than the 2 + 2 defaults). Pass\n"
        "                         it without --node-cache-mb/--flat-cache-mb:\n"
        "                         those refuse it (exit 2), they do not override\n"
        "                         it. Measured 2026-11-27 at 22 GiB with\n"
        "                         s3fifo + owner-cap 20 + write-through: +3.4 ms\n"
        "                         per payload median; off by default\n"
        "  --cache-policy <p>     how the caches evict for room: clock (the\n"
        "                         default, second chance per shard) or s3fifo\n"
        "                         (a probation queue of a tenth, a main queue,\n"
        "                         two-bit counters; a key seen once leaves through\n"
        "                         probation without displacing anything).\n"
        "                         Measured 2026-11-27: s3fifo with owner-cap 20\n"
        "                         and write-through ran +3.4 ms per payload\n"
        "                         median; clock stays the default\n"
        "  --cache-owner-cap <pct>\n"
        "                         the share of the slot table and of the trie-node\n"
        "                         cache one storage contract may hold; beyond it\n"
        "                         that owner's own oldest entries go first, so one\n"
        "                         hot contract cannot evict everything. Percent of\n"
        "                         the slot table's and the node cache's own budget\n"
        "                         (20 is the design's fifth); 0 = no cap (the\n"
        "                         default). The account trie is exempt. Measured\n"
        "                         2026-11-27: +3.4 ms per payload median at 20 with\n"
        "                         s3fifo and write-through; 0 stays the default\n"
        "  --pool-fill-keep <on|off>\n"
        "                         a txpool pre-execution round's flat-cache fills\n"
        "                         are kept when a commit moved the cache's epoch\n"
        "                         mid-round, for the keys that commit did not write\n"
        "                         (it was dropped whole); needs --flat-cache-mb.\n"
        "                         on (the default); poolfill on the VALID line\n"
        "                         (--log-detail) counts the fills either way\n"
        "  --cache-write-through <on|off>\n"
        "                         put the block's written rows and nodes into the\n"
        "                         caches at VALID, when the block is answered,\n"
        "                         instead of only when its commit lands, so the\n"
        "                         next block reads them hot. off (the default);\n"
        "                         shared_wt on the VALID line and wt on the\n"
        "                         flat_cache line count them. Measured\n"
        "                         2026-11-27: +3.4 ms per payload median with\n"
        "                         s3fifo and owner-cap 20; off stays the\n"
        "                         default. On turns the default --root-writes-only\n"
        "                         off (it collects the write set after the reply)\n"
        "  --cache-targeted-unwind <on|off>\n"
        "                         an unwind or a reorg brings the keys the rolled-\n"
        "                         back blocks' undo records name back to what the\n"
        "                         database is restored to, and drops nothing else,\n"
        "                         instead of dropping both caches whole. on (the\n"
        "                         default); cache_targeted_unwind on the log says\n"
        "                         what one did. Measured 2026-11-27 with the\n"
        "                         flags above on: +3.4 ms per payload median; off\n"
        "                         stays the default\n"
        "  --parallel-folds <n>   fold the storage tries of a block on <n> helper\n"
        "                         threads instead of one after another (default 8;\n"
        "                         0 = off); the state root, the write set and the witness\n"
        "                         are the same. A block whose root check fails is run\n"
        "                         again with serial folds before any verdict. At most\n"
        "                         the helper pool's size is used\n"
        "  --parallel-account-fold <on|off>\n"
        "                         also fold the account trie on those threads, split\n"
        "                         over the 16 children of its root: the state root, the\n"
        "                         rows written and their order, the witness are the\n"
        "                         same. Needs --parallel-folds. A block with too few\n"
        "                         account updates, a deleted account or a root that is\n"
        "                         not a branch is folded on the engine thread as before.\n"
        "                         on (the default); off. The fold's figures ride the\n"
        "                         VALID line (acct_fold_mode, acct_fold_parts)\n"
        "  --acct-fold-deletes <on|off>\n"
        "                         with --parallel-account-fold and --root-writes-only:\n"
        "                         split a block that deletes an account too (each part\n"
        "                         makes the serial seek; any other shape falls back).\n"
        "                         on (the default); VALID acct_fold_why, acct_fold_dels\n"
        "  --prefetch-skip-warmed <on|off>\n"
        "                         the trie-path prefetch after the speculative pass skips\n"
        "                         the paths the shared warming already walked into the\n"
        "                         node cache (only when it walked every path it was\n"
        "                         given). on (the default); pf_skip on the VALID line\n"
        "  --modexp-kernel <auto|portable|adx|ifma>\n"
        "                         MODEXP's x86 kernel cap (default auto: the best the CPU\n"
        "                         has; portable = evmone's intx code); for A/B runs\n"
        "  --witness-defer <on|off>\n"
        "                         reply VALID once the root and receipts are checked and\n"
        "                         build the witness after it, on the commit thread; it is\n"
        "                         servable a few ms after the reply. A witness that fails\n"
        "                         to assemble then leaves the block without one. on (the\n"
        "                         default); wit_defer,\n"
        "                         wit_defer_mode/us/bytes on the VALID line\n"
        "  --root-writes-only <on|off>\n"
        "                         with --witness-defer on: before the reply, prefetch and\n"
        "                         fold only the keys the block writes, with no node\n"
        "                         notes; after the reply, on the commit thread before\n"
        "                         the witness, run the full fold again for its notes and\n"
        "                         collect the write set, the undo journal and the body\n"
        "                         RLP there. The root before the reply is the same; the\n"
        "                         read-only pre-values are proven after it instead of\n"
        "                         before, so a stale flat row that changes no written\n"
        "                         value is caught late (logged as root_writes_only_late,\n"
        "                         and rwo_root_bad on the next VALID line) instead of\n"
        "                         forcing a re-run. on (the default; off with\n"
        "                         --cache-write-through, --sync-commit or\n"
        "                         --witness-defer off); needs\n"
        "                         --witness-defer on (rwo, rwo_nodes_before,\n"
        "                         rwo_late_us, rwo_nodes_after, rwo_wit_nodes,\n"
        "                         rwo_root_bad, rwo_ws_us, rwo_undo_us, rwo_body_us on\n"
        "                         the VALID line)\n"
        "  --early-storage-fold <on|off>\n"
        "                         start an account's storage fold on a fold thread as\n"
        "                         soon as the last transaction that writes it has been\n"
        "                         applied (the published captures' write sets say which),\n"
        "                         so the fold after the serial pass is left with the late\n"
        "                         accounts; a later write voids the fold and the check\n"
        "                         folds that account as before. default on; needs\n"
        "                         --parallel-folds, --reuse and --root-writes-only (an\n"
        "                         early_fold member on the VALID line)\n"
        "  --fold-parts <on|off|random>\n"
        "                         an early storage fold of >= 64 written slots runs as up to\n"
        "                         16 parts (top nibble of the hashed key) on the fold threads;\n"
        "                         the engine runs any part no thread has begun, then combines\n"
        "                         (default on; needs --early-storage-fold). random: per block\n"
        "                         (a hash of its number). VALID line: fold_parts 0/1,\n"
        "                         fold_parts_n, fold_parts_engine\n"
        "  --fold-warm <on|off|random>\n"
        "                         the trie-path prefetch leaves an account's written slots out\n"
        "                         only once its early fold has read them (the fold done, every\n"
        "                         part of --fold-parts too); a fold started but not done has its\n"
        "                         slots warmed like any other account's, 32 wide (default on;\n"
        "                         needs --early-storage-fold and --prefetch-threads > 1). random:\n"
        "                         per block (a hash of its number). VALID line: fold_warm 0/1,\n"
        "                         us.parts fold_warm_slots\n"
        "  --warm-yield <on|off|random>\n"
        "                         from the prefetch stage's start to its join (the launcher's) the\n"
        "                         speculative warming takes no new path: each warm thread\n"
        "                         finishes the path in hand and returns, so the payload's prefetch\n"
        "                         reads are not issued behind warm reads on a slow drive (default\n"
        "                         off; needs the shared warming and --prefetch-threads > 1). random:\n"
        "                         per block (a hash of its number). VALID line: warm_yield 0/1,\n"
        "                         us.parts warm_yield_us/_jobs/_bypass\n"
        "  --warm-join-meter <on|off>\n"
        "                         on: each VALID block with pf_join >= 0.3 ms carries a wjm object --\n"
        "                         the warm items in hand at the pre-root join (chain_warm tx: gas; drain\n"
        "                         key: class), their us past the stop, and the fold/root cache hits on\n"
        "                         the node-cache fills they made after it (default off; atomics only)\n"
        "  --warm-stream <on|off|random>\n"
        "                         a worker publishes its run's new keys' paths every 32 keys inside\n"
        "                         the run (<= 4096 a run) and when a race cancels it; with --warm-reads\n"
        "                         now the pass's own runs feed a ring a stream thread publishes to\n"
        "                         the read-only queue. Cache-only. Default off; random per block.\n"
        "                         VALID line ws {arm, pub, fl, cap, ring, drop}\n"
        "  --warm-reads <now|late|random>\n"
        "                         the speculative warming splits its paths by class: a key the\n"
        "                         block writes (by any transaction) warms before the reply, a\n"
        "                         read-only key's path only in the late class. now (the default):\n"
        "                         both warm before the reply, as always. late: the read-only paths\n"
        "                         are left in their queue and warmed 32 wide after the reply, before\n"
        "                         --root-writes-only's after-reply check reads them (needs it).\n"
        "                         random: per block (a hash of its number). VALID line: warm_reads 0/1 (late or\n"
        "                         random), us.parts warm_ro_keys/wr_keys/ro_mf/wr_mf, and the previous\n"
        "                         block's warm_late_keys/us\n"
        "  --early-fold-threads <n>\n"
        "                         the threads the early storage folds run on (default 3)\n"
        "  --rebase-acct <on|off|random>\n"
        "                         keep the account path's DB-answered probes in flat per-block\n"
        "                         stores (one allocation per doubling) instead of the nested\n"
        "                         per-address hash containers; identical witness, BAL, diff and\n"
        "                         root. default on; random: per block (a hash of its number).\n"
        "                         VALID line: rebase_acct 0/1\n"
        "  --loop-code-ref <on|off|random>\n"
        "                         keep a first-touched code body by reference (the backend's shared\n"
        "                         body) in the state and the recorder instead of copying it twice in\n"
        "                         the rebase lap, and resolve the recorder's slot record once per\n"
        "                         account run instead of once per slot; a copy only when the backend\n"
        "                         holds no shared body. identical witness, BAL, diff and root.\n"
        "                         default off; random: per block (a hash of its number).\n"
        "                         line: loop_code_ref 0/1, ser_code_copy, ser_slot_note\n"
        "  --prewarm-threads <n>  speculatively execute the block's transactions on\n"
        "                         <n> threads first, to pull its read set into\n"
        "                         memory (default 64; 0 = off)\n"
        "  --warm-width <n>       at most <n> threads warm the speculative workers' paths\n"
        "                         at the same moment, the others that are done wait\n"
        "                         (default 64; 0 = all of them). Each has a read on the\n"
        "                         drive: the NVMe answers at its usual latency to some\n"
        "                         16-32 reads in flight and slowly past that\n"
        "                         (docs/host-exec/speed-loop.md). --io-width-choices\n"
        "                         can lower it per block\n"
        "  --io-width-choices <a,b,..> each block draws one of these widths (the most\n"
        "                         prefetch readers and warm threads that take work; the\n"
        "                         others idle for the block) and its VALID line has io_w.\n"
        "                         Its own salted hash of the block number, independent of\n"
        "                         the other random arms; caps --prefetch-threads and\n"
        "                         --warm-width. For A/B in one run; every entry >= 1\n"
        "  --respec <on|off>\n"
        "                         run the transactions whose speculative capture the serial\n"
        "                         pass is predicted to find stale (a hot token balance, a pool,\n"
        "                         the fee recipient) again, on threads of their own, against\n"
        "                         the state the earlier transactions are predicted to leave,\n"
        "                         and let the serial pass try that second capture first (its\n"
        "                         checks are the same: only the work moves). on (the default:\n"
        "                         the serial pass -17 % on mainnet, matched by gas); off.\n"
        "                         Needs --reuse-speculation shadow or on and\n"
        "                         no --exec-start-cap-ms/-us/-us-choices\n"
        "  --respec-threads <n>   threads for it (default 8), kept for life, each with a reader\n"
        "                         slot\n"
        "  --respec-wait-us <n>   the serial pass waits for a second capture that a thread is\n"
        "                         making at most <n> us (default 1000), and 6 times that in all\n"
        "                         for a block, then executes the transaction itself; one that no\n"
        "                         thread has started is not waited for\n"
"  --respec-claim-grace-us <n>\n"
        "                         when the serial pass finds a queued second capture that no\n"
        "                         thread has claimed yet (the race can reach a transaction before\n"
        "                         its thread does), it gives the threads <n> us (default 0: take\n"
        "                         it at once) to claim it, and then waits for the run as it waits\n"
        "                         for one being made; the wait spends the same budget. A claim\n"
        "                         saves the pass its execution of the transaction; a grace that\n"
        "                         expires costs its time and changes nothing. Unmeasured: a claim\n"
        "                         during the grace starts the transaction from scratch while the\n"
        "                         engine idles -- expect no gain; measure before enabling\n"
        "  --read-memo <on|off|random>\n"
        "                         the engine reads the block's speculative workers' backend\n"
        "                         answers (a lock-free table, same snapshot only) before the shared\n"
        "                         flat cache (default on; off turns it off; random: a draw per block)\n"
        "  --respec-late-sweep <on|off|random>\n"
        "                         with the race, keep the plan's sweep going after the cap\n"
        "                         (default on): a first capture that publishes late is predicted\n"
        "                         and queued as it comes, on a thread of the re-speculation's pool\n"
        "                         beside its workers, instead of the serial pass executing the\n"
        "                         transaction for having no prediction. Every capture the sweep\n"
        "                         grows the plan by is checked like any other: a late or wrong\n"
        "                         prediction wastes work, never the block. random: each block draws\n"
        "                         on/off (a hash of its number); its VALID line has late_sweep 0/1\n"
        "  --never-meter <on|off>\n"
        "                         meter only (default off): each never-queued serial re-execution's\n"
        "                         reexec_tx row adds w (the plan's reason it got no job), ld (the plan's\n"
        "                         decision to the loop's arrival, us) and ru (the run's wall, us). Needs\n"
        "                         --log-detail on\n"
        "  --sweep-meter <on|off>\n"
        "                         meter only (default off): the plan's sweep split into its read\n"
        "                         checks, the version map's inserts, the queued transactions'\n"
        "                         dependency scan and queueing it -- us.parts respec_sw_* inside\n"
        "                         respec_map_us. Costs the sweep ~4 clock reads per transaction\n"
        "                         (~0.03 ms a block); needs --log-detail on for the parts (default on)\n"
        "  --respec-plan-begin-early <on|off|random>\n"
        "                         the re-speculation plan's set-up (the table's round-two slots,\n"
        "                         the maps' room, the callbacks) runs while the spec barrier keeps\n"
        "                         the engine thread idle; the sweep follows the barrier, and a plan\n"
        "                         that then cannot run is undone. Needs --respec. Default off; random:\n"
        "                         each block draws on/off (a hash of its number), VALID line\n"
        "                         respec_plan_early 0/1, us.parts respec_begin_us\n"
        "  --sweep-in-wait <on|off|random>\n"
        "                         the plan's set-up and, in the same barrier wait, the writes of every\n"
        "                         first capture that has published are prepared for the version map;\n"
        "                         the sweep at the release applies them in transaction order and\n"
        "                         predicts as it always does, so the plan is the flag-off one.\n"
        "                         Needs --respec. Default on; random: per block, VALID line\n"
        "                         sweep_in_wait 0/1, us.parts respec_sw_wait_txs/sw_wait_us (--sweep-meter)\n"
        "  --respec-job-gas <limit|used|random>\n"
        "                         what must be under 3 M gas for a transaction to be run again:\n"
        "                         the gas it declares (default limit) or the gas its first\n"
        "                         capture used (used). Changes what is run, never what is\n"
        "                         applied; used/random are refused with --respec off. random: draws\n"
        "                         limit/used (a hash of its number); its VALID line has job_gas 0/1\n"
        "  --respec-rounds <2|3>  how many rounds the re-speculation runs (default 3, which\n"
        "                         production runs; 2-vs-3 is a later measured step). 3: the\n"
        "                         second captures the serial pass\n"
        "                         is predicted to find stale are run again too, against the state\n"
        "                         the second captures leave (the twice-updated overlay), and the\n"
        "                         serial pass tries that third capture where the second one failed,\n"
        "                         before it falls back to executing the transaction. The third\n"
        "                         round runs on the same threads as the second, once they have\n"
        "                         drained it, and its waits share the second's budget, so nothing\n"
        "                         here can stretch a payload beyond that budget; a third capture\n"
        "                         that fails or is missing falls back exactly as without it\n"
        "  --map3-async <on|off|random>\n"
        "                         fill the third round's map (respec.hpp map3_) on a task of the\n"
        "                         re-speculation's pool, in the sweep's transaction order, instead\n"
        "                         of on the engine thread (default on); the third round and the\n"
        "                         fed hook wait for it. No effect without --respec-rounds 3 and\n"
        "                         the re-speculation. random: each block draws on/off (a hash of\n"
        "                         its number); its VALID line has map3_async 0/1\n"
        "  --fed-defer <on|off|random>\n"
        "                         apply the fed hook's twice-updated supersede on the third round's\n"
        "                         reader, not on the serial pass's thread (default on); the map the\n"
        "                         second round reads is still superseded on the fed thread. No effect\n"
        "                         without --respec-rounds 3 and the re-speculation. random: each\n"
        "                         block draws on/off (a hash of its number); its VALID line has\n"
        "                         fed_defer 0/1\n"
        "  --fixed-off-path <on|off|random>\n"
        "                         commit on one parked worker thread (no thread per block) and free\n"
        "                         the witness/BAL recorders after the reply (default on). random:\n"
        "                         each block draws on/off; its VALID line has fixed_off 0/1\n"
        "  --exec-start-cap-ms <n> release the serial execution once the speculation has run <n> ms\n"
        "                         (default 0 = no cap)\n"
        "                         (--exec-start-cap-ms 0 is the same as unset)\n"
        "  --exec-start-cap-us <n> the same cap in microseconds; 0 = release at once (the workers\n"
        "                         run beside the serial pass). Counted from the start of the\n"
        "                         speculation stage (before its setup: read us.spec_setup with it).\n"
        "                         Default 2000 with the race (none without it); an explicit\n"
        "                         ms cap or choices replaces it. At most one of the three cap flags\n"
        "  --exec-start-cap-us-choices <a,b,..> each block draws one of these caps (us; its own salted\n"
        "                         hash of its number, independent of the other random arms) and its VALID\n"
        "                         line has cap_us (none on a block that is not speculated). For A/B in one run\n"
        "  --exec-start-cap <fixed|random|adapt|adapt-ab>\n"
        "                         fixed (default): the -ms/-us/-us-choices cap. random: each block draws\n"
        "                         one of 500/750/1000/1500/2000 us (its own coin; none of the three flags\n"
        "                         above). adapt: the cap is learned per header gasUsed (4 buckets, edges\n"
        "                         the running quartiles of the last 1000 blocks; a cell's score is the\n"
        "                         mean of its last 40 blocks' us.prewarm + us.exec minus the bucket's\n"
        "                         mean; 25% of blocks explore a neighbour of the best until both\n"
        "                         neighbours hold 15 samples, then 10%); both leave\n"
        "                         cap_arm/cap_level/cap_bucket on the VALID line beside cap_us. adapt-ab:\n"
        "                         each block draws (its own coin) between adapt's level and the fixed\n"
        "                         2000 us control; cap_arm says which (2 adapt, 0 fixed), and only\n"
        "                         adapt blocks feed the table. The table persists in\n"
        "                         <--cache-persist dir>/cap-adapt.bin, saved every 100 blocks and at\n"
        "                         stop, loaded at start (a corrupt file starts fresh).\n"
        "  --spec-race <on|off>   with --reuse-speculation on: release the serial pass\n"
        "                         at the cap (--exec-start-cap-ms/-us/-us-choices, default 2000 us)\n"
        "                         and let it run beside the workers still going: it\n"
        "                         takes each capture as it is published, waits -- at\n"
        "                         most --spec-race-wait-us, and a budget for the block\n"
        "                         -- for one that is still being made, and executes\n"
        "                         what no worker has begun. The re-speculation plans\n"
        "                         on the captures that have published; the runs it\n"
        "                         starts for the rest are wasted, never wrong\n"
        "                         (default on)\n"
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
        "                         begun are still executed at once (default 500000;\n"
        "                         0 = the bounded waits above)\n"
        "  --spec-race-serial <on|off|random>\n"
        "                         with --spec-race-reexec-max-gas > 0: where the pass\n"
        "                         would wait for a capture a worker is making, it runs\n"
        "                         the transaction itself at once; the first to finish\n"
        "                         wins and the other's run is dropped (default on).\n"
        "                         random: each block draws on/off; VALID has srace 0/1\n"
        "  --pass-ahead <on|off|random>\n"
        "                         with --spec-race-serial and the re-speculation: while\n"
        "                         the pass races a transaction, one thread runs the ones\n"
        "                         after it on the version map; the pass checks what it\n"
        "                         made first (default on). random: per block, VALID pa\n"
        "                         0/1; pa_* counters when armed\n"
        "  --walker-never <on|off|random>\n"
        "                         with the re-speculation: from the plan on, one thread\n"
        "                         runs the never-queued transactions in order on the\n"
        "                         version map, any gas; the pass checks what it made\n"
        "                         first (default off). random: per block, VALID wn 0/1;\n"
        "                         wn_* counters when armed\n"
        "  --note-after-reply <on|off|random>\n"
        "                         run a VALID block's post-execute bookkeeping -- the\n"
        "                         cgroup probe, the note counters, the pool's settled\n"
        "                         mark, the VALID line -- on a worker of its own after\n"
        "                         the reply has gone out; the reply's bytes are the\n"
        "                         same, and the VALID line is written after it (default\n"
        "                         on). random: each block draws on/off; VALID has\n"
        "                         note_after 0/1 and the worker's wall in us.note_after_us\n"
        "  --front-overlap <on|off>\n"
        "                         run a newPayload's per-transaction front work --\n"
        "                         the RLP decode, the transaction hash and the\n"
        "                         sender recovery -- on a pool of its own while\n"
        "                         the engine thread goes on to the withdrawals,\n"
        "                         the transactions root, the header hash, the\n"
        "                         engine lock and the ancestors; the serial pass\n"
        "                         then starts as soon as the senders are in\n"
        "                         (speculation's header check runs beside them).\n"
        "                         The answers are the same bytes either way: every\n"
        "                         side effect stays behind the blockHash check\n"
        "                         (default on)\n"
        "  --payload-scan <on|off|random>\n"
        "                         scan an engine_newPayloadV3-V5 body in one strict\n"
        "                         pass, handing each transaction to the front pass\n"
        "                         as it is reached (with --front-overlap); any other\n"
        "                         shape takes the parse it would without it (default on). random: each\n"
        "                         newPayload request draws scan or parse (a hash of a counter); its\n"
        "                         VALID line has scan 0/1\n"
        "  --prewake <off|on|random>\n"
        "                         at the first bytes of an engine_newPayload request (before\n"
        "                         its body is read), wake our idle per-block threads -- the\n"
        "                         speculative/front/respec pools, the certain readers, the\n"
        "                         early folds -- so their cores have left a deep C-state\n"
        "                         before the work arrives; each spins <= 200 us and waits\n"
        "                         again, and a busy thread is not touched. A thread pinned\n"
        "                         to --engine-cpu touches that core too. Off: no thread,\n"
        "                         no wake (default off). random: each newPayload request\n"
        "                         draws wake or not (a hash of a counter); its VALID line\n"
        "                         has prewake 0/1, prewake_woken and prewake_lead_us\n"
        "  --payload-sax <on|off>\n"
        "                         parse an engine_newPayload body in one pass,\n"
        "                         taking only what the branch reads, instead of\n"
        "                         parsing it whole into a DOM; any shape the pass\n"
        "                         does not read (a batch, another method, no\n"
        "                         method, a repeated key, a value where a string\n"
        "                         should be) falls back to the DOM parse, which\n"
        "                         answers as it always did. The VALID line's\n"
        "                         \"sax\" says per payload whether it was taken\n"
        "                         (default off)\n"
        "  --engine-cpu <n>       pin the block-executing thread to CPU <n>. That thread\n"
        "                         is a request worker, which stays pinned, and the\n"
        "                         txpool's pre-execution is not kept off the CPU: it is\n"
        "                         not the engine's alone\n"
        "  --reuse-per-field [on|off]\n"
        "                         compare a field only where the transaction\n"
        "                         observed it. EIP-7702 authorizations\n"
        "                         no longer make every field of every account exact\n"
        "                         (their nonces still are: an authorization applies\n"
        "                         only on the authority's nonce), and the sender's\n"
        "                         balance is its validation threshold (gas_limit *\n"
        "                         max fee + value, + the blob fees) instead of a read.\n"
        "                         What the code read exactly (BALANCE, SELFBALANCE,\n"
        "                         a SELFDESTRUCT's recipient) is still exact. on (the\n"
        "                         default; bare --reuse-per-field = on)\n"
        "  --shared-code-cache [on|off]  one code-analysis cache for every EVM, across\n"
        "                         blocks and threads (default on; off: per block)\n"
        "  --reuse-speculation <off|shadow|on>\n"
        "                         keep the speculative pass's per-transaction\n"
        "                         results; shadow validates and compares them\n"
        "                         against the real execution, on applies them\n"
        "                         (default on)\n"
        "  --mdbx-augment-limit <pages>\n"
        "                         how far mdbx scans its free list for a contiguous\n"
        "                         run before growing the file (default 1048576;\n"
        "                         0 = mdbx's own, 1/3 of the database)\n"
        "  --mdbx-lifo            reclaim newest-freed pages first (MDBX_LIFORECLAIM), the\n"
        "                         default; with a small augment limit this skirts a damaged\n"
        "                         GC record, but leaks space on a healthy file\n"
        "  --mdbx-sync-every <n>  a steady point (mdbx_env_sync) every n committed\n"
        "                         blocks, so a power loss costs at most n blocks\n"
        "                         behind the last one replied VALID (default 8;\n"
        "                         0 = no periodic sync)\n"
        "  --bal                  record the block access list on every block, also below\n"
        "                         Amsterdam (the default records Amsterdam+ blocks only)\n"
        "  --no-bal               do not record the block access list (unit 19 §19.3)\n"
        "  --no-txpool            do not keep a pending-transaction pool (default on;\n"
        "                         fed via z6m_pendingTransactions on the diff port,\n"
        "                         serves engine_getBlobs, pre-executes between blocks)\n"
        "  --txpool-max <n>       pool size (default 50000)\n"
        "  --pool-prewarm-threads <n>\n"
        "                         threads for the pool's pre-execution between blocks\n"
        "                         (default 16)\n"
        "  --pool-prewarm-budget <n>\n"
        "                         entries the pool pre-executes per head (default 1024)\n"
        "  --pool-warm-rank <max|first>\n"
        "                         rank a sender for pre-execution by the best tip in its\n"
        "                         pending chain (max, default) or its first one (first)\n"
        "  --pool-warm-sender-cap <n>\n"
        "                         pre-execute at most n transactions of one sender per\n"
        "                         head (default 0 = its whole chain)\n"
        "  --pool-warm-gas-mult <x>\n"
        "                         stop a head's pre-execution once the selected\n"
        "                         transactions declare x times the head's gas limit\n"
        "                         (default 0 = no cap)\n"
        "  --pool-warm-max-age <n>\n"
        "                         leave out of pre-execution a transaction older than n\n"
        "                         heads since the pool added it (default 16)\n"
        "  --pool-warm-dump <n>   at a head whose pre-execution budget ran out, log what the\n"
        "                         rounds selected (sender, nonce, tip, gas, age) and, at the\n"
        "                         next head, which of it left the pool; once per n heads\n"
        "                         (default 10)\n"
        "  --mem-pressure-adapt <on|off>\n"
        "                         with a numeric memory.max, watch the cgroup once per block\n"
        "                         (memory.events high/max rate, file-cache refaults against\n"
        "                         the container's own baseline); \"pressure\" on the VALID\n"
        "                         line (default off)\n"
        "  --sender-batch-hash <on|off>\n"
        "                         the pool's sender pass hashes each transaction's\n"
        "                         signing RLP in a 4-way batch of equal-length lanes\n"
        "                         (the AVX2 keccak; unequal lanes and a chunk whose\n"
        "                         senders the pool stamped already hash or skip scalar)\n"
        "                         instead of one scalar sender() call per claimed\n"
        "                         transaction. Not measured at block level (default\n"
        "                         off; off is the per-transaction claiming). With\n"
        "                         --front-overlap on (the default) a newPayload's\n"
        "                         senders come from the front pass, so on turns the\n"
        "                         default --front-overlap off\n"
        "  --coalesce-meter <on|off>\n"
        "                         meter, for every block that lands, how many of its\n"
        "                         trie-node, account and slot row writes the 8 and the 32\n"
        "                         blocks before it also made (what a node that commits\n"
        "                         every K blocks would not write), and print it as\n"
        "                         \"coalesce\" on the next VALID line. Runs on the commit\n"
        "                         thread: about 1 ms and 10-20 MB, which the next block\n"
        "                         waits for when blocks come back to back (default on)\n"
        "  --serial-meter <on|off>\n"
        "                         meter the serial pass of a block that has captures\n"
        "                         (--reuse-speculation shadow or on): the time of its\n"
        "                         transaction loop lap by lap (validate, the capture's\n"
        "                         read-set check, rebase, apply, re-execution) and what\n"
        "                         each lap read from the database, as \"ser_*\" in\n"
        "                         \"us\".\"parts\" on the VALID line. A few clock reads per\n"
        "                         transaction (default on)\n"
        "  --read-meter <on|off>  sample the store device's inflight reads at one in\n"
        "                         sixteen of the engine's database reads and print them\n"
        "                         on the VALID line (crit_samples, crit_inflight), as\n"
        "                         docs/host-exec/valid-line.md says; off (the default):\n"
        "                         no pread, nothing extra even with --log-detail on\n"
        "  --log-detail <on|off>  how much of the VALID line to print: on (the\n"
        "                         default), the full line -- the per-mechanism meters\n"
        "                         the analysis reads (us.parts with its ser_*, respec_*\n"
        "                         and commit_*, coalesce, shared_load, db, and the\n"
        "                         rest; docs/host-exec/valid-line.md lists them member\n"
        "                         by member); off, the short line -- verdict, block,\n"
        "                         arrival/exec, gas, witness bytes, txs, the cache\n"
        "                         hit/miss and reuse totals, the us stretches, majflt\n"
        "  --log-level <info|debug>  what the log carries: info (the default), the\n"
        "                         operator's lines -- the banner, one line per block,\n"
        "                         the 5 s status, catch-up progress, errors; debug,\n"
        "                         every component's per-block and per-tick diagnostic\n"
        "                         (flat_cache, diff-saver, stubs, warm caches, the\n"
        "                         absence scan, ...). Z6M_LOG_LEVEL sets it for the\n"
        "                         other tools; the flag wins over the env.\n"
        "  --debug-log <path>     write the lines info would drop to this file instead\n"
        "                         (append; 256 MiB, then one rollover to <path>.1): the\n"
        "                         live analysis reads flat_cache and the warm cache there\n"
        "                         without putting them on the operator's stdout.\n"
        "  --fa-episode-us <n>    the fa meter's dev.ep label: 1 when the store\n"
        "                         device's mean read await over the block is at least\n"
        "                         n microseconds (default 1500)\n"
        "  --p4-double-read <on|off>\n"
        "                         TEMP meter: time a second flat-cache lookup of each\n"
        "                         serial-pass hit (us.parts dbl_*; default off)\n"
        "  --p4-certain <on|off|random>\n"
        "                         read a block's certain keys at arrival: the senders,\n"
        "                         `to`s and their code, access lists and EIP-7702 targets\n"
        "                         of the transactions the pool did not pre-execute, on\n"
        "                         a small pool beside execution and ahead of the workers\n"
        "                         (default on; random per block, VALID line certain 0/1,\n"
        "                         us.parts certain_n/certain_hit/certain_us). Needs --front-overlap\n"
        "  --spec-scout <on|off|random|auto>\n"
        "                         a speculative chain with a transaction the pool did not\n"
        "                         pre-execute runs first on a backend that never blocks: a\n"
        "                         flat-cache miss queues the key to the certain readers and\n"
        "                         answers a placeholder; a run that saw one is discarded\n"
        "                         and run again (default off; random per block, VALID line\n"
        "                         scout 0/1; auto: EWMA of the faulting cold reads' us per\n"
        "                         fault, on >= 1000, off < 500, 32-block dwell; needs\n"
        "                         --log-detail on;\n"
        "                         us.parts scout_*)\n"
        "  --scout-miss-budget <0|8|16|random>\n"
        "                         with --spec-scout: a scouting chain's first N flat misses\n"
        "                         are read for real (synchronous) and placeholders start at\n"
        "                         miss N+1, so a chain with <= N misses is never discarded\n"
        "                         (default 0: every miss a placeholder, v1); random per block\n"
        "                         0 or 16, VALID line scout_budget 0/16, us.parts\n"
        "                         scout_budget_reads\n"
        "  --code-readahead <on|off|random>\n"
        "                         HostDb::get_code advises a code value's pages in one madvise\n"
        "                         when the value crosses a page: the 4 KiB serial faults become\n"
        "                         one readahead (no copy; a value in one page, no call).\n"
        "                         Default on; random per block, VALID line code_ra 0/1,\n"
        "                         us.parts code_ra_n/code_ra_pages\n"
        "  --engine-pin-first-byte <on|off|random>\n"
        "                         with --engine-cpu: the HTTP worker pins itself to that CPU at\n"
        "                         the request's first body byte (the pin hides under the body's\n"
        "                         receive) and gets its mask back once the reply is written; the\n"
        "                         pipeline then takes no pin of its own at execute()'s entry.\n"
        "                         Default off; random per request, VALID line pin_fb 0/1,\n"
        "                         cl_us.pin the pin's cost\n"
        "  --overcap-chains <on|off|random>\n"
        "                         a sender chain whose declared gas sums over the block's\n"
        "                         limit is left out of the speculative pass whole; admit it\n"
        "                         with its gas clamped to the limit on one fresh worker, which\n"
        "                         stops the chain once its gas used passes the limit (a\n"
        "                         valid block never trips it; captures only for the\n"
        "                         transactions it ran). Default off; random per block,\n"
        "                         VALID line overcap 0/1, us.parts overcap_chains/\n"
        "                         overcap_txs_run\n"
        "  --chain-warm <on|off|random>\n"
        "                         each later transaction of a heavy sender chain also runs\n"
        "                         warm-only on an idle speculative worker: pre-block state,\n"
        "                         the sender's nonce set to the transaction's, its balance\n"
        "                         raised to the max cost if short; no capture, only cache\n"
        "                         fills read from the database. Default on; random per\n"
        "                         block, VALID line chain_warm 0/1, us.parts chain_warm_txs/\n"
        "                         chain_warm_reads/chain_warm_us\n"
        "  --nocap-ahead <on|off|random>\n"
        "                         a transaction with no capture is walked ahead of the serial\n"
        "                         pass: each call frame a job on its own thread, on the\n"
        "                         pre-block state, a nested state-changing call answered\n"
        "                         success and queued. Started at the pass's start for the 4\n"
        "                         heaviest still unpublished, else when the pass reaches\n"
        "                         one. Cache fills only. Default on; random per block,\n"
        "                         VALID line nocap_ahead 0/1, us.parts nocap_ahead_txs/early/\n"
        "                         wide/cut/skip/lat_us/jobs/drop/reads/us/cpu_us/stop_us\n"
        "  --nocap-ahead-threads <n>\n"
        "                         its threads (default 16; nice 19, off --engine-cpu)\n"
        "  --nocap-ahead-adapt <on|off|random>\n"
        "                         which transactions are walked is learned in the run, per\n"
        "                         recipient + selector: one that stalled the serial pass for\n"
        "                         16 read latencies (the walkers' database reads, measured)\n"
        "                         is walked, from the pass's start; one the workers capture\n"
        "                         in time is not; one whose walk ended of no use is skipped\n"
        "                         2, 4, .. 32 times. Off: any with gas limit >= min gas, the\n"
        "                         4 heaviest from the pass's start. us.parts nocap_ahead_skip/\n"
        "                         lat_us (default off). random: per block where\n"
        "                         --nocap-ahead is on (own salt), VALID line nocap_adapt 0/1;\n"
        "                         the kinds are learned on both arms' blocks\n"
        "  --nocap-ahead-wide-at <n>\n"
        "                         one shared thread runs a walk until it has queued n calls\n"
        "                         (a loop of calls), then all do; a walk still narrow\n"
        "                         after 16 frames is dropped. 0: wide from the start\n"
        "                         (default 32)\n"
        "  --nocap-ahead-min-gas <n>\n"
        "                         only a transaction that declares >= n gas (default 1000000)\n"
        "  --precompile-cache <on|off|random>\n"
        "                         a precompile call priced >= --precompile-cache-min-gas is\n"
        "                         answered from a process-wide cache keyed by its exact input\n"
        "                         (16 shards, 4096 entries, FIFO); off on a block's re-run. Default on;\n"
        "                         random per block, VALID line pcache 0/1, us.parts\n"
        "                         pcache_hits/hit_gas/stores (the block's share)\n"
        "  --precompile-cache-min-gas <n>\n"
        "                         its price floor, n >= 1 (default 50000)\n"
        "  --chain-warm-min-gas <n>\n"
        "                         a chain qualifies when each later tx declares >= n gas\n"
        "                         (default 1000000)\n"
        "  --chain-warm-chain-gas <n>\n"
        "                         ...and its gas limits sum >= n (default 8000000)\n"
        "  --pool-senders <on|off|random>\n"
        "                         with --front-overlap, a block transaction the txpool\n"
        "                         already holds takes the sender the pool recovered when\n"
        "                         it admitted it instead of recovering the signature again\n"
        "                         (the hash is keccak of the transaction's own bytes, so a\n"
        "                         held hash is the same signed bytes and the same sender).\n"
        "                         Default off; random per block, VALID line pool_senders 0/1,\n"
        "                         us.pool_sender_hits/pool_sender_bad\n"
        "  --absent-filter <off|on|verify>\n"
        "                         a bloom filter over the store's flat keys: a\n"
        "                         flat-cache miss it answers absent skips the mdbx\n"
        "                         read (0 SSD reads for a key that is not there).\n"
        "                         Built by a background scan on first use, persisted\n"
        "                         beside the store. verify cross-checks every absent\n"
        "                         in mdbx (the gate; 0 false negatives expected)\n"
        "                         (default on)\n"
        "  --absent-build-pressure <p>  the build scan pauses while the cgroup reclaims\n"
        "                         more than p pages/s (pgsteal or refaults); after 5 min\n"
        "                         it goes on at one chunk/s (0 = never; default 2500)\n"
        "  --warm-record <dir>    record the keys execution reads (accounts, slots,\n"
        "                         code; decayed hit score) into <dir>/keys.wrec every\n"
        "                         --warm-record-snapshot-s and at a clean stop, and at\n"
        "                         start re-read the hottest into the page cache before\n"
        "                         and between payloads (values always come from the\n"
        "                         store); a record ahead of the store's head is refused.\n"
        "                         Also the default --cache-persist <dir>/nodes and\n"
        "                         --flat-cache-persist <dir>/flat (default off); with\n"
        "                         --catchup-commit-batch 0 (no-commit) the nodes rider\n"
        "                         is never dumped\n"
        "  --warm-record-gib <g>  rewarm budget (default 0 = memory limit / 4)\n"
        "  --warm-record-threads <n>  rewarm readers (default 8)\n"
        "  --warm-record-halflife <blocks>  score half-life (default 300)\n"
        "  --warm-record-snapshot-s <s>  snapshot period, idle only (default 600, 0 = at stop)\n"
        "  --warm-snap-io buffered|direct|random  the snapshot's write path: buffered\n"
        "                         (the page cache holds it, default), direct (O_DIRECT chunks,\n"
        "                         the cache never holds it), random (a per-snapshot draw).\n"
        "                         direct|random log io/seq per snapshot and a VALID wsn on\n"
        "                         the 10 blocks after it; a direct write error retries the\n"
        "                         snapshot buffered (wsfb counts them)\n"
        "  --warm-record-ahead-max <blocks>  use a record taken up to this far ahead of the\n"
        "                         store head (an unwind; rows are keys, values are re-read)\n"
        "                         (default 1536, 0 = refuse any)\n"
        "  --warm-refill on|off   at start, fill the in-process flat cache with values read\n"
        "                         from the store at its head, ranked by the warm record: codes,\n"
        "                         score >= 16, score >= 2, a stale flat dump's keys (a sample\n"
        "                         order), then the record's single-read tail (values never come\n"
        "                         from the record or the dump); skips keys the cache holds, runs\n"
        "                         between payloads, pauses at the cache's reorg and under\n"
        "                         reclaim pressure (cgroup pages, or within 2 GiB of memory.max)\n"
        "                         and stops a tier that absorbs under 2% of the cold reads in 2\n"
        "                         windows; replaces\n"
        "                         --warm-record's page-cache rewarm (default off; needs --warm-record).\n"
        "                         Also: written keys' trie paths and a stale --cache-persist dump's\n"
        "                         positions into the trie-node cache, and a rebuild from the record\n"
        "                         after a cache wipe\n"
        "  --warm-refill-threads <n>  refill readers (default 8; the design runs 4 on node B)\n"
        "  --warm-refill-paths on|off  with no node dump: also walk the trie paths of the top\n"
        "                         262,144 score16/score2 keys into the node cache (default off)\n"
        "  --warm-refill-slot-window on|off  refill only in the slot's quiet part: from the reply\n"
        "                         + 50 ms to the next slot start + 400 ms (node B; default off)\n"
        "  --fill-warm on|off     a low-priority thread reads contract code into the\n"
        "                         page cache while the container has headroom: the\n"
        "                         warm record's code keys, then the codes executed\n"
        "                         since start by count, then the rest of the table in\n"
        "                         key order; pauses for a payload, resumes after (default\n"
        "                         off). The cursor is <warm-record dir>/fill.cursor\n"
        "  --fill-warm-free-gib <g>  memory.max - memory.current the fill keeps free\n"
        "                         (default 3; without a numeric limit the host's\n"
        "                         MemAvailable decides, no source readable = open)\n"
        "  --fill-warm-mibps <n>  code bytes a second the fill reads (default 8, 0 off);\n"
        "                         the surplus of a batch is slept before the next\n"
        "  --fill-warm-psi <pct>  back off while the cgroup's io.pressure some avg10\n"
        "                         is above this percent, and when neither it nor\n"
        "                         /proc/pressure/io is readable (default 5, 0 off)\n"
        "  --fill-warm-max-gib <g>  code bytes the fill may read per process start, ranked\n"
        "                         codes first, table tail only while it remains; fill.cursor\n"
        "                         keeps the walk position, not the budget (default 2, 0 unbounded)\n"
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
        "Flags not listed with a default keep their old one: --engine-cpu\n"
        "(machine-specific), --cache-persist (a path), --shared-code-cache,\n"
        "--coalesce-meter (owner decision pending), --prefetch-skip-warmed (pending\n"
        "measurement) and the store-layout flags\n"
        "(--retention, --extent-dir, --stub-storage-leaves, --no-hash-nodes,\n"
        "--verify-stub-reads).\n"
        "\n"
        "No TLS. The Engine API is expected on loopback; put a terminator in\n"
        "front of it if it must not be.\n");
}

}  // namespace

int main(int argc, char** argv) {
    if (const char* why = host_march_error(); why != nullptr) {
        std::fprintf(stderr, "z6m_node: %s\n", why);
        return 1;
    }
    std::string db_path, jwt_path, addr{"127.0.0.1"};
    HostDb::Options dbo{};
    dbo.verify_stub_reads = node_defaults::kVerifyStubReads;
    uint16_t port = 8551;
    size_t workers = 4;
    bool emit_witness = true;
    size_t keep_witness = 128;  // in-memory witnesses + batched dump; 0 = in-db
    std::string witness_dir;    // default: <db dir>/witnesses
    uint32_t retention = 0;  // 0 = the database default; raised by --save-diff when no value was passed
    bool retention_given = false;
    std::string save_diff_dir;  // empty = off
    uint64_t save_diff_every = 1000, save_diff_lag = 96;
    bool mdbx_writemap = false, mdbx_nordahead = false;
    std::string catchup, catchup_cl, diff_addr{"127.0.0.1"}, diff_cache, blobs_el;
    // The host:port flags, split once at the command line: the catch-up threads used
    // to parse theirs with std::stoi, where a throw is std::terminate.
    std::string blobs_host, catchup_host, catchup_cl_host;
    uint16_t blobs_port = 0, catchup_port = 0, catchup_cl_port = 0;
    std::string catchup_erigon, catchup_dump_bin{"integration-371"}, catchup_dir;
    uint64_t catchup_range = 2048, catchup_threshold = 64;
    uint64_t catchup_log_every = 50;
    uint32_t catchup_commit_batch = 1;   // blocks between commits in catch-up mode; 0 = never commit
    uint64_t catchup_commit_mem_gb = 8;  // the overlay's memory bound; 0 = unbounded
    bool catchup_commit_batch_auto = false;  // --catchup-commit-batch auto: a large cap, the bound from memory
    bool catchup_commit_mem_auto = false;    // --catchup-commit-mem-gb auto: the bound follows the machine
    bool catchup_commit_batch_given = false;
    bool catchup_commit_mem_gb_given = false;
    unsigned prefetch_threads = node_defaults::kPrefetchThreads;
    bool prefetch_skip_warmed = node_defaults::kPrefetchSkipWarmed;  // --prefetch-skip-warmed: the prefetch leaves out what the warming walked
    unsigned prewarm_threads = node_defaults::kPrewarmThreads;
    unsigned warm_width = node_defaults::kWarmWidth;  // BlockPipeline::Config::warm_width stays 24
    bool warm_width_given = false;
    Prewake::Mode prewake = Prewake::Mode::kOff;  // --prewake
    bool respec = node_defaults::kRespec;  // --respec: the node's default on (Config's is off)
    bool respec_given = false;  // the warnings below are for an explicit --respec only: it is on by default
    unsigned respec_threads = node_defaults::kRespecThreads;
    bool respec_threads_given = false;
    unsigned respec_wait_us = node_defaults::kRespecWaitUs;
    uint32_t respec_claim_grace_us = 0;  // --respec-claim-grace-us: the grace a queued second capture gets (0: never)
    bool respec_claim_grace_us_given = false;
    bool respec_late_sweep = node_defaults::kRespecLateSweep;  // --respec-late-sweep: the plan's sweep kept going after the cap
    bool respec_late_sweep_given = false;
    bool respec_late_sweep_random = false;  // --respec-late-sweep random
    bool never_meter = node_defaults::kNeverMeter;  // --never-meter: the never-queued re-execution's plan reason and lead
    bool sweep_meter = node_defaults::kSweepMeter;  // --sweep-meter: the plan sweep's split (us.parts respec_sw_*), a meter
    bool respec_plan_begin_early = false, respec_plan_begin_early_random = false,  // --respec-plan-begin-early
        respec_plan_begin_early_given = false;
    bool sweep_in_wait = node_defaults::kSweepInWait, sweep_in_wait_random = false, sweep_in_wait_given = false;  // --sweep-in-wait
    bool read_memo = node_defaults::kReadMemo, read_memo_random = false;  // --read-memo: on by default; an explicit off turns it off
    bool map3_async = node_defaults::kMap3Async;  // --map3-async: the third round's map filled off the engine thread
    bool map3_async_given = false;
    bool map3_async_random = false;  // --map3-async random
    bool fed_defer = node_defaults::kFedDefer;  // --fed-defer: the fed hook's third-round supersede runs on map3's reader
    bool fed_defer_given = false;
    bool fed_defer_random = false;  // --fed-defer random
    std::optional<Knob> fixed_off_path;  // --fixed-off-path
    std::optional<Knob> spec_race_serial;  // --spec-race-serial
    std::optional<Knob> pass_ahead;        // --pass-ahead
    std::optional<Knob> walker_never;      // --walker-never
    std::optional<Knob> note_after_reply;  // --note-after-reply: the note work runs after the reply
    bool respec_job_gas_used = false;    // --respec-job-gas used
    bool respec_job_gas_given = false;
    bool respec_job_gas_random = false;  // --respec-job-gas random
    std::optional<Knob> rebase_acct;  // --rebase-acct: the account path's probes in the flat stores
    std::optional<Knob> loop_code_ref;  // --loop-code-ref: first-touched code bodies and slot notes by reference
    unsigned respec_rounds = node_defaults::kRespecRounds;  // production runs 3; 2-vs-3 is a later measured step (plan step 15)
    bool respec_rounds_given = false;
    size_t node_cache_mb = node_defaults::kNodeCacheMb;
    bool node_cache_mb_given = false;
std::string cache_persist;       // --cache-persist <dir>; empty = off
    std::string flat_cache_persist;  // --flat-cache-persist <dir>; empty = off
    std::string db_trace_dir;              // --db-trace <dir>; empty = off
    std::string db_trace_level = "full";   // --db-trace-level <full|light>
    bool db_trace_faults = false;          // --db-trace-faults <on|off>
    unsigned parallel_folds = node_defaults::kParallelFolds;
    bool parallel_account_fold_given = false;
    bool acct_fold_deletes = node_defaults::kAcctFoldDeletes;  // --acct-fold-deletes
    bool parallel_account_fold = node_defaults::kParallelAccountFold;  // --parallel-account-fold: the node's default on (Config's is off)
    std::string modexp_kernel = "auto";  // --modexp-kernel: caps MODEXP's x86 kernel (A/B)
    bool witness_defer = node_defaults::kWitnessDefer;          // --witness-defer: the witness built after VALID, on the commit thread
    bool witness_defer_given = false;
    bool root_writes_only = node_defaults::kRootWritesOnly;       // --root-writes-only: the pre-reply fold on the written keys' paths only
    bool root_writes_only_given = false;
    bool early_storage_fold = node_defaults::kEarlyStorageFold;     // --early-storage-fold: storage folds start under the serial pass
    bool early_fold_given = false;
    unsigned early_fold_threads = 3;  // --early-fold-threads: the threads the early storage folds run on
    bool fold_parts = node_defaults::kFoldParts, fold_parts_random = false, fold_parts_given = false;  // --fold-parts
    bool fold_warm = node_defaults::kFoldWarm, fold_warm_random = false, fold_warm_given = false;    // --fold-warm
    bool warm_yield = false, warm_yield_random = false;                          // --warm-yield
    bool warm_stream = false, warm_stream_random = false;                         // --warm-stream
    bool warm_join_meter = false;                                                // --warm-join-meter: the pre-root join's warm items
    bool warm_reads_late = false, warm_reads_random = false;                     // --warm-reads
    size_t flat_cache_mb = node_defaults::kFlatCacheMb;
    bool flat_cache_mb_given = false;
    bool cache_write_through = false;        // --cache-write-through: rows and nodes in at VALID, not at the commit
    bool cache_targeted_unwind = node_defaults::kCacheTargetedUnwind;  // --cache-targeted-unwind: an unwind restores the keys it names
    bool cache_targeted_unwind_given = false;
    bool pool_fill_keep = node_defaults::kPoolFillKeep;  // --pool-fill-keep: a pool round's flat-cache fills survive commits that did not write them
    std::string cache_policy = "clock";      // --cache-policy clock|s3fifo
    size_t cache_owner_cap_pct = 0;          // --cache-owner-cap <pct>; 0 = no cap (today)
    size_t state_cache_gb = 0;               // --state-cache-gb <n> (>= 1); unset = the per-cache flags stand
    bool state_cache_gb_given = false;
    uint32_t exec_start_cap_ms = 0;
    uint32_t exec_start_cap_us = 0;      // --exec-start-cap-us (0 is a value: no wait)
    bool exec_start_cap_us_given = false;
    std::vector<uint32_t> exec_start_cap_us_choices;  // --exec-start-cap-us-choices a,b,c
    std::optional<CapMode> exec_start_cap;  // --exec-start-cap fixed|random|adapt|adapt-ab
    std::vector<unsigned> io_width_choices;  // --io-width-choices a,b,c
    uint8_t reuse_mode = node_defaults::kReuseMode;
    bool reuse_given = false;           // --reuse-speculation was given
    bool spec_race = node_defaults::kSpecRace;              // --spec-race: the serial pass released at the cap, running beside the workers
    bool spec_race_given = false;       // --spec-race was given
    unsigned spec_race_wait_us = 2000;  // --spec-race-wait-us: its wait for one capture that is being made
    uint64_t spec_race_reexec_max_gas = node_defaults::kSpecRaceReexecMaxGas;  // --spec-race-reexec-max-gas: queued from this gas limit up are waited for
    bool spec_race_reexec_max_gas_given = false;
    bool front_overlap = node_defaults::kFrontOverlap;          // --front-overlap: the payload's decode, hash and senders beside the engine thread
    bool front_overlap_given = false;
    bool payload_sax = false;           // --payload-sax: the newPayload body parsed in one pass (default off)
    bool payload_scan_random = false;   // --payload-scan random: each newPayload request draws scan or parse
    bool payload_scan = node_defaults::kPayloadScan;  // --payload-scan: strict newPayload scan streaming txs to the front pass
    bool shared_code_cache = node_defaults::kSharedCodeCache;  // --shared-code-cache
    bool reuse_per_field = node_defaults::kReusePerField;        // --reuse-per-field: compare a field only where the transaction observed it
    int engine_cpu = -1;
    unsigned pool_prewarm_threads = node_defaults::kPoolPrewarmThreads;
    uint32_t pool_prewarm_budget = 1024, pool_warm_dump = node_defaults::kPoolWarmDump, pool_warm_sender_cap = 0,
        pool_warm_max_age = node_defaults::kPoolWarmMaxAge;
    bool pool_warm_rank_first = false;
    double pool_warm_gas_mult = 0;
    bool mem_pressure_adapt = false;
    // mdbx defaults. --mdbx-lifo and a small --mdbx-augment-limit were the
    // workaround for a damaged GC record (2026-10-14/15); on a healthy file
    // they stop free pages from being reused and the file grew 16 GB/h.
    // 1 M pages (4 GB of free pages per allocation scan): measured on the
    // rebuilt file 2026-10-15 -- commits 1.1 s -> 0.2 s against mdbx's own
    // limit (1/3 of the database), file growth 0.13 GB over 30 blocks.
    size_t mdbx_augment_limit = 1u << 20;
    bool mdbx_lifo = node_defaults::kMdbxLifo;
    // A steady point every this many committed blocks (HostDb::Options::sync_every,
    // recipe §6.2): a power loss costs at most this many blocks behind the last
    // one replied VALID. 0 = no periodic sync (today's behaviour without the flag).
    uint32_t mdbx_sync_every = node_defaults::kMdbxSyncEvery;
    bool sync_commit = false;
    bool coalesce_meter = node_defaults::kCoalesceMeter;
    bool sender_batch_hash = false;  // --sender-batch-hash: unmeasured at block level, off by default
    bool no_reaper = false;
    bool serial_meter = true;
    bool log_detail = true;
    bool read_meter = false;  // --read-meter: the device inflight samples (off: no pread)
    int log_level = -1;  // --log-level: -1 = unset (Z6M_LOG_LEVEL, else info)
    std::string debug_log;  // --debug-log: where the lines info drops go; empty = drop them
    uint32_t fa_episode_us = 1500;
    bool p4_double_read = false;
    bool p4_certain = node_defaults::kP4Certain, p4_certain_random = false, p4_certain_given = false;
    auto spec_scout = BlockPipeline::Config::Scout::kOff;
    uint32_t scout_miss_budget = 0;
    bool scout_miss_budget_random = false;
    bool code_readahead = node_defaults::kCodeReadahead, code_readahead_random = false;
    Knob engine_pin_first_byte = Knob::Off;  // --engine-pin-first-byte
    bool extent_prefault_random = false;  // --extent-prefault random; the open-time mode stays in dbo.extent_prefault
    bool overcap_chains = false, overcap_chains_random = false;
    bool chain_warm = node_defaults::kChainWarm, chain_warm_random = false, chain_warm_given = false;  // --chain-warm
    bool nocap_ahead = node_defaults::kNocapAhead, nocap_ahead_random = false;  // --nocap-ahead
    bool nocap_ahead_adapt = false, nocap_ahead_adapt_random = false;  // --nocap-ahead-adapt
    uint64_t nocap_ahead_threads = 16, nocap_ahead_min_gas = 1'000'000, nocap_ahead_wide_at = 32;
    bool precompile_cache = node_defaults::kPrecompileCache, precompile_cache_random = false;  // --precompile-cache
    uint64_t precompile_cache_min_gas = 50'000;
    uint64_t chain_warm_min_gas = 1'000'000, chain_warm_chain_gas = 8'000'000;
    bool pool_senders = false, pool_senders_random = false, pool_senders_given = false;  // --pool-senders
    auto absent_filter = node_defaults::kAbsentFilter;  // --absent-filter off|on|verify
    uint64_t absent_build_pressure = AbsentPacer::kPressurePerSec;  // --absent-build-pressure
    std::string warm_record;  // --warm-record <dir>; empty = off
    double warm_record_gib = 0, warm_record_halflife = 300;
    uint32_t warm_record_threads = 8, warm_record_snapshot_s = 600;
    uint64_t warm_record_ahead_max = kWarmRecordAheadMax;
    SnapIo warm_snap_io = SnapIo::kBuffered;  // --warm-snap-io
    bool warm_refill = false;  // --warm-refill on|off
    uint32_t warm_refill_threads = 8;  // --warm-refill-threads
    bool warm_refill_slot_window = false;  // --warm-refill-slot-window on|off
    bool warm_refill_paths = false;  // --warm-refill-paths on|off
    bool fill_warm = false;  // --fill-warm on|off
    double fill_warm_free_gib = 3;  // --fill-warm-free-gib
    double fill_warm_mibps = 8, fill_warm_psi = 5, fill_warm_max_gib = 2;  // --fill-warm-mibps / -psi / -max-gib
    bool txpool_on = true;
    BlockPipeline::Config::Bal record_bal = BlockPipeline::Config::Bal::kAuto;
    size_t txpool_max = 50000;
    bool verify_account_trie = false;
    uint16_t diff_port = 0;
    bool print_effective_config = false;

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
        else if (a == "--print-effective-config") print_effective_config = true;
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
        else if (a == "--no-hash-nodes") dbo.write_hash_nodes = false;
        else if (a == "--extent-dir") dbo.extent_dir = next("--extent-dir");
        else if (a == "--verify-stub-reads") dbo.verify_stub_reads = true;
        else if (a == "--stub-storage-leaves") dbo.stub_storage_leaves = true;
        else if (a == "--no-extent-prefault") {
            dbo.extent_prefault = ExtentPrefault::kOff;
            extent_prefault_random = false;
        }
        else if (a == "--extent-map-random") {
            const auto k = parse_knob(next("--extent-map-random"), /*allow_random=*/false);
            if (!k) { std::fprintf(stderr, "--extent-map-random: on or off\n"); return 2; }
            dbo.extent_map_random = *k == Knob::On;
        }
        else if (a == "--extent-prefault") {
            const std::string v = next("--extent-prefault");
            extent_prefault_random = v == "random";  // last one given wins
            if (v == "on") dbo.extent_prefault = ExtentPrefault::kOn;
            else if (v == "off") dbo.extent_prefault = ExtentPrefault::kOff;
            else if (v == "slots") dbo.extent_prefault = ExtentPrefault::kSlots;
            else if (extent_prefault_random) {
                dbo.extent_prefault = ExtentPrefault::kOn;
            } else {
                std::fprintf(stderr, "--extent-prefault: on, off, slots or random\n");
                return 2;
            }
        }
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
        else if (a == "--parallel-folds") { if (!num("--parallel-folds", parallel_folds, 0, kMaxThreads)) return 2; }
        else if (a == "--parallel-account-fold") {
            parallel_account_fold_given = true;
            const std::string v = next("--parallel-account-fold");
            if (v == "off") parallel_account_fold = false;
            else if (v == "on") parallel_account_fold = true;
            else { std::fprintf(stderr, "--parallel-account-fold: on or off\n"); return 2; }
        }
        else if (a == "--acct-fold-deletes") {
            const std::string v = next("--acct-fold-deletes");
            if (v == "off") acct_fold_deletes = false;
            else if (v == "on") acct_fold_deletes = true;
            else { std::fprintf(stderr, "--acct-fold-deletes: on or off\n"); return 2; }
        }
        else if (a == "--modexp-kernel") {
            modexp_kernel = next("--modexp-kernel");
            if (modexp_kernel != "auto" && modexp_kernel != "portable" && modexp_kernel != "adx" &&
                modexp_kernel != "ifma") {
                std::fprintf(stderr, "--modexp-kernel: auto, portable, adx or ifma\n");
                return 2;
            }
        }
        else if (a == "--witness-defer") {
            witness_defer_given = true;
            const std::string v = next("--witness-defer");
            if (v == "off") witness_defer = false;
            else if (v == "on") witness_defer = true;
            else { std::fprintf(stderr, "--witness-defer: on or off\n"); return 2; }
        }
        else if (a == "--root-writes-only") {
            root_writes_only_given = true;
            const std::string v = next("--root-writes-only");
            if (v == "off") root_writes_only = false;
            else if (v == "on") root_writes_only = true;
            else { std::fprintf(stderr, "--root-writes-only: on or off\n"); return 2; }
        }
        else if (a == "--early-storage-fold") {
            const std::string v = next("--early-storage-fold");
            early_fold_given = true;
            if (v == "off") early_storage_fold = false;
            else if (v == "on") early_storage_fold = true;
            else { std::fprintf(stderr, "--early-storage-fold: on or off\n"); return 2; }
        }
        else if (a == "--fold-parts") {
            const auto k = parse_knob(next("--fold-parts"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--fold-parts: on, off or random\n"); return 2; }
            fold_parts = *k == Knob::On;
            fold_parts_random = *k == Knob::Random;
            fold_parts_given = true;
        }
        else if (a == "--fold-warm") {
            const auto k = parse_knob(next("--fold-warm"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--fold-warm: on, off or random\n"); return 2; }
            fold_warm = *k == Knob::On;
            fold_warm_random = *k == Knob::Random;
            fold_warm_given = true;
        }
        else if (a == "--warm-yield") {
            const auto k = parse_knob(next("--warm-yield"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--warm-yield: on, off or random\n"); return 2; }
            warm_yield = *k == Knob::On;
            warm_yield_random = *k == Knob::Random;
        }
        else if (a == "--warm-stream") {
            const auto k = parse_knob(next("--warm-stream"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--warm-stream: on, off or random\n"); return 2; }
            warm_stream = *k == Knob::On;
            warm_stream_random = *k == Knob::Random;
        }
        else if (a == "--warm-join-meter") {
            const auto k = parse_knob(next("--warm-join-meter"), /*allow_random=*/false);
            if (!k) { std::fprintf(stderr, "--warm-join-meter: on or off\n"); return 2; }
            warm_join_meter = *k == Knob::On;
        }
        else if (a == "--warm-reads") {
            const std::string v = next("--warm-reads");
            if (v == "now") { warm_reads_late = false; warm_reads_random = false; }
            else if (v == "late") { warm_reads_late = true; warm_reads_random = false; }
            else if (v == "random") { warm_reads_late = false; warm_reads_random = true; }
            else { std::fprintf(stderr, "--warm-reads: now, late or random\n"); return 2; }
        }
        else if (a == "--early-fold-threads") {
            if (!num("--early-fold-threads", early_fold_threads, 0, kMaxThreads)) return 2;
        }
        else if (a == "--node-cache-mb") {
            // In MiB, and shifted into bytes below: past this the shift wraps.
            if (!num("--node-cache-mb", node_cache_mb, 0, std::numeric_limits<size_t>::max() >> 20)) return 2;
            node_cache_mb_given = true;
        }
        else if (a == "--cache-persist") cache_persist = next("--cache-persist");
        else if (a == "--flat-cache-persist") flat_cache_persist = next("--flat-cache-persist");
        else if (a == "--db-trace") db_trace_dir = next("--db-trace");
        else if (a == "--db-trace-level") {
            db_trace_level = next("--db-trace-level");
            if (db_trace_level != "full" && db_trace_level != "light") {
                std::fprintf(stderr, "--db-trace-level: full or light\n");
                return 2;
            }
        }
        else if (a == "--db-trace-faults") {
            const std::string v = next("--db-trace-faults");
            if (v == "on") db_trace_faults = true;
            else if (v == "off") db_trace_faults = false;
            else {
                std::fprintf(stderr, "--db-trace-faults: on or off\n");
                return 2;
            }
        }
        else if (a == "--flat-cache-mb") {
            // In MiB, and shifted into bytes below: past this the shift wraps.
            if (!num("--flat-cache-mb", flat_cache_mb, 0, std::numeric_limits<size_t>::max() >> 20)) return 2;
            flat_cache_mb_given = true;
        }
        else if (a == "--state-cache-gb") {
            // The whole budget for both cross-block caches, split as the design
            // does (55 trie nodes / 36 flat state incl. its code, the rest left
            // for overlays that do not exist yet). The per-cache flags are
            // refused with it, not overrides: a size that says "both" and an
            // override that says "one" cannot both be the run's intent.
            if (!num("--state-cache-gb", state_cache_gb, 1, size_t{1} << 20)) return 2;
            state_cache_gb_given = true;
            const size_t mb = state_cache_gb << 10;
            node_cache_mb = mb * 55 / 100;
            flat_cache_mb = mb * 36 / 100;
        }
        else if (a == "--cache-write-through") {
            const std::string v = next("--cache-write-through");
            if (v == "on") cache_write_through = true;
            else if (v == "off") cache_write_through = false;
            else { std::fprintf(stderr, "--cache-write-through: on or off\n"); return 2; }
        }
        else if (a == "--pool-fill-keep") {
            const std::string v = next("--pool-fill-keep");
            if (v == "on") pool_fill_keep = true;
            else if (v == "off") pool_fill_keep = false;
            else { std::fprintf(stderr, "--pool-fill-keep: on or off\n"); return 2; }
        }
        else if (a == "--cache-targeted-unwind") {
            const std::string v = next("--cache-targeted-unwind");
            if (v == "on") cache_targeted_unwind = true;
            else if (v == "off") cache_targeted_unwind = false;
            else { std::fprintf(stderr, "--cache-targeted-unwind: on or off\n"); return 2; }
            cache_targeted_unwind_given = true;
        }
        else if (a == "--cache-policy") {
            cache_policy = next("--cache-policy");
            if (cache_policy != "clock" && cache_policy != "s3fifo") {
                std::fprintf(stderr, "--cache-policy: clock or s3fifo\n");
                return 2;
            }
        }
        else if (a == "--cache-owner-cap") {
            if (!num("--cache-owner-cap", cache_owner_cap_pct, 0, 80)) return 2;
        }
        else if (a == "--coalesce-meter") {
            const std::string v = next("--coalesce-meter");
            if (v == "on") coalesce_meter = true;
            else if (v == "off") coalesce_meter = false;
            else { std::fprintf(stderr, "--coalesce-meter: on or off\n"); return 2; }
        }
        else if (a == "--sender-batch-hash") {
            const std::string v = next("--sender-batch-hash");
            if (v == "on") sender_batch_hash = true;
            else if (v == "off") sender_batch_hash = false;
            else { std::fprintf(stderr, "--sender-batch-hash: on or off\n"); return 2; }
        }
        else if (a == "--serial-meter") {
            const std::string v = next("--serial-meter");
            if (v == "on") serial_meter = true;
            else if (v == "off") serial_meter = false;
            else { std::fprintf(stderr, "--serial-meter: on or off\n"); return 2; }
        }
        else if (a == "--read-meter") {
            const std::string v = next("--read-meter");
            if (v == "on") read_meter = true;
            else if (v == "off") read_meter = false;
            else { std::fprintf(stderr, "--read-meter: on or off\n"); return 2; }
        }
        else if (a == "--log-detail") {
            const std::string v = next("--log-detail");
            if (v == "on") log_detail = true;
            else if (v == "off") log_detail = false;
            else { std::fprintf(stderr, "--log-detail: on or off\n"); return 2; }
        }
        else if (a == "--log-level") {
            const std::string v = next("--log-level");
            if (v == "info") log_level = 0;
            else if (v == "debug") log_level = 1;
            else { std::fprintf(stderr, "--log-level: info or debug\n"); return 2; }
        }
        else if (a == "--debug-log") { debug_log = next("--debug-log"); }
        else if (a == "--fa-episode-us") { if (!num("--fa-episode-us", fa_episode_us, 0, 1000000)) return 2; }
        else if (a == "--p4-double-read") {
            const std::string v = next("--p4-double-read");
            if (v == "on") p4_double_read = true;
            else if (v == "off") p4_double_read = false;
            else { std::fprintf(stderr, "--p4-double-read: on or off\n"); return 2; }
        }
        else if (a == "--p4-certain") {
            const auto k = parse_knob(next("--p4-certain"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--p4-certain: on, off or random\n"); return 2; }
            p4_certain = *k == Knob::On;
            p4_certain_random = *k == Knob::Random;
            p4_certain_given = true;
        }
        else if (a == "--scout-miss-budget") {
            const std::string v = next("--scout-miss-budget");
            if (v == "random") {
                scout_miss_budget_random = true;
            } else if (v == "0" || v == "8" || v == "16") {
                scout_miss_budget_random = false;  // a repeated flag: the last value wins, as the other knobs
                scout_miss_budget = static_cast<uint32_t>(std::stoul(v));
            } else {
                std::fprintf(stderr, "--scout-miss-budget: 0, 8, 16 or random\n");
                return 2;
            }
        }
        else if (a == "--spec-scout") {
            const std::string v = next("--spec-scout");
            if (v == "auto") {
                spec_scout = BlockPipeline::Config::Scout::kAuto;
            } else if (const auto k = parse_knob(v, /*allow_random=*/true)) {
                spec_scout = *k == Knob::On       ? BlockPipeline::Config::Scout::kOn
                             : *k == Knob::Random ? BlockPipeline::Config::Scout::kRandom
                                                  : BlockPipeline::Config::Scout::kOff;
            } else {
                std::fprintf(stderr, "--spec-scout: on, off, random or auto\n");
                return 2;
            }
        }
        else if (a == "--code-readahead") {
            const auto k = parse_knob(next("--code-readahead"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--code-readahead: on, off or random\n"); return 2; }
            code_readahead = *k == Knob::On;
            code_readahead_random = *k == Knob::Random;
        }
        else if (a == "--engine-pin-first-byte") {
            const auto k = parse_knob(next("--engine-pin-first-byte"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--engine-pin-first-byte: on, off or random\n"); return 2; }
            engine_pin_first_byte = *k;
        }
        else if (a == "--chain-warm") {
            const auto k = parse_knob(next("--chain-warm"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--chain-warm: on, off or random\n"); return 2; }
            chain_warm = *k == Knob::On;
            chain_warm_random = *k == Knob::Random;
            chain_warm_given = true;
        }
        else if (a == "--nocap-ahead") {
            const auto k = parse_knob(next("--nocap-ahead"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--nocap-ahead: on, off or random\n"); return 2; }
            nocap_ahead = *k == Knob::On;
            nocap_ahead_random = *k == Knob::Random;
        }
        else if (a == "--nocap-ahead-threads") {
            if (!num("--nocap-ahead-threads", nocap_ahead_threads, 1, 256)) return 2;
        }
        else if (a == "--nocap-ahead-adapt") {
            const auto k = parse_knob(next("--nocap-ahead-adapt"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--nocap-ahead-adapt: on, off or random\n"); return 2; }
            nocap_ahead_adapt = *k == Knob::On;
            nocap_ahead_adapt_random = *k == Knob::Random;
        }
        else if (a == "--nocap-ahead-wide-at") {
            if (!num("--nocap-ahead-wide-at", nocap_ahead_wide_at, 0, 1'000'000)) return 2;
        }
        else if (a == "--nocap-ahead-min-gas") {
            if (!num("--nocap-ahead-min-gas", nocap_ahead_min_gas, 0, kAnyValue)) return 2;
        }
        else if (a == "--precompile-cache") {
            const auto k = parse_knob(next("--precompile-cache"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--precompile-cache: on, off or random\n"); return 2; }
            precompile_cache = *k == Knob::On;
            precompile_cache_random = *k == Knob::Random;
        }
        else if (a == "--precompile-cache-min-gas") {
            if (!num("--precompile-cache-min-gas", precompile_cache_min_gas, 1, kAnyValue)) return 2;
        }
        else if (a == "--chain-warm-min-gas") {
            if (!num("--chain-warm-min-gas", chain_warm_min_gas, 0, kAnyValue)) return 2;
        }
        else if (a == "--chain-warm-chain-gas") {
            if (!num("--chain-warm-chain-gas", chain_warm_chain_gas, 0, kAnyValue)) return 2;
        }
        else if (a == "--pool-senders") {
            const auto k = parse_knob(next("--pool-senders"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--pool-senders: on, off or random\n"); return 2; }
            pool_senders = *k == Knob::On;
            pool_senders_random = *k == Knob::Random;
            pool_senders_given = true;
        }
        else if (a == "--overcap-chains") {
            const auto k = parse_knob(next("--overcap-chains"), /*allow_random=*/true);
            if (!k) { std::fprintf(stderr, "--overcap-chains: on, off or random\n"); return 2; }
            overcap_chains = *k == Knob::On;
            overcap_chains_random = *k == Knob::Random;
        }
        else if (a == "--absent-filter") {
            const std::string v = next("--absent-filter");
            using M = AbsenceFilter::Mode;
            absent_filter = v == "on" ? M::kOn : v == "verify" ? M::kVerify : M::kOff;
            if (v != "off" && v != "on" && v != "verify") {
                std::fprintf(stderr, "--absent-filter: off, on or verify\n");
                return 2;
            }
        }
        else if (a == "--absent-build-pressure") {
            if (!uint_flag("--absent-build-pressure", next("--absent-build-pressure"), 0, UINT32_MAX, absent_build_pressure))
                return 2;
        }
        else if (a == "--warm-record") warm_record = next("--warm-record");
        else if (a == "--warm-refill") {
            const std::string v = next("--warm-refill");
            if (v == "on") warm_refill = true;
            else if (v == "off") warm_refill = false;
            else { std::fprintf(stderr, "--warm-refill: on or off\n"); return 2; }
        }
        else if (a == "--warm-refill-threads") {
            if (!num("--warm-refill-threads", warm_refill_threads, 1, 256)) return 2;
        }
        else if (a == "--warm-refill-paths") {
            const std::string v = next("--warm-refill-paths");
            if (v == "on") warm_refill_paths = true;
            else if (v == "off") warm_refill_paths = false;
            else { std::fprintf(stderr, "--warm-refill-paths: on or off\n"); return 2; }
        }
        else if (a == "--warm-refill-slot-window") {
            const std::string v = next("--warm-refill-slot-window");
            if (v == "on") warm_refill_slot_window = true;
            else if (v == "off") warm_refill_slot_window = false;
            else { std::fprintf(stderr, "--warm-refill-slot-window: on or off\n"); return 2; }
        }
        else if (a == "--warm-record-gib") {
            if (!dbl_flag("--warm-record-gib", next("--warm-record-gib"), 0.0, 1024.0, warm_record_gib)) return 2;
        }
        else if (a == "--warm-record-halflife") {
            if (!dbl_flag("--warm-record-halflife", next("--warm-record-halflife"), 1.0, 1e7, warm_record_halflife)) return 2;
        }
        else if (a == "--warm-record-threads") {
            if (!num("--warm-record-threads", warm_record_threads, 1, 256)) return 2;
        }
        else if (a == "--warm-record-snapshot-s") {
            if (!num("--warm-record-snapshot-s", warm_record_snapshot_s, 0, kAnyValue)) return 2;
        }
        else if (a == "--warm-snap-io") {
            const auto v = snap_io_from_name(next("--warm-snap-io"));
            if (!v) {
                std::fprintf(stderr, "--warm-snap-io: buffered, direct or random\n");
                return 2;
            }
            warm_snap_io = *v;
        }
        else if (a == "--warm-record-ahead-max") {
            if (!num("--warm-record-ahead-max", warm_record_ahead_max, 0, kAnyValue)) return 2;
        }
        else if (a == "--fill-warm") {
            const std::string v = next("--fill-warm");
            if (v == "on") fill_warm = true;
            else if (v == "off") fill_warm = false;
            else { std::fprintf(stderr, "--fill-warm: on or off\n"); return 2; }
        }
        else if (a == "--fill-warm-free-gib") {
            if (!dbl_flag("--fill-warm-free-gib", next("--fill-warm-free-gib"), 0.0, 1024.0, fill_warm_free_gib)) return 2;
        }
        else if (a == "--fill-warm-mibps") {
            if (!dbl_flag("--fill-warm-mibps", next("--fill-warm-mibps"), 0.0, 1e6, fill_warm_mibps)) return 2;
        }
        else if (a == "--fill-warm-psi") {
            if (!dbl_flag("--fill-warm-psi", next("--fill-warm-psi"), 0.0, 100.0, fill_warm_psi)) return 2;
        }
        else if (a == "--fill-warm-max-gib") {
            if (!dbl_flag("--fill-warm-max-gib", next("--fill-warm-max-gib"), 0.0, 1024.0, fill_warm_max_gib)) return 2;
        }
        else if (a == "--ser-trace") {  // diagnostics only (ser_trace.hpp): file I/O on the serial thread, never in test1 configs; not in --help
            const std::string v = next("--ser-trace");
            ::silkworm::ser_trace_file() = std::fopen(v.c_str(), "w");
            if (::silkworm::ser_trace_file() == nullptr) { std::fprintf(stderr, "--ser-trace: cannot open %s\n", v.c_str()); return 2; }
        }
        else if (a == "--sync-commit") sync_commit = true;
        else if (a == "--no-reaper") no_reaper = true;
        else if (a == "--no-txpool") txpool_on = false;
        else if (a == "--bal") record_bal = BlockPipeline::Config::Bal::kOn;
        else if (a == "--no-bal") record_bal = BlockPipeline::Config::Bal::kOff;
        else if (a == "--txpool-max") { if (!num("--txpool-max", txpool_max, 0, kAnyValue)) return 2; }
        else if (a == "--mdbx-augment-limit") { if (!num("--mdbx-augment-limit", mdbx_augment_limit, 0, kAnyValue)) return 2; }
        else if (a == "--mdbx-fifo") mdbx_lifo = false;
        else if (a == "--mdbx-lifo") mdbx_lifo = true;
        else if (a == "--mdbx-sync-every") { if (!num("--mdbx-sync-every", mdbx_sync_every, 0, kAnyValue)) return 2; }
        else if (a == "--prewarm-threads") { if (!num("--prewarm-threads", prewarm_threads, 0, kMaxThreads)) return 2; }
        else if (a == "--prefetch-skip-warmed") {
            const std::string v = next("--prefetch-skip-warmed");
            if (v == "on") prefetch_skip_warmed = true;
            else if (v == "off") prefetch_skip_warmed = false;
            else { std::fprintf(stderr, "--prefetch-skip-warmed: on or off\n"); return 2; }
        }
        else if (a == "--warm-width") {
            if (!num("--warm-width", warm_width, 0, kMaxThreads)) return 2;
            warm_width_given = true;
        }
        else if (a == "--respec") {
            const std::string v = next("--respec");
            if (v == "off") respec = false;
            else if (v == "on") respec = true;
            else { std::fprintf(stderr, "--respec: on or off\n"); return 2; }
            respec_given = true;
        }
        else if (a == "--respec-threads") {
            if (!num("--respec-threads", respec_threads, 0, kMaxThreads)) return 2;
            respec_threads_given = true;
        }
        else if (a == "--respec-wait-us") { if (!num("--respec-wait-us", respec_wait_us, 0, 1000000)) return 2; }
        else if (a == "--respec-claim-grace-us") {
            if (!num("--respec-claim-grace-us", respec_claim_grace_us, 0, 1000000)) return 2;
            respec_claim_grace_us_given = true;
        }
        else if (a == "--read-memo") {
            const auto k = parse_knob(next("--read-memo"), true);
            if (!k) { std::fprintf(stderr, "--read-memo: on, off or random\n"); return 2; }
            read_memo = *k == Knob::On;
            read_memo_random = *k == Knob::Random;
        }
        else if (a == "--respec-late-sweep") {
            const std::string v = next("--respec-late-sweep");
            const auto k = parse_knob(v, true);
            if (!k) { std::fprintf(stderr, "--respec-late-sweep: on, off or random\n"); return 2; }
            respec_late_sweep = *k == Knob::On;
            respec_late_sweep_random = *k == Knob::Random;
            respec_late_sweep_given = true;
        }
        else if (a == "--never-meter") {
            const std::string v = next("--never-meter");
            if (v == "on") never_meter = true;
            else if (v == "off") never_meter = false;
            else { std::fprintf(stderr, "--never-meter: on or off\n"); return 2; }
        }
        else if (a == "--sweep-meter") {
            const std::string v = next("--sweep-meter");
            if (v == "on") sweep_meter = true;
            else if (v == "off") sweep_meter = false;
            else { std::fprintf(stderr, "--sweep-meter: on or off\n"); return 2; }
        }
        else if (a == "--respec-plan-begin-early") {
            const std::string v = next("--respec-plan-begin-early");
            const auto k = parse_knob(v, true);
            if (!k) { std::fprintf(stderr, "--respec-plan-begin-early: on, off or random\n"); return 2; }
            respec_plan_begin_early = *k == Knob::On;
            respec_plan_begin_early_random = *k == Knob::Random;
            respec_plan_begin_early_given = true;
        }
        else if (a == "--sweep-in-wait") {
            const std::string v = next("--sweep-in-wait");
            const auto k = parse_knob(v, true);
            if (!k) { std::fprintf(stderr, "--sweep-in-wait: on, off or random\n"); return 2; }
            sweep_in_wait = *k == Knob::On;
            sweep_in_wait_random = *k == Knob::Random;
            sweep_in_wait_given = true;
        }
        else if (a == "--map3-async") {
            const std::string v = next("--map3-async");
            const auto k = parse_knob(v, true);
            if (!k) { std::fprintf(stderr, "--map3-async: on, off or random\n"); return 2; }
            map3_async = *k == Knob::On;
            map3_async_random = *k == Knob::Random;
            map3_async_given = true;
        }
        else if (a == "--fed-defer") {
            const std::string v = next("--fed-defer");
            const auto k = parse_knob(v, true);
            if (!k) { std::fprintf(stderr, "--fed-defer: on, off or random\n"); return 2; }
            fed_defer = *k == Knob::On;
            fed_defer_random = *k == Knob::Random;
            fed_defer_given = true;
        }
        else if (a == "--fixed-off-path") {
            fixed_off_path = parse_knob(next("--fixed-off-path"), true);
            if (!fixed_off_path) { std::fprintf(stderr, "--fixed-off-path: on, off or random\n"); return 2; }
        }
        else if (a == "--walker-never") {
            walker_never = parse_knob(next("--walker-never"), true);
            if (!walker_never) { std::fprintf(stderr, "--walker-never: on, off or random\n"); return 2; }
        }
        else if (a == "--pass-ahead") {
            pass_ahead = parse_knob(next("--pass-ahead"), true);
            if (!pass_ahead) { std::fprintf(stderr, "--pass-ahead: on, off or random\n"); return 2; }
        }
        else if (a == "--spec-race-serial") {
            spec_race_serial = parse_knob(next("--spec-race-serial"), true);
            if (!spec_race_serial) { std::fprintf(stderr, "--spec-race-serial: on, off or random\n"); return 2; }
        }
        else if (a == "--rebase-acct") {
            rebase_acct = parse_knob(next("--rebase-acct"), true);
            if (!rebase_acct) { std::fprintf(stderr, "--rebase-acct: on, off or random\n"); return 2; }
        }
        else if (a == "--loop-code-ref") {
            loop_code_ref = parse_knob(next("--loop-code-ref"), /*allow_random=*/true);
            if (!loop_code_ref) { std::fprintf(stderr, "--loop-code-ref: on, off or random\n"); return 2; }
        }
        else if (a == "--note-after-reply") {
            note_after_reply = parse_knob(next("--note-after-reply"), true);
            if (!note_after_reply) { std::fprintf(stderr, "--note-after-reply: on, off or random\n"); return 2; }
        }
        else if (a == "--respec-job-gas") {
            const std::string v = next("--respec-job-gas");
            if (v == "used") respec_job_gas_used = true;
            else if (v == "limit") respec_job_gas_used = false;
            else if (v == "random") { respec_job_gas_used = false; respec_job_gas_random = true; }
            else { std::fprintf(stderr, "--respec-job-gas: limit, used or random\n"); return 2; }
            respec_job_gas_given = true;
        }
        else if (a == "--respec-rounds") {
            if (!num("--respec-rounds", respec_rounds, 2, 3)) return 2;
            respec_rounds_given = true;
        }
        else if (a == "--exec-start-cap-ms") { if (!num("--exec-start-cap-ms", exec_start_cap_ms, 0, kAnyValue)) return 2; }
        else if (a == "--exec-start-cap") {
            const std::string v = next("--exec-start-cap");
            if (v == "fixed") exec_start_cap = CapMode::kFixed;
            else if (v == "random") exec_start_cap = CapMode::kRandom;
            else if (v == "adapt") exec_start_cap = CapMode::kAdapt;
            else if (v == "adapt-ab") exec_start_cap = CapMode::kAdaptAb;
            else { std::fprintf(stderr, "--exec-start-cap: fixed, random, adapt or adapt-ab\n"); return 2; }
        }
        else if (a == "--exec-start-cap-us-choices") {
            const std::string v = next("--exec-start-cap-us-choices");
            exec_start_cap_us_choices.clear();
            size_t at = 0;
            while (true) {
                const size_t comma = v.find(',', at);
                uint32_t one = 0;
                if (!uint_flag("--exec-start-cap-us-choices", v.substr(at, comma - at), 0, kAnyValue, one)) return 2;
                exec_start_cap_us_choices.push_back(one);
                if (comma == std::string::npos) break;
                at = comma + 1;
            }
        }
        else if (a == "--io-width-choices") {
            const std::string v = next("--io-width-choices");
            io_width_choices.clear();
            size_t at = 0;
            while (true) {
                const size_t comma = v.find(',', at);
                uint32_t one = 0;
                if (!uint_flag("--io-width-choices", v.substr(at, comma - at), 1, kMaxThreads, one)) return 2;
                io_width_choices.push_back(one);
                if (comma == std::string::npos) break;
                at = comma + 1;
            }
        }
        else if (a == "--exec-start-cap-us") {
            if (!num("--exec-start-cap-us", exec_start_cap_us, 0, kAnyValue)) return 2;
            exec_start_cap_us_given = true;
        }
        else if (a == "--spec-race") {
            spec_race_given = true;
            const std::string v = next("--spec-race");
            if (v == "on") spec_race = true;
            else if (v == "off") spec_race = false;
            else { std::fprintf(stderr, "--spec-race: on or off\n"); return 2; }
        }
        else if (a == "--spec-race-wait-us") { if (!num("--spec-race-wait-us", spec_race_wait_us, 0, 1000000)) return 2; }
        else if (a == "--front-overlap") {
            front_overlap_given = true;
            const std::string v = next("--front-overlap");
            if (v == "on") front_overlap = true;
            else if (v == "off") front_overlap = false;
            else { std::fprintf(stderr, "--front-overlap: on or off\n"); return 2; }
        }
        else if (a == "--payload-sax") {
            const std::string v = next("--payload-sax");
            if (v == "on") payload_sax = true;
            else if (v == "off") payload_sax = false;
            else { std::fprintf(stderr, "--payload-sax: on or off\n"); return 2; }
        }
        else if (a == "--prewake") {
            const std::string v = next("--prewake");
            if (v == "off") prewake = Prewake::Mode::kOff;
            else if (v == "on") prewake = Prewake::Mode::kOn;
            else if (v == "random") prewake = Prewake::Mode::kRandom;
            else { std::fprintf(stderr, "--prewake: off, on or random\n"); return 2; }
        }
        else if (a == "--payload-scan") {
            const std::string v = next("--payload-scan");
            const auto k = parse_knob(v, true);
            if (!k) { std::fprintf(stderr, "--payload-scan: on, off or random\n"); return 2; }
            payload_scan = *k != Knob::Off;
            payload_scan_random = *k == Knob::Random;
        }
        else if (a == "--spec-race-reexec-max-gas") {
            if (!num("--spec-race-reexec-max-gas", spec_race_reexec_max_gas, 0, kAnyValue)) return 2;
            spec_race_reexec_max_gas_given = true;
        }
        else if (a == "--reuse-per-field") {
            // Bare = on, the switch production ran; an on|off value rides when
            // given, so the default can be turned off (--reuse-per-field off).
            if (i + 1 < argc && (std::string_view{argv[i + 1]} == "on" || std::string_view{argv[i + 1]} == "off")) {
                reuse_per_field = std::string_view{argv[i + 1]} == "on";
                ++i;
            } else {
                reuse_per_field = true;
            }
        }
        else if (a == "--engine-cpu") {
            unsigned n = 0;
            if (!num("--engine-cpu", n, 0, kMaxCpu)) return 2;
            engine_cpu = static_cast<int>(n);
        }
        else if (a == "--shared-code-cache") {
            // Bare = on (the old switch); an on|off value rides when given.
            shared_code_cache = true;
            if (i + 1 < argc && (std::string_view{argv[i + 1]} == "on" || std::string_view{argv[i + 1]} == "off"))
                shared_code_cache = std::string_view{argv[++i]} == "on";
        }
        else if (a == "--reuse-speculation") {
            reuse_given = true;
            const std::string v = next("--reuse-speculation");
            if (v == "off") reuse_mode = 0;
            else if (v == "shadow") reuse_mode = 1;
            else if (v == "on") reuse_mode = 2;
            else { std::fprintf(stderr, "--reuse-speculation: off, shadow or on\n"); return 2; }
        }
        else if (a == "--pool-warm-rank") {
            const std::string v = next("--pool-warm-rank");
            if (v == "max") pool_warm_rank_first = false;
            else if (v == "first") pool_warm_rank_first = true;
            else { std::fprintf(stderr, "--pool-warm-rank: max or first\n"); return 2; }
        }
        else if (a == "--pool-warm-sender-cap") { if (!num("--pool-warm-sender-cap", pool_warm_sender_cap, 0, kAnyValue)) return 2; }
        else if (a == "--pool-warm-gas-mult") {
            if (!dbl_flag("--pool-warm-gas-mult", next("--pool-warm-gas-mult"), 0.0, 100.0, pool_warm_gas_mult)) return 2;
        }
        else if (a == "--pool-warm-max-age") { if (!num("--pool-warm-max-age", pool_warm_max_age, 0, kAnyValue)) return 2; }
        else if (a == "--pool-warm-dump") { if (!num("--pool-warm-dump", pool_warm_dump, 0, kAnyValue)) return 2; }
        else if (a == "--pool-prewarm-budget") { if (!num("--pool-prewarm-budget", pool_prewarm_budget, 1, kAnyValue)) return 2; }
        else if (a == "--mem-pressure-adapt") {
            const std::string v = next("--mem-pressure-adapt");
            if (v == "on") mem_pressure_adapt = true;
            else if (v == "off") mem_pressure_adapt = false;
            else { std::fprintf(stderr, "--mem-pressure-adapt: on or off\n"); return 2; }
        }
        else if (a == "--pool-prewarm-threads") { if (!num("--pool-prewarm-threads", pool_prewarm_threads, 0, kMaxThreads)) return 2; }
        else if (a == "--catchup-log-every") { if (!num("--catchup-log-every", catchup_log_every, 0, kAnyValue)) return 2; }
        else if (a == "--catchup-commit-batch") {
            const std::string v = next("--catchup-commit-batch");
            catchup_commit_batch_given = true;
            if (v == "auto") {
                catchup_commit_batch_auto = true;
            } else {
                catchup_commit_batch_auto = false;  // a number after 'auto': the last value wins
                if (!uint_flag("--catchup-commit-batch", v, 0, kAnyValue, catchup_commit_batch)) {
                    return 2;
                }
            }
        } else if (a == "--catchup-commit-mem-gb") {
            const std::string v = next("--catchup-commit-mem-gb");
            catchup_commit_mem_gb_given = true;
            if (v == "auto") {
                catchup_commit_mem_auto = true;
            } else {
                catchup_commit_mem_auto = false;  // a number after 'auto': the last value wins
                if (!uint_flag("--catchup-commit-mem-gb", v, 0, kAnyValue, catchup_commit_mem_gb)) {
                    return 2;
                }
            }
        }
        else if (a == "--verify-account-trie") verify_account_trie = true;
        else if (a == "--version") { std::printf("%s\n", Z6M_VERSION_STRING); return 0; }
        else if (a == "-h" || a == "--help") { usage(); return 0; }
        else if (const RetiredFlag* r = retired_flag(a)) {
            if (r->accepted != nullptr) {
                const std::string v = next(r->name);
                if (v != r->accepted && (r->also == nullptr || v != r->also)) {
                    const std::string in = r->removed_in == nullptr ? std::string{} : std::string{" in "} + r->removed_in;
                    std::fprintf(stderr, "%s was removed%s (%s); only '%s'%s is still accepted, got '%s'\n", r->name,
                                 in.c_str(), r->why, r->accepted,
                                 r->also == nullptr ? "" : (std::string{"' or '"} + r->also).c_str(), v.c_str());
                    return 2;
                }
                std::fprintf(stderr, "warning: %s %s is ignored: %s\n", r->name, v.c_str(), r->why);
            } else {
                std::fprintf(stderr, "warning: %s is ignored: %s\n", r->name, r->why);
            }
        }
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
    {
        // The node's own default is info: an operator's log. A flag beats the env; the env beats the default.
        int level = 0;
        if (const char* e = std::getenv("Z6M_LOG_LEVEL")) {
            const std::string_view ev{e};
            level = ev == "debug" ? 1 : 0;
            if (ev != "debug" && ev != "info") std::fprintf(stderr, "warning: Z6M_LOG_LEVEL '%s' is not info or debug; info\n", e);
        }
        if (log_level >= 0) level = log_level;
        sys_set_log_level(level);
    }
    if (!debug_log.empty() && !sys_open_debug_log(debug_log.c_str())) {
        // Diagnostics must not keep the node down: say it once and run without the file.
        std::fprintf(stderr, "warning: --debug-log: cannot open %s; running without the file\n", debug_log.c_str());
    }
    std::printf("{\"zilkworm\":\"%s\"}\n", Z6M_VERSION_STRING);  // the dashboard reads this for the version under the logo; before any store open
    // The auto shape: a large block cap, with the memory bound doing the real
    // work. The cap only binds when memory never does -- it bounds how far the
    // batch may run ahead of the database (a crash replays at most this many
    // blocks; a paused catch-up's staged witnesses stay within the store's
    // reach), not the steady state, which is the flush thread's chunks. The
    // bound auto-derives with it: a batch size that ignores memory is what the
    // mode exists to replace. 'auto' on EITHER flag is that shape; a bare
    // command line is the default's shape, which is auto: the bench A/B showed
    // the memory-derived batch at least as fast as 64 with 0 mismatches, and
    // 64's mid-run writes are what stalls a loaded machine. An explicit number
    // keeps its meaning: a cap with the 8 GiB bound it always had, a bound
    // with per-block commits. The whole matrix (and the verify-account-trie
    // demote below) is resolve_catchup_commit, pure, tested in
    // catchup_batch_test.cpp.
    const CatchupCommitChoice cc =
        resolve_catchup_commit(catchup_commit_batch, catchup_commit_batch_auto, catchup_commit_batch_given,
                               catchup_commit_mem_auto, catchup_commit_mem_gb_given, verify_account_trie);
    catchup_commit_batch = cc.batch;
    catchup_commit_mem_auto = cc.mem_auto;
    if (!db_trace_dir.empty()) {
        // The batched catch-up commits on a flush thread the tracer's frames do not follow.
        if ((catchup_commit_batch_given && catchup_commit_batch != 1) || catchup_commit_batch_auto ||
            catchup_commit_mem_gb_given) {
            std::fprintf(stderr, "--db-trace needs per-block commits (no --catchup-commit-batch/-mem-gb)\n");
            return 2;
        }
        catchup_commit_batch = 1;
        catchup_commit_mem_auto = false;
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
        if (!reuse_given) {  // the default wants a pass; the command line says the run has none
            std::fprintf(stderr,
                         "warning: --reuse-speculation %s reuses the speculative pass, which --prewarm-threads %u "
                         "turns off (it needs 2 or more); running without reuse\n",
                         reuse_mode == 1 ? "shadow" : "on", prewarm_threads);
            reuse_mode = 0;
        } else {
            std::fprintf(stderr,
                         "--reuse-speculation %s reuses the speculative pass, which --prewarm-threads %u "
                         "turns off (it needs 2 or more)\n",
                         reuse_mode == 1 ? "shadow" : "on", prewarm_threads);
            return 2;
        }
    }
    if (rebase_acct && *rebase_acct != Knob::Off && reuse_mode != 2) {
        warn("--rebase-acct cuts the applied captures' probe commit, which --reuse-speculation off/shadow does not run");
    }
    if (spec_race && reuse_mode != 2) {
        if (!spec_race_given) {  // the default's race needs reuse; a demoted reuse demotes it too
            std::fprintf(stderr,
                         "warning: --spec-race on races the serial pass against the captures the workers publish, "
                         "which --reuse-speculation %s does not keep: the race is off for this run\n",
                         reuse_mode == 0 ? "off" : "shadow");
            spec_race = false;
        } else {
            std::fprintf(stderr,
                         "--spec-race races the serial pass against the captures the workers publish, which "
                         "--reuse-speculation %s does not keep: it needs on\n",
                         reuse_mode == 0 ? "off" : "shadow");
            return 2;
        }
    }
    if (spec_race_reexec_max_gas_given && !spec_race) {
        warn("--spec-race-reexec-max-gas has no effect without --spec-race on, whose waits it shapes");
    }
    if (spec_race_serial && *spec_race_serial != Knob::Off && (!spec_race || spec_race_reexec_max_gas == 0)) {
        warn("--spec-race-serial has no effect without --spec-race on and --spec-race-reexec-max-gas > 0");
    }
    const Knob pass_ahead_k = pass_ahead.value_or(node_defaults::kPassAhead ? Knob::On : Knob::Off);
    if (pass_ahead_k != Knob::Off && spec_race_serial && *spec_race_serial == Knob::Off) {
        warn("--pass-ahead has no effect without --spec-race-serial");
    }
    if ((exec_start_cap_ms != 0) + exec_start_cap_us_given + !exec_start_cap_us_choices.empty() > 1) {
        std::fprintf(stderr, "--exec-start-cap-ms, --exec-start-cap-us and --exec-start-cap-us-choices all set the cap: "
                             "give one\n");
        return 2;
    }
    if (exec_start_cap && (*exec_start_cap == CapMode::kRandom || *exec_start_cap == CapMode::kAdapt) &&
        (exec_start_cap_ms != 0 || exec_start_cap_us_given || !exec_start_cap_us_choices.empty())) {
        std::fprintf(stderr, "--exec-start-cap random/adapt draws the cap itself: drop --exec-start-cap-ms/-us/-us-choices\n");
        return 2;
    }
    if (exec_start_cap && *exec_start_cap == CapMode::kAdaptAb &&
        (exec_start_cap_ms != 0 || exec_start_cap_us_given || !exec_start_cap_us_choices.empty())) {
        std::fprintf(stderr, "--exec-start-cap adapt-ab keeps the fixed 2000 us control: drop --exec-start-cap-ms/-us/-us-choices\n");
        return 2;
    }
    if ((exec_start_cap_ms != 0 || exec_start_cap_us_given || !exec_start_cap_us_choices.empty() ||
         (exec_start_cap && *exec_start_cap != CapMode::kFixed)) &&
        prewarm_threads <= 1) {
        warn("--exec-start-cap-ms/-us has no effect without a speculative pass (--prewarm-threads above 1)");
    }
    if (warm_width_given && prewarm_threads <= 1) {
        warn("--warm-width has no effect without a speculative pass (--prewarm-threads above 1)");
    }
    if (chain_warm_given && (chain_warm || chain_warm_random) && prewarm_threads <= 1) {
        warn("--chain-warm has no effect without a speculative pass (--prewarm-threads above 1)");
    }
    if ((warm_yield || warm_yield_random) && prewarm_threads <= 1) {
        warn("--warm-yield has no effect without a speculative pass (--prewarm-threads above 1)");
    }
    if ((warm_yield || warm_yield_random) && prefetch_threads <= 1) {
        warn("--warm-yield has no effect with the prefetch off (--prefetch-threads <= 1)");
    }
    if ((warm_stream || warm_stream_random) && prewarm_threads <= 1) {
        warn("--warm-stream has no effect without a speculative pass (--prewarm-threads above 1)");
    }
    if (warm_join_meter && !log_detail) {
        warn("--warm-join-meter prints its wjm object on the detail line only (--log-detail off: nothing to read)");
    }
    if ((warm_reads_late || warm_reads_random) && prewarm_threads <= 1) {
        warn("--warm-reads has no effect without a speculative pass (--prewarm-threads above 1)");
    }
    if (warm_refill && warm_record.empty()) {
        std::fprintf(stderr, "--warm-refill needs --warm-record <dir>, the keys it refills\n");
        return 2;
    }
    if (!warm_record.empty()) {  // the value caches ride along unless their own flags say where
        if (cache_persist.empty()) cache_persist = warm_record + "/nodes";
        if (flat_cache_persist.empty()) flat_cache_persist = warm_record + "/flat";
    }
    if (!cache_persist.empty() && node_cache_mb == 0) {
        warn("--cache-persist has no effect without --node-cache-mb, the cache it persists");
    }
    if (state_cache_gb_given && (node_cache_mb_given || flat_cache_mb_given)) {
        std::fprintf(stderr, "--state-cache-gb sets both caches at once; pass it without "
                             "--node-cache-mb/--flat-cache-mb, which it refuses\n");
        return 2;
    }
    if (state_cache_gb_given) {
        warn("--state-cache-gb replaces the --node-cache-mb/--flat-cache-mb defaults with its "
             "55/36 split of the size given");
    }
    if (!flat_cache_persist.empty() && flat_cache_mb == 0) {
        warn("--flat-cache-persist has no effect without --flat-cache-mb, the cache it persists");
    }
    if (cache_write_through && flat_cache_mb == 0 && node_cache_mb == 0) {
        warn("--cache-write-through has no effect without --node-cache-mb or --flat-cache-mb, "
             "the caches it writes into");
    }
    // Where --root-writes-only can act at all: a deferred, emitted witness.
    const bool rwo_live = witness_defer && emit_witness;
    if (cache_write_through && root_writes_only && rwo_live && !root_writes_only_given) {
        warn("--cache-write-through needs the write set before the reply, which the default --root-writes-only on "
             "collects after it: --root-writes-only off for this run");
        root_writes_only = false;
    }
    if (cache_write_through && root_writes_only && rwo_live) {
        std::fprintf(stderr, "--cache-write-through has nothing to write with --root-writes-only on: "
                             "the block's write set is collected on the commit thread, after the reply "
                             "the write-through rides\n");
        return 2;
    }
    if (cache_targeted_unwind_given && cache_targeted_unwind && flat_cache_mb == 0 && node_cache_mb == 0) {
        warn("--cache-targeted-unwind has no effect without --node-cache-mb or --flat-cache-mb, "
             "the caches it spares");
    }
    if (cache_owner_cap_pct != 0 && flat_cache_mb == 0 && node_cache_mb == 0) {
        warn("--cache-owner-cap has no effect without --node-cache-mb or --flat-cache-mb, "
             "the caches it bounds");
    }
    // The re-speculation needs the captures of every worker before the serial pass starts (it predicts with
    // the same comparisons the serial pass makes).
    const bool respec_active = respec && respec_threads > 0 && reuse_mode != 0 && prewarm_threads > 1;
    if (respec_given && respec && reuse_mode == 0) {
        warn("--respec has no effect without --reuse-speculation shadow or on");
    } else if (respec_given && respec && prewarm_threads <= 1) {
        warn("--respec has no effect without a speculative pass (--prewarm-threads above 1)");
    } else if (respec && respec_threads == 0 && respec_threads_given) {
        warn("--respec has no effect with --respec-threads 0");
    } else if (respec_active) {
        if (spec_race && (respec_given || spec_race_given)) {
            warn("--spec-race releases the serial pass at the cap, so --respec plans on the captures that have "
                 "published (the runs it starts for the rest are wasted, never wrong)");
        } else if (exec_start_cap_ms != 0 ||
                   ((exec_start_cap_us_given || !exec_start_cap_us_choices.empty() ||
                     (exec_start_cap && *exec_start_cap != CapMode::kFixed)) &&
                    !spec_race)) {
            warn("--respec runs only the blocks whose speculative workers have all run when the serial pass starts "
                 "(--exec-start-cap-ms/-us/-us-choices release it early)");
        }
    }
    if (respec_given && !respec && (respec_job_gas_used || respec_job_gas_random)) {
        std::fprintf(stderr, "--respec-job-gas used or random needs the re-speculation: it is refused with --respec off\n");
        return 2;
    }
    if (never_meter && !log_detail) {
        std::fprintf(stderr, "--never-meter needs --log-detail on: its rows are the detail line's reexec_tx\n");
        return 2;
    }
    if (!respec &&
        (respec_threads_given || respec_wait_us != node_defaults::kRespecWaitUs || respec_rounds_given ||
         respec_claim_grace_us_given || respec_late_sweep_given || map3_async_given ||
         fed_defer_given || respec_job_gas_given || never_meter || sweep_meter || sweep_in_wait_given)) {
        warn("--respec-threads, --respec-wait-us, --respec-rounds, --respec-claim-grace-us, "
             "--respec-late-sweep, --map3-async, --fed-defer, --respec-job-gas, --never-meter, --sweep-meter "
             "and --sweep-in-wait "
             "have no effect without --respec on");
    } else if (respec_rounds_given && respec_rounds >= 3 && !respec_active) {
        warn("--respec-rounds 3 has no effect without the re-speculation (--respec on, --reuse-speculation, "
             "--prewarm-threads above 1, --respec-threads above 0)");
    }
    if (map3_async_given && respec_rounds < 3) {
        warn("--map3-async has no effect without --respec-rounds 3: the map it fills is the third round's");
    }
    if (fed_defer_given && respec_rounds < 3) {
        warn("--fed-defer has no effect without --respec-rounds 3: the supersede it defers is the third round's");
    }
    if (respec_late_sweep_given && respec_active && (respec_late_sweep || respec_late_sweep_random) && !spec_race) {
        warn("--respec-late-sweep has no effect without --spec-race: the plan waits for every speculative "
             "worker, so every capture it can have is published, and a sweep kept going would find nothing "
             "to revisit");
    }
    if (respec_plan_begin_early_given && (respec_plan_begin_early || respec_plan_begin_early_random) && !respec_active) {
        warn("--respec-plan-begin-early has no effect without the re-speculation (--respec on)");
    }
    if (sweep_in_wait_given && (sweep_in_wait || sweep_in_wait_random) && !respec_active) {
        warn("--sweep-in-wait has no effect without the re-speculation (--respec on)");
    }
    // The helper pool: the speculative workers and the other threads that serve the pass.
    if (parallel_folds > std::max({prewarm_threads, prefetch_threads, 2u})) {
        warn("--parallel-folds is more than the helper pool (the larger of --prewarm-threads and "
             "--prefetch-threads), which is the most it can use");
    }
    if (parallel_account_fold && parallel_folds == 0) {
        if (!parallel_account_fold_given) {  // the default folds beside the storage folds; this run folds none
            warn("--parallel-account-fold on folds the account trie on the --parallel-folds threads, which are "
                 "0 here: off for this run");
            parallel_account_fold = false;
        } else {
            warn("--parallel-account-fold has no effect without --parallel-folds (its workers are those threads): "
                 "acct_fold_mode 2 on the VALID line");
        }
    }
    if (witness_defer && witness_defer_given && !emit_witness)
        warn("--witness-defer has no effect with --no-witness");
    if (root_writes_only && rwo_live && sync_commit) {
        // No commit thread: the work meant for after the reply (the full fold again) runs before it.
        if (!root_writes_only_given) {
            warn("--root-writes-only on pays only with the background commit, which --sync-commit turns off: "
                 "off for this run");
            root_writes_only = false;
        } else {
            warn("--root-writes-only with --sync-commit folds twice before the reply (the writes-only fold, then "
                 "the full one): slower than off");
        }
    }
    if (sender_batch_hash && front_overlap) {
        // The front pass recovers a newPayload's senders; the batch hash applies only where it does not.
        if (!front_overlap_given) {
            warn("--sender-batch-hash on applies to the pool's sender pass, which the default --front-overlap on "
                 "replaces for newPayload blocks: --front-overlap off for this run");
            front_overlap = false;
        } else {
            warn("--sender-batch-hash on with --front-overlap on applies only to catch-up blocks and re-runs: "
                 "a newPayload's senders come from the front pass");
        }
    }
    if (root_writes_only && !witness_defer && emit_witness) {
        if (!root_writes_only_given) {  // the default rides the deferred witness; this run builds it before the reply
            warn("--root-writes-only on rides the deferred witness, which --witness-defer off turns off: off for this run");
            root_writes_only = false;
        } else {
            warn("--root-writes-only has no effect without --witness-defer on");
        }
    }
    if ((warm_reads_late || warm_reads_random) && (!root_writes_only || !rwo_live)) {
        warn("--warm-reads late warms the read-only paths after the reply, for the after-reply check of --root-writes-only "
             "(with the deferred witness); without it the prefetch warms those paths before the fold, so the flag has "
             "nothing to do");
    }
    if (dbo.extent_dir.empty() && (dbo.extent_prefault != ExtentPrefault::kOn || extent_prefault_random)) {
        warn("--extent-prefault has no effect without --extent-dir");
    }
    if (dbo.extent_dir.empty() && dbo.extent_map_random) {
        warn("--extent-map-random has no effect without --extent-dir");
    }
    if (early_storage_fold && (parallel_folds == 0 || reuse_mode == 0 || !root_writes_only || !rwo_live)) {
        if (!early_fold_given) early_storage_fold = false;  // default on: off quietly where it cannot run
        else warn("--early-storage-fold has no effect without --parallel-folds, --reuse and --root-writes-only (with the "
             "deferred witness): early_fold_mode 2 on the VALID line");
    }
    if (fold_parts_given && (fold_parts || fold_parts_random) && !early_storage_fold) {
        warn("--fold-parts has no effect without --early-storage-fold");
    }
    if (fold_warm_given && (fold_warm || fold_warm_random) && !early_storage_fold) {
        warn("--fold-warm has no effect without --early-storage-fold");
    }
    if (fold_warm_given && (fold_warm || fold_warm_random) && prefetch_threads <= 1) {
        warn("--fold-warm has no effect with the prefetch off (--prefetch-threads <= 1)");
    }
    if (spec_scout == BlockPipeline::Config::Scout::kAuto && !log_detail) {
        std::fprintf(stderr, "--spec-scout auto needs --log-detail on (it reads the cold-read histogram)\n");
        return 2;
    }
    if (read_meter && !log_detail) {
        warn("--read-meter has nothing to print without --log-detail: the sampling is off");
    }
    if (spec_scout == BlockPipeline::Config::Scout::kOff && (scout_miss_budget != 0 || scout_miss_budget_random)) {
        warn("--scout-miss-budget has no effect without --spec-scout");
    }
    if (p4_certain_given && (p4_certain || p4_certain_random) && !front_overlap) {
        warn("--p4-certain has no effect without --front-overlap");
    }
    if (pool_senders_given && (pool_senders || pool_senders_random) && !front_overlap) {
        warn("--pool-senders has no effect without --front-overlap");
    }
    if (catchup_commit_batch == 0) {
        // The point of the mode is a store nothing touches. A range apply or a
        // per-block catch-up would write it behind the pipeline's back -- the
        // guard would refuse the writes and the node would then answer every
        // catch-up step with an error -- so the combination is refused here,
        // before the store is opened. --catchup-cl is the supported way to
        // drive a no-commit node: it replays payloads and writes nothing.
        if (!catchup.empty() || !catchup_erigon.empty()) {
            std::fprintf(stderr,
                         "--catchup-el (and --catchup-erigon's range apply) is refused with --catchup-commit-batch 0 "
                         "(no-commit mode): the range apply and the per-block catch-up write the database, which is "
                         "what the mode promises not to do -- use --catchup-cl, or no catch-up at all\n");
            return 2;
        }
        if (!save_diff_dir.empty()) warn("--save-diff with --catchup-commit-batch 0 (no-commit mode): no block ever "
                                         "lands, so no boundary ever fires and nothing is written");
        if (sync_commit) warn("--sync-commit has no effect with --catchup-commit-batch 0 (no-commit mode)");
    }
    if (cc.demoted) {
        // The cross-check needs the per-block commits it was built against: the
        // auto batch (the node's default, which this run did not ask for)
        // would refuse it. Demote the default, not the flag, and say so. The
        // auto bound goes with it: with per-block commits nothing pends.
        // (resolve_catchup_commit set the values; an EXPLICIT batched run is
        // refused below, not demoted.)
        warn("--verify-account-trie with the auto catch-up batch (the node's default) would be refused -- the root it "
             "checks against is the database's, and the batched catch-up's blocks are not in it; the node commits "
             "every block for this run");
    }
    if (catchup_commit_batch != 1 && verify_account_trie) {
        // The cross-check reads the trie root out of the database's meta, which
        // a batched catch-up's unlanded blocks do not reach: every read of the
        // batch's blocks would be judged against the last landed root. Refused
        // rather than run wrong (--catchup-commit-batch 0 included).
        std::fprintf(stderr, "--verify-account-trie is refused with --catchup-commit-batch %u: the root it checks "
                             "against is the database's, and the batched catch-up's blocks are not in it\n",
                     catchup_commit_batch);
        return 2;
    }
    if (catchup_commit_batch >= 2 && catchup_commit_batch_given && catchup.empty() && catchup_cl.empty() &&
        catchup_erigon.empty()) {
        warn("--catchup-commit-batch only batches the catch-up's blocks; without a catch-up it does nothing");
    }
    if (catchup_commit_batch >= 2 && witness_defer && witness_defer_given &&
        (catchup_commit_batch_given || catchup_commit_mem_gb_given) &&
        (!catchup.empty() || !catchup_cl.empty() || !catchup_erigon.empty())) {
        // Batching asked for (a batch flag, or a mem bound that promotes it), defer given, a catch-up to batch.
        warn("--witness-defer has no effect on the batched catch-up's blocks (they build the witness before the "
             "reply; newPayload blocks still defer)");
    }
    if (catchup_commit_mem_auto && catchup_commit_batch == 1) {
        warn("--catchup-commit-mem-gb auto names a bound for the batched catch-up's overlay, and the node commits "
             "every block (--catchup-commit-batch is 1): nothing pends, so the bound never fires");
    }
    parallel_folds_setting().store(parallel_folds);
    silkworm::set_shared_code_cache(shared_code_cache);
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
#endif
    {
        // Reader slots (HostDb::Options::max_readers). libmdbx binds one to every thread
        // that has begun a read transaction -- the environment is opened without
        // MDBX_NOTLS -- and keeps it until the thread exits. The helper pool, the request
        // workers, the diff API's two, the pool's pre-execution thread, this one and the
        // catch-up threads hold theirs for life; the per-block and per-round threads (pool
        // rounds, the commit thread, a range apply's warmers) while they
        // run. A reader that finds the table full skips its work without a word: a
        // speculative worker drops out, TxPool::add() discards the feeder's batch.
        const uint64_t slots = dbo.max_readers;
        const uint64_t helpers = std::max({prewarm_threads, prefetch_threads, 2u});
        const uint64_t respec_held = respec_active ? respec_threads : 0u;  // kept for life, like the helper pool's
        const uint64_t held = helpers + respec_held + workers + (diff_port != 0 ? 2u : 0u) + (txpool_on ? 1u : 0u) + 1u +
                              (catchup_cl.empty() ? 0u : 1u) + (catchup.empty() ? 0u : 1u) +
                              (save_diff_dir.empty() ? 0u : 1u);  // the diff saver's worker
        const uint64_t passing = (txpool_on ? std::max(2u, pool_prewarm_threads) : 0u) + 1u +
                                 (catchup_erigon.empty() ? 0u : 16u);
        if (held > slots) {
            std::fprintf(stderr,
                         "reader slots: this configuration keeps %llu threads reading the database for "
                         "life (helper pool %llu, re-speculation %llu, request workers %zu, the rest %llu) but it has "
                         "%llu slots: lower --prewarm-threads, --respec-threads, --prefetch-threads "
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

    BlockPipeline::Config pc{};
    pc.emit_witness = emit_witness;
    pc.keep_witness = keep_witness;
    pc.mismatch_dir = std::filesystem::path{db_path}.parent_path() / "root-mismatch";
    pc.witness_dir = witness_dir.empty() ? std::filesystem::path{db_path}.parent_path() / "witnesses"
                                         : std::filesystem::path{witness_dir};
    pc.prefetch_threads = prefetch_threads;
    pc.prewarm_threads = prewarm_threads;
    pc.prefetch_skip_warmed = prefetch_skip_warmed;
    pc.warm_width = warm_width;
    pc.prewake = prewake;
    pc.respec = respec;
    pc.respec_threads = respec_threads;
    pc.respec_rounds = static_cast<uint8_t>(respec_rounds);
    pc.respec_wait_limit_us = respec_wait_us;
    pc.respec_wait_budget_us = 6 * respec_wait_us;
    pc.respec_claim_grace_us = respec_claim_grace_us;
    pc.respec_late_sweep = respec_late_sweep;
    pc.never_meter = never_meter;
    pc.sweep_meter = sweep_meter;
    pc.respec_late_sweep_random = respec_late_sweep_random;
    pc.respec_plan_begin_early = respec_plan_begin_early;
    pc.respec_plan_begin_early_random = respec_plan_begin_early_random;
    pc.sweep_in_wait = sweep_in_wait;
    pc.sweep_in_wait_random = sweep_in_wait_random;
    pc.read_memo = read_memo;
    pc.read_memo_random = read_memo_random;
    const auto knob_or = [](std::optional<Knob> k, bool dflt) { return k.value_or(dflt ? Knob::On : Knob::Off); };
    pc.note_after_reply = knob_or(note_after_reply, node_defaults::kNoteAfterReply) == Knob::On;
    pc.note_after_reply_random = note_after_reply == Knob::Random;
    pc.rebase_acct = knob_or(rebase_acct, node_defaults::kRebaseAcct) == Knob::On;
    pc.rebase_acct_random = rebase_acct == Knob::Random;
    pc.loop_code_ref = loop_code_ref == Knob::On;  // default off, no node default
    pc.loop_code_ref_random = loop_code_ref == Knob::Random;
    pc.map3_async = map3_async;
    pc.map3_async_random = map3_async_random;
    pc.fed_defer = fed_defer;
    pc.fed_defer_random = fed_defer_random;
    pc.fixed_off_path = knob_or(fixed_off_path, node_defaults::kFixedOffPath) == Knob::On;
    pc.fixed_off_path_random = fixed_off_path == Knob::Random;
    pc.spec_race_serial = knob_or(spec_race_serial, node_defaults::kSpecRaceSerial) == Knob::On;
    pc.spec_race_serial_random = spec_race_serial == Knob::Random;
    pc.pass_ahead = knob_or(pass_ahead, node_defaults::kPassAhead) == Knob::On;
    pc.pass_ahead_random = pass_ahead == Knob::Random;
    pc.walker_never = walker_never == Knob::On;  // default off
    pc.walker_never_random = walker_never == Knob::Random;
    pc.respec_job_gas_used = respec_job_gas_used;
    pc.respec_job_gas_random = respec_job_gas_random;
    pc.shared_node_cache_bytes = node_cache_mb << 20;
    pc.record_bal = record_bal;
    pc.flat_cache_bytes = flat_cache_mb << 20;
    pc.cache_write_through = cache_write_through;
    pc.pool_fill_keep = pool_fill_keep;
    pc.cache_targeted_unwind = cache_targeted_unwind;
    pc.cache_policy = cache_policy == "s3fifo" ? zilkworm::host::CachePolicy::kS3Fifo
                                          : zilkworm::host::CachePolicy::kClock;
    pc.cache_owner_cap_pct = cache_owner_cap_pct;
    pc.exec_start_cap_ms = exec_start_cap_ms;
    if (exec_start_cap) pc.exec_start_cap = *exec_start_cap;
    if (pc.exec_start_cap == CapMode::kAdapt || pc.exec_start_cap == CapMode::kAdaptAb) {
        // The learner's table sits beside the --cache-persist files; without that dir it lives in the process only.
        if (!cache_persist.empty()) {
            pc.exec_cap_table = (std::filesystem::path{cache_persist} / "cap-adapt.bin").string();
        } else {
            warn("--exec-start-cap adapt/adapt-ab: no --cache-persist dir, the learner's table is not saved");
        }
    }
    if (pc.exec_start_cap == CapMode::kRandom || pc.exec_start_cap == CapMode::kAdapt) {
        // random/adapt draw the cap themselves; no fixed cap (the race's default included)
    } else if (exec_start_cap_us_given) {
        pc.exec_start_cap_us = exec_start_cap_us;
    } else if (spec_race && exec_start_cap_ms == 0 && exec_start_cap_us_choices.empty()) {
        pc.exec_start_cap_us = node_defaults::kExecStartCapUs;  // the race's cap; an explicit ms/choices cap wins
    }
    pc.exec_start_cap_us_choices = exec_start_cap_us_choices;
    pc.io_width_choices = io_width_choices;
    pc.reuse_mode = reuse_mode;
    pc.spec_race = spec_race;
    pc.spec_race_wait_us = spec_race_wait_us;
    pc.spec_race_budget_us = 3 * spec_race_wait_us;  // thrice the limit, as the defaults are
    pc.spec_race_reexec_max_gas = spec_race ? spec_race_reexec_max_gas : 0;
    pc.front_overlap = front_overlap;
    pc.reuse_per_field = reuse_per_field;
    pc.engine_cpu = engine_cpu;
    pc.pool_prewarm_threads = pool_prewarm_threads;
    pc.pool_prewarm_budget = pool_prewarm_budget;
    pc.pool_warm_dump = pool_warm_dump;
    pc.pool_warm_rank_first = pool_warm_rank_first;
    pc.pool_warm_sender_cap = pool_warm_sender_cap;
    pc.pool_warm_gas_mult = pool_warm_gas_mult;
    pc.pool_warm_max_age = pool_warm_max_age;
    pc.mem_pressure_adapt = mem_pressure_adapt;
    pc.async_commit = !sync_commit;
    pc.coalesce_meter = coalesce_meter;
    pc.sender_batch_hash = sender_batch_hash;
    pc.reap_teardown = !no_reaper;
    pc.serial_meter = serial_meter;
    pc.read_meter = read_meter;
    pc.log_detail = log_detail;
    pc.fa_episode_us = fa_episode_us;
    pc.p4_double_read = p4_double_read;
    pc.p4_certain = p4_certain;
    pc.p4_certain_random = p4_certain_random;
    pc.spec_scout = spec_scout;
    pc.spec_scout_miss_budget = scout_miss_budget;
    pc.spec_scout_miss_budget_random = scout_miss_budget_random;
    pc.code_readahead = code_readahead;
    pc.code_readahead_random = code_readahead_random;
    pc.overcap_chains = overcap_chains;
    pc.overcap_chains_random = overcap_chains_random;
    pc.extent_prefault = dbo.extent_prefault;
    pc.extent_prefault_random = extent_prefault_random;
    pc.chain_warm = chain_warm;
    pc.chain_warm_random = chain_warm_random;
    pc.nocap_ahead = nocap_ahead;
    pc.nocap_ahead_random = nocap_ahead_random;
    pc.nocap_ahead_threads = static_cast<unsigned>(nocap_ahead_threads);
    pc.nocap_ahead_min_gas = nocap_ahead_min_gas;
    pc.precompile_cache = precompile_cache;
    pc.precompile_cache_random = precompile_cache_random;
    pc.precompile_cache_min_gas = precompile_cache_min_gas;
    pc.nocap_ahead_wide_at = static_cast<uint32_t>(nocap_ahead_wide_at);
    pc.nocap_ahead_adapt = nocap_ahead_adapt;
    pc.nocap_ahead_adapt_random = nocap_ahead_adapt_random;
    pc.chain_warm_min_gas = chain_warm_min_gas;
    pc.chain_warm_chain_gas = chain_warm_chain_gas;
    pc.pool_senders = pool_senders;
    pc.pool_senders_random = pool_senders_random;
    pc.warm_reads_late = warm_reads_late;
    pc.warm_reads_random = warm_reads_random;
    pc.absent_filter = absent_filter;
    pc.absent_build_pressure = absent_build_pressure;
    pc.warm_record = warm_record;
    pc.warm_record_bytes = static_cast<uint64_t>(warm_record_gib * static_cast<double>(1ull << 30));
    pc.warm_record_threads = warm_record_threads;
    pc.warm_record_halflife = warm_record_halflife;
    pc.warm_record_snapshot_s = warm_record_snapshot_s;
    pc.warm_record_ahead_max = warm_record_ahead_max;
    pc.warm_snap_io = warm_snap_io;
    pc.warm_refill = warm_refill;
    pc.warm_refill_threads = warm_refill_threads;
    pc.warm_refill_slot_window = warm_refill_slot_window;
    pc.warm_refill_paths = warm_refill_paths ? kWarmRefillPaths : 0;
    pc.fill_warm = fill_warm;
    pc.fill_warm_free_bytes = static_cast<uint64_t>(fill_warm_free_gib * static_cast<double>(1ull << 30));
    pc.fill_warm_mibps = fill_warm_mibps;
    pc.fill_warm_psi = fill_warm_psi;
    pc.fill_warm_max_bytes = static_cast<uint64_t>(fill_warm_max_gib * static_cast<double>(1ull << 30));
    pc.parallel_account_fold = parallel_account_fold;
    pc.acct_fold_deletes = acct_fold_deletes;
    pc.witness_defer = witness_defer;
    pc.root_writes_only = root_writes_only;
    pc.early_storage_fold = early_storage_fold;
    pc.early_fold_threads = early_fold_threads;
    pc.fold_parts = fold_parts;
    pc.fold_parts_random = fold_parts_random;
    pc.fold_warm = fold_warm;
    pc.fold_warm_random = fold_warm_random;
    pc.warm_yield = warm_yield;
    pc.warm_yield_random = warm_yield_random;
    pc.warm_join_meter = warm_join_meter;
    pc.warm_stream = warm_stream;
    pc.warm_stream_random = warm_stream_random;
    pc.catchup_commit_batch = catchup_commit_batch;
    // The auto shape is the node's own choice: the bare line's default, an
    // 'auto' on the batch flag, or 'auto' on the mem-gb flag alone (which
    // turns batching on at the auto cap). An explicit number keeps the flag's
    // own shape -- batches of N in the background, the flush overlapping the
    // next blocks -- and holds no block-cap promise at the block starts.
    pc.catchup_commit_batch_auto = cc.batch_auto;  // resolve_catchup_commit's shape, pinned by [automem]
    pc.catchup_commit_mem_bytes = catchup_commit_mem_gb << 30;
    pc.catchup_commit_mem_auto = catchup_commit_mem_auto;
    if (print_effective_config) {  // the resolved feature settings, for diffing two command lines; exits before any open
        const auto pr = [](const char* k, auto v) { std::printf("%s=%llu\n", k, static_cast<unsigned long long>(v)); };
        const auto prg = [](const char* k, double v) { std::printf("%s=%.6g\n", k, v); };
        const auto u = [](auto e) { return static_cast<uint64_t>(e); };
        pr("absent_filter", u(pc.absent_filter));
        pr("acct_fold_deletes", pc.acct_fold_deletes);
        pr("async_commit", pc.async_commit);
        pr("cache_targeted_unwind", pc.cache_targeted_unwind);
        pr("catchup_commit_batch", pc.catchup_commit_batch);
        pr("catchup_commit_batch_auto", pc.catchup_commit_batch_auto);
        pr("catchup_commit_mem_auto", pc.catchup_commit_mem_auto);
        pr("catchup_commit_mem_bytes", pc.catchup_commit_mem_bytes);
        pr("chain_warm", pc.chain_warm + 2 * pc.chain_warm_random);
        pr("nocap_ahead", pc.nocap_ahead + 2 * pc.nocap_ahead_random);
        pr("precompile_cache", pc.precompile_cache + 2 * pc.precompile_cache_random);
        pr("precompile_cache_min_gas", pc.precompile_cache_min_gas);
        pr("nocap_ahead_adapt", pc.nocap_ahead_adapt + 2 * pc.nocap_ahead_adapt_random);
        pr("nocap_ahead_wide_at", pc.nocap_ahead_wide_at);
        pr("pool_senders", pc.pool_senders + 2 * pc.pool_senders_random);
        pr("coalesce_meter", pc.coalesce_meter);
        pr("never_meter", pc.never_meter);
        pr("serial_meter", pc.serial_meter);
        pr("read_meter", pc.read_meter);
        pr("p4_double_read", pc.p4_double_read);
        pr("code_readahead", pc.code_readahead + 2 * pc.code_readahead_random);
        pr("early_storage_fold", pc.early_storage_fold);
        pr("emit_witness", pc.emit_witness);
        pr("exec_start_cap_ms", pc.exec_start_cap_ms);
        pr("exec_start_cap", static_cast<uint8_t>(pc.exec_start_cap));  // 0 fixed, 1 random, 2 adapt, 3 adapt-ab
        pr("exec_start_cap_us", pc.exec_start_cap_us ? 1 + uint64_t{*pc.exec_start_cap_us} : 0);  // 0 = unset
        pr("exec_start_cap_us_choices", pc.exec_start_cap_us_choices.size());
        pr("io_width_choices", pc.io_width_choices.size());
        pr("extent_prefault", u(pc.extent_prefault) + 8 * u(pc.extent_prefault_random));
        pr("fed_defer", pc.fed_defer + 2 * pc.fed_defer_random);
        pr("fixed_off_path", pc.fixed_off_path + 2 * pc.fixed_off_path_random);
        pr("flat_cache_bytes", pc.flat_cache_bytes);
        pr("fold_parts", pc.fold_parts + 2 * pc.fold_parts_random);
        pr("fold_warm", pc.fold_warm + 2 * pc.fold_warm_random);
        pr("front_overlap", pc.front_overlap);
        pr("map3_async", pc.map3_async + 2 * pc.map3_async_random);
        pr("mdbx_lifo", mdbx_lifo);
        pr("mdbx_sync_every", mdbx_sync_every);
        pr("note_after_reply", pc.note_after_reply + 2 * pc.note_after_reply_random);
        pr("overcap_chains", pc.overcap_chains + 2 * pc.overcap_chains_random);
        pr("p4_certain", pc.p4_certain + 2 * pc.p4_certain_random);
        pr("parallel_account_fold", pc.parallel_account_fold);
        pr("parallel_folds", parallel_folds);
        pr("payload_sax", payload_sax);
        pr("payload_scan", payload_scan + 2 * payload_scan_random);
        pr("prewake", u(prewake));
        pr("engine_pin_first_byte", static_cast<unsigned>(engine_pin_first_byte));
        pr("pool_fill_keep", pc.pool_fill_keep);
        pr("pool_prewarm_threads", pc.pool_prewarm_threads);
        pr("pool_warm_dump", pc.pool_warm_dump);
        pr("pool_warm_max_age", pc.pool_warm_max_age);
        pr("prefetch_skip_warmed", pc.prefetch_skip_warmed);
        pr("prefetch_threads", pc.prefetch_threads);
        pr("prewarm_threads", pc.prewarm_threads);
        pr("read_memo", pc.read_memo + 2 * pc.read_memo_random);
        pr("rebase_acct", pc.rebase_acct + 2 * pc.rebase_acct_random);
        pr("loop_code_ref", pc.loop_code_ref + 2 * pc.loop_code_ref_random);
        pr("respec", pc.respec);
        pr("respec_job_gas_used", pc.respec_job_gas_used + 2 * pc.respec_job_gas_random);
        pr("respec_late_sweep", pc.respec_late_sweep + 2 * pc.respec_late_sweep_random);
        pr("respec_plan_begin_early", pc.respec_plan_begin_early + 2 * pc.respec_plan_begin_early_random);
        pr("sweep_in_wait", pc.sweep_in_wait + 2 * pc.sweep_in_wait_random);
        pr("sweep_meter", pc.sweep_meter);
        pr("respec_rounds", pc.respec_rounds);
        pr("respec_threads", pc.respec_threads);
        pr("respec_wait_limit_us", pc.respec_wait_limit_us);
        pr("reuse_mode", pc.reuse_mode);
        pr("reuse_per_field", pc.reuse_per_field);
        pr("root_writes_only", pc.root_writes_only);
        pr("shared_code_cache", shared_code_cache);
        pr("shared_node_cache_bytes", pc.shared_node_cache_bytes);
        pr("spec_race", pc.spec_race);
        pr("spec_race_reexec_max_gas", pc.spec_race_reexec_max_gas);
        pr("spec_race_serial", pc.spec_race_serial + 2 * pc.spec_race_serial_random);
        pr("pass_ahead", pc.pass_ahead + 2 * pc.pass_ahead_random);
        pr("walker_never", pc.walker_never + 2 * pc.walker_never_random);
        pr("spec_scout", u(pc.spec_scout));
        pr("spec_scout_miss_budget", pc.spec_scout_miss_budget);
        pr("warm_reads", pc.warm_reads_late + 2 * pc.warm_reads_random);
        pr("warm_stream", pc.warm_stream + 2 * pc.warm_stream_random);
        pr("warm_width", pc.warm_width);
        pr("warm_snap_io", static_cast<unsigned>(pc.warm_snap_io));
        pr("warm_refill", pc.warm_refill);
        pr("warm_refill_threads", pc.warm_refill_threads);
        pr("warm_refill_slot_window", pc.warm_refill_slot_window);
        pr("warm_refill_paths", pc.warm_refill_paths);
        pr("fill_warm", pc.fill_warm);
        pr("fill_warm_free_bytes", pc.fill_warm_free_bytes);
        pr("fill_warm_max_bytes", pc.fill_warm_max_bytes);
        prg("fill_warm_mibps", pc.fill_warm_mibps);
        prg("fill_warm_psi", pc.fill_warm_psi);
        pr("cache_policy", static_cast<unsigned>(pc.cache_policy));
        pr("warm_yield", pc.warm_yield + 2 * pc.warm_yield_random);
        pr("warm_join_meter", pc.warm_join_meter);
        pr("witness_defer", pc.witness_defer);
        pr("write_hash_nodes", dbo.write_hash_nodes);
        pr("verify_stub_reads", dbo.verify_stub_reads);
        std::printf("warm_record=%s\n", pc.warm_record.c_str());
        return 0;
    }
    auto secret = jwt_secret_from_file(jwt_path);
    if (!secret) {
        std::fprintf(stderr, "cannot read a 32-byte hex secret from %s\n", jwt_path.c_str());
        return 1;
    }

    if (retention != 0) dbo.retention = retention;
    if (const char* bad = HostDb::unsupported_option(dbo.schema, dbo)) {
        std::fprintf(stderr, "%s: not supported by a schema %u store\n", bad, static_cast<unsigned>(dbo.schema));
        return 2;
    }
    dbo.mdbx_writemap = mdbx_writemap;
    dbo.mdbx_nordahead = mdbx_nordahead;
    // No-commit mode opens the store's side channels read-only as well: the
    // extent region's close checkpoint (a write) is skipped with it, and
    // HostDb::begin_write refuses under it. The mode is a store nothing
    // touches; the guard is what proves it.
    dbo.never_commit = catchup_commit_batch == 0;
    // A range apply dirties millions of pages in one transaction; past mdbx's
    // default limit (65,536) they spill to disk one at a time. 16 GB of 4 KB
    // pages covers a 2048-block mainnet range in memory.
    if (!catchup_erigon.empty()) dbo.dirty_pages_limit = 4u << 20;
    // A batched catch-up's flush carries up to a chunk (64 blocks) of write
    // sets in one transaction, several MB per block: the same room a range
    // apply asks for, so its dirty pages stay in memory until the commit.
    if (catchup_commit_batch >= 2) dbo.dirty_pages_limit = 4u << 20;
    dbo.rp_augment_limit = mdbx_augment_limit;
    dbo.lifo_reclaim = mdbx_lifo;
    dbo.sync_every = mdbx_sync_every;
#ifdef ZILK_BN254_MCL
    if (!silkworm::bn254_mcl::init()) {
        std::fprintf(stderr, "z6m_node: the BN254 backend (herumi/mcl) failed to initialize; refusing to start\n");
        return 1;
    }
    std::fprintf(stderr, "z6m_node: BN254 ecMul/ecPairing on herumi/mcl (%s)\n", silkworm::bn254_mcl::fp_path());
#endif
#ifdef ZILK_SECP256K1_LIBSECP
    if (!silkworm::crypto::libsecp256k1_known_answers()) {
        std::fprintf(stderr, "z6m_node: the secp256k1 backend (libsecp256k1) failed its known answers; refusing to start\n");
        return 1;
    }
    std::fprintf(stderr, "z6m_node: secp256k1 recovery on libsecp256k1\n");
#endif
#ifdef ZILK_MODEXP_X86
    {
        namespace x86 = evmone::crypto::x86;
        if (modexp_kernel != "auto")
            x86::set_kernel(modexp_kernel == "portable" ? x86::Kernel::portable
                            : modexp_kernel == "adx"    ? x86::Kernel::adx
                                                        : x86::Kernel::ifma);
        const char* k = silkworm::modexp_native::init();
        if (k == nullptr) {
            std::fprintf(stderr, "z6m_node: MODEXP failed its known answers; refusing to start\n");
            return 1;
        }
        std::fprintf(stderr, "z6m_node: MODEXP x86 kernel %s (cpu best %s)\n", k,
                     x86::name(x86::detected()));
    }
#endif
#ifdef ZILK_BLAKE2F_FAST
    if (!silkworm::blake2f_simd::init()) {
        std::fprintf(stderr, "z6m_node: the BLAKE2F backend failed to initialize; refusing to start\n");
        return 1;
    }
    std::fprintf(stderr, "z6m_node: BLAKE2F on %s\n", silkworm::blake2f_simd::path());
#endif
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

    pc.chain = *cfg;
    // Armed before the pipeline exists so no block runs untraced.
    if (!db_trace_dir.empty()) {
        uint8_t db_schema = 0, db_extent_k = 0;
        if (auto rt = (*db)->begin_read(); rt) {
            const auto m = (*db)->get_meta(*rt);
            db_schema = static_cast<uint8_t>(m.schema_version);
            db_extent_k = m.extent_k;
        }
        std::string argv_j;
        for (int i = 1; i < argc; ++i) {
            if (i > 1) argv_j += " ";
            argv_j += argv[i];
        }
        // Page size = bytes/pages of any non-empty table.
        uint32_t db_page_bytes = 0;
        if (auto rt = (*db)->begin_read(); rt) {
            for (const auto& [name, ts] : (*db)->table_stats(*rt)) {
                if (ts.pages != 0) {
                    db_page_bytes = static_cast<uint32_t>(ts.bytes / ts.pages);
                    break;
                }
            }
        }
        std::string info = "{\"argv\":\"" + dbtrace::json_escape(argv_j) + "\",\"store\":\"" +
                           dbtrace::json_escape(db_path) + "\",\"level\":\"" + db_trace_level + "\",\"faults\":" +
                           (db_trace_faults ? "1" : "0");
        info += "," + dbtrace::host_context_json({db_path, dbo.extent_dir.string()}, db_page_bytes);
        info += ",\"not_traced\":[\"NodeCursor scans\",\"for_each_* scans\",\"hash-keyed nodes\",\"raw mdbx outside host_db.cpp\"]}";
        if (!dbtrace::start(db_trace_dir, info, db_trace_level == "full", db_trace_faults, chain_id, db_schema,
                            db_extent_k)) {
            std::fprintf(stderr, "--db-trace: cannot start the trace in %s\n", db_trace_dir.c_str());
            return 2;
        }
    }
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
    std::optional<BlockPipeline> pipe{std::in_place, **db, pc};
    if (!pc.exec_cap_table.empty()) {
        std::string why;
        if (pipe->load_cap_adapt(pc.exec_cap_table, why)) {
            std::printf("cap-adapt: table loaded from %s\n", pc.exec_cap_table.c_str());
        } else if (!why.empty()) {
            std::printf("cap-adapt: starting fresh (%s)\n", why.c_str());
        }
        std::fflush(stdout);
    }
    pipe->refresh_head();
    const auto head = pipe->head();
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
    bool node_dump_loaded = false;
    if (!cache_persist.empty()) {
        const auto r = pipe->load_shared_nodes(cache_persist);
        node_dump_loaded = r.ok;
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
    // The flat rows ride the same rule: one file per head, loaded only at it.
    bool flat_dump_loaded = false;
    if (!flat_cache_persist.empty()) {
        const auto r = pipe->load_flat_cache(flat_cache_persist);
        flat_dump_loaded = r.ok;
        if (r.ok) {
            std::printf("flat-cache: loaded %llu of %llu entries (%.1f MB) in %u ms from %s"
                        " (its dump took %u ms)\n",
                        static_cast<unsigned long long>(r.entries),
                        static_cast<unsigned long long>(r.entries_seen),
                        static_cast<double>(r.bytes) / (1024.0 * 1024.0), r.ms,
                        flat_cache_persist.c_str(), r.dump_ms);
        } else {
            std::printf("flat-cache: %s; starting cold\n", r.why.c_str());
        }
        std::fflush(stdout);
    }
    // The refill reads what the dump did not bring: after the load, so skip-if-held sees it.
    if (warm_refill) pipe->start_warm_refill(flat_cache_persist, flat_dump_loaded, cache_persist, node_dump_loaded);

    EngineApi engine{*pipe, **db, **cfg};
    if (txpool) {
        engine.set_txpool(&*txpool);
        pipe->set_txpool(&*txpool);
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

    // statelessInputBytes reads the pipeline's witness store (as the diff port does; memory only in no-commit).
    // Null when witnesses are off or kept in the database (--keep-witness 0).
    engine.set_witness_store(pipe->witness_store());
    engine.set_payload_sax(payload_sax);  // --payload-sax (default off)
    engine.set_payload_scan_random(payload_scan_random);
    engine.set_payload_scan(payload_scan);  // --payload-scan

    ServerConfig sc{};
    sc.host = addr;
    sc.port = port;
    sc.workers = workers;
    sc.jwt_secret = *secret;
    // --engine-pin-first-byte: the server pins each request's worker to the engine's CPU under the body's
    // receive; nothing to do without --engine-cpu.
    sc.pin_first_byte = engine_pin_first_byte;
    sc.pin_engine_cpu = engine_cpu;
    if (engine_pin_first_byte != Knob::Off) {
        if (engine_cpu < 0) {
            std::fprintf(stderr, "--engine-pin-first-byte needs --engine-cpu: nothing to pin to\n");
        } else {
            std::printf("engine pin at the first byte (%s, cpu %d)\n",
                        engine_pin_first_byte == Knob::Random ? "random" : "on", engine_cpu);
        }
    }
    // --prewake: the server wakes the pipeline's threads at a newPayload request's first bytes.
    if (auto* pw = pipe->prewake()) {
        sc.on_new_payload_start = [pw] { pw->request_start(); };
        std::printf("prewake on (engine cpu %d)\n", pipe->config().engine_cpu);
    }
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
        diff_api->set_witness_source([&pipe](uint64_t n) { return pipe->witness(n); });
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
            co.batch_commit = catchup_commit_batch != 1;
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
            // The loop is parked: there is no block to execute right now. Land what the batched
            // catch-up still holds (ClCatchup::run does the same for --catchup-cl). Nothing else
            // will: the flush thread wakes on the append trigger or the byte bound, and both need
            // another block, so a batch under the cap would stay pending while we wait -- and
            // since the request handlers stopped landing it for the asking, a forkchoiceUpdated or
            // side payload naming a block inside it is answered SYNCING forever (catchup_batch.hpp).
            // The landing ARMS the drain on the batch's own thread and reaps a flush that had
            // already failed; it does not wait. Waiting (EngineApi::flush_batch, what this
            // replaces) took EngineApi::mu_ for every chunk commit of the backlog -- minutes on a
            // 1024-block batch -- behind every newPayload and forkchoiceUpdated the CL sends while
            // this loop sleeps its 2-5 s. In this mode the loop is also the only thing that follows
            // a reorg the CL asks for (no ClCatchup runs here), so it must not be the thing that
            // locks the engine out.
            auto land_pending = [&engine] {
                if (auto e = engine.arm_batch_landing()) {
                    std::fprintf(stderr, "catchup: the pending batch would not land (%s); re-executing it\n",
                                 to_string(*e));
                    std::fflush(stderr);
                }
            };
            while (g_stop == 0) {
                auto peer = el.block_number();
                if (!peer) {
                    land_pending();
                    std::this_thread::sleep_for(std::chrono::seconds(5));
                    continue;
                }
                auto h = engine.head_locked();
                if (h.number + 1 > *peer) {
                    land_pending();  // we are at the peer's tip: nothing more to execute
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
                        land_pending();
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
                        land_pending();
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
                    land_pending();  // the peer has no such block yet: parked, not behind
                    std::this_thread::sleep_for(std::chrono::seconds(2));
                    continue;
                }
                silkworm::Block blk;
                silkworm::ByteView v{raw->data(), raw->size()};
                if (!silkworm::rlp::decode(v, blk, silkworm::rlp::Leftover::kProhibit)) {
                    std::fprintf(stderr, "catchup: block %llu did not decode\n",
                                 static_cast<unsigned long long>(next_n));
                    land_pending();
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
                    std::fflush(stderr);
                    land_pending();  // waiting for the CL, which may name a block inside the batch
                    std::this_thread::sleep_for(std::chrono::seconds(5));
                    continue;
                }
                const uint64_t gas_used = blk.header.gas_used;
                auto out = engine.execute_locked(std::move(blk), catchup_commit_batch != 1);
                if (out.status != BlockPipeline::Outcome::Status::kValid) {
                    // Also a wait rather than an exit: an invalid block here may
                    // be one the CL is about to reorg away from, and a thread
                    // that has returned cannot follow it when that happens.
                    std::fprintf(stderr, "catchup: block %llu not valid (%s%s)\n",
                                 static_cast<unsigned long long>(next_n),
                                 out.validation_error.c_str(),
                                 out.status == BlockPipeline::Outcome::Status::kInternalError
                                     ? to_string(out.internal) : "");
                    land_pending();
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
                    // The pipeline's stretches, in ms (us/1000); the previous
                    // commit as the sum of its six phases, which cover it end to end.
                    const auto commit_ms =
                        (out.us.commit_begin_write + out.us.commit_block + out.us.commit_txn +
                         out.us.commit_shared + out.us.commit_flat + out.us.commit_after) /
                        1000;
                    std::printf("catchup %llu / %llu  path=%llu stale=%llu fallback=%llu"
                                "  ms: anc=%u snd=%u pre=%u exec=%u pf=%u root=%u wit=%u "
                                "prev_commit=%u  db: acct=%zu/%ums slot=%zu/%ums code=%zu/%ums "
                                "gas=%llu\n",
                                static_cast<unsigned long long>(next_n),
                                static_cast<unsigned long long>(*peer),
                                static_cast<unsigned long long>(path_hits),
                                static_cast<unsigned long long>(stale),
                                static_cast<unsigned long long>(fallbacks),
                                out.us.ancestors / 1000, out.us.senders / 1000, out.us.prewarm / 1000,
                                out.us.exec / 1000, out.us.prefetch / 1000, out.us.root / 1000,
                                out.us.witness / 1000, commit_ms,
                                out.db_accounts, out.us.db_account / 1000, out.db_slots, out.us.db_slot / 1000,
                                out.db_codes, out.us.db_code / 1000,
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
            const auto h = pipe->head();
            // Node reads belong on the steady-state line, not only on the
            // catch-up one. A node driven by its consensus client never prints
            // the catch-up line at all, and that is exactly the configuration
            // this number has to be watched in (unit 17 §17.12).
            const auto nr = engine.node_reads();
            if (txpool) {
                const auto ps = txpool->stats();
                const auto pp = pipe->pool_prewarm_stats();
                std::printf("txpool pending=%zu blobs=%zu accepted=%llu rejected=%llu included=%llu stale=%llu expired=%llu  "
                            "prewarm rounds=%llu txs=%llu positions=%llu ms=%llu interrupted=%llu  "
                            "warm_skip fit=%llu fee=%llu",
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
                if (pool_warm_max_age != 0) {  // the counter only moves with the cap on
                    std::printf(" age=%llu", static_cast<unsigned long long>(ps.warm_skip_age));
                }
                std::printf("\n");
            }
            std::printf("head %llu  valid=%llu invalid=%llu syncing=%llu accepted=%llu reorg=%llu "
                        "auth_fail=%llu pin_late=%llu  reads: %llu by position, %llu stale, %llu by hash\n",
                        static_cast<unsigned long long>(h.number),
                        static_cast<unsigned long long>(v),
                        static_cast<unsigned long long>(engine.payloads_invalid()),
                        static_cast<unsigned long long>(engine.payloads_syncing()),
                        static_cast<unsigned long long>(engine.payloads_accepted()),
                        static_cast<unsigned long long>(engine.shallow_reorgs()),
                        static_cast<unsigned long long>(server.auth_failures()),
                        static_cast<unsigned long long>(server.pin_late()),
                        static_cast<unsigned long long>(nr.path_hits),
                        static_cast<unsigned long long>(nr.path_bad),
                        static_cast<unsigned long long>(nr.hash_fallbacks));
            if (diff_saver) {
                const auto ds = diff_saver->stats();
                char buf[128];
                std::snprintf(buf, sizeof buf, "diff-saver written=%llu skipped=%llu failed=%llu",
                              static_cast<unsigned long long>(ds.written), static_cast<unsigned long long>(ds.skipped),
                              static_cast<unsigned long long>(ds.failed));
                if (ds.failed != 0) {
                    std::printf("%s\n", buf);  // a failure is the operator's
                } else if (sys_debug_wanted()) {
                    sys_debugln(buf);  // a count is a meter: stdout at debug, else the --debug-log file
                }
            }
            if (sys_debug_wanted()) sys_debugln(stub_stats_line(**db));
            std::fflush(stdout);
        }
    }
    server.stop();
    // The diff port touches db/pipe (pushes, witnesses, the pinned reader):
    // stop it before their close, on every clean stop.
    if (diff_server) diff_server->stop();
    diff_api.reset();
    if (txpool && catchup_commit_batch != 0) {
        // No-commit mode writes nothing anywhere: the pool file records
        // transactions whose execution never landed.
        const auto pool_file = std::filesystem::path{db_path}.parent_path() / "txpool.dat";
        if (txpool->save(pool_file)) {
            std::printf("txpool: %zu transactions saved\n", txpool->stats().pending);
        }
    }
    if (catcher.joinable()) catcher.join();
    if (cl_catcher.joinable()) cl_catcher.join();
    const auto t_stop = std::chrono::steady_clock::now();
    long long drain_ms = 0;
    unsigned long long chunk_ms = 0;
    unsigned dumps_ms = 0;
    if (catchup_commit_batch != 0) {
        // A clean stop lands the batch. The catchers are joined (the catch-up
        // loop is over), the engine has stopped serving, and what the catch-up
        // executed but the flush has not landed yet belongs in the database:
        // the drop-what-is-pending contract is for a crash or a kill, not for
        // the SIGTERM an operator (or docker stop) sent. The cache dumps'
        // sync() used to be the only flush on this path, and only when
        // --cache-persist was set -- a bare clean stop left every landed-but-
        // unlanded block on the table. The drain is bounded: the flush stops
        // after the chunk in flight, the rest is abandoned and the next start
        // replays it from the head.
        const auto d = pipe->flush_batch_until(t_stop + kStopDrainBound);
        const auto ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t_stop).count();
        std::string why = d.dropped ? "; the next start replays them" : "";
        if (d.err) why = std::string{" ("} + to_string(*d.err) + "; the next start replays them)";
        // The drop's on_reset invalidated the caches: no dump follows, the next start is cold.
        const char* cold = (d.dropped || d.err) ? "; the caches were cleared, the next start is cold" : "";
        std::printf("cl-catchup-commit: stop drain landed %zu blocks in %lld ms (chunk %llu), dropped %zu%s%s\n",
                    d.landed, static_cast<long long>(ms), static_cast<unsigned long long>(d.chunk_ms), d.dropped,
                    why.c_str(), cold);
        std::fflush(stdout);
        drain_ms = ms;
        chunk_ms = d.chunk_ms;
    }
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
    // No-commit mode skips it: the dump deletes other heads' files and would
    // be tagged with a head the database never reached.
    if (!cache_persist.empty() && catchup_commit_batch != 0) {
        const auto r = pipe->dump_shared_nodes(cache_persist);
        dumps_ms += r.ms;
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
    // The flat rows beside them, same rule.
    if (!flat_cache_persist.empty()) {
        const auto r = pipe->dump_flat_cache(flat_cache_persist);
        dumps_ms += r.ms;
        if (r.ok) {
            std::printf("flat-cache: dumped %llu entries (%.1f MB) in %u ms to %s\n",
                        static_cast<unsigned long long>(r.entries),
                        static_cast<double>(r.bytes) / (1024.0 * 1024.0), r.ms,
                        flat_cache_persist.c_str());
        } else {
            std::printf("flat-cache: nothing dumped (%s)\n", r.why.c_str());
        }
        std::fflush(stdout);
    }
    // The cap learner's table, after the engine stopped serving: the next start picks up where this one stopped.
    if (!pc.exec_cap_table.empty()) {
        std::string why;
        if (pipe->save_cap_adapt(pc.exec_cap_table, why)) {
            std::printf("cap-adapt: table saved to %s\n", pc.exec_cap_table.c_str());
        } else {
            std::printf("cap-adapt: table not saved (%s)\n", why.c_str());
        }
        std::fflush(stdout);
    }
    dbtrace::stop();  // --db-trace: flushes the last frame and says how much it wrote
    print_stub_stats(**db);
    std::puts("stopped");
    // The close: the pipeline's threads first (their writes land in the store), then the store's
    // sync + checkpoint. Both unbounded; the line says what a clean stop actually took.
    const auto t_close = std::chrono::steady_clock::now();
    pipe.reset();
    (*db).reset();
    const auto close_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - t_close)
                              .count();
    const auto total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - t_stop)
                              .count();
    std::fprintf(stderr, "stop: drain %lld ms (chunk %llu), dumps %u ms, close %lld ms, total %lld ms\n", drain_ms,
                 chunk_ms, dumps_ms, static_cast<long long>(close_ms), static_cast<long long>(total_ms));
    std::fflush(stderr);
    return 0;
}
