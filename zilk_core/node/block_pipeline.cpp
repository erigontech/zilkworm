// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "block_pipeline.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <magic_enum/magic_enum.hpp>

#ifdef __linux__
#include <sched.h>
#endif

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/crypto/precompile_cache.hpp>

#include <zilk_core/core/execution/defer.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/execution/respec.hpp>
#include <zilk_core/core/execution/task_meter.hpp>  // steady_wall_ns, thread_cpu_ns, ClassMeter (--log-detail §1.7.1)
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/protocol/blockchain.hpp>
#include <zilk_core/core/protocol/param.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/cl_stamps.hpp>  // --engine-pin-first-byte: the server's request pin
#include <zilk_core/node/bundle_assembler.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/index_trie.hpp>
#include <zilk_core/node/np_scan.hpp>
#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/early_fold.hpp>
#include <zilk_core/node/pipeline_util.hpp>  // leave_engine_cpu, the major-fault readers, lower_io_priority
#include <zilk_core/node/db_trace.hpp>
#include <zilk_core/node/pool_fold.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/root_mismatch.hpp>
#include <zilk_core/node/spec_chains.hpp>
#include <zilk_core/node/spec_pass.hpp>
#include <zilk_core/node/warm_queue.hpp>
#include <zilk_core/node/race_cover.hpp>
#include <zilk_core/node/write_set.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

using ::silkworm::cmd::state_transition::RootChecker;
using ::silkworm::cmd::state_transition::Stamp;

namespace {

//! The process-wide samples of one execute(), timing their own calls: the VALID
//! line then shows what the probes cost, so "negligible" is not a claim to take on faith.
class FaultProbe {
  public:
    uint64_t sample() {
        const auto t0 = std::chrono::steady_clock::now();
        const uint64_t n = major_faults(true);
        spent_ += std::chrono::steady_clock::now() - t0;
        return n;
    }
    std::optional<uint64_t> rbytes() {
        const auto t0 = std::chrono::steady_clock::now();
        const auto n = proc_read_bytes();
        spent_ += std::chrono::steady_clock::now() - t0;
        return n;
    }
    static void close_io(Outcome::Io& io, const std::optional<uint64_t>& from, const std::optional<uint64_t>& to) {
        io.ok = from && to;
        io.rbytes = io.ok && *to >= *from ? *to - *from : 0;
    }
    uint32_t spent_us() const noexcept {
        return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(spent_).count());
    }

  private:
    std::chrono::steady_clock::duration spent_{};
};

//! --log-detail's fa window (plan 4 item 7, plan 5 idea 0): the cgroup and store-device readings
//! at execute()'s entry and exit, the worker pools' schedstat at its exit. Nothing with the flag off;
//! a fallback re-run's nested window is not metered, so the block's figures are the outermost
//! execute()'s.
struct FaWindow {
    FaMeter& m;
    Outcome::FaultAttrib& fa;
    std::vector<int> tids;
    const bool on;
    bool metered{false};
    uint32_t episode_us{0};
    FaWindow(FaMeter& m_, Outcome::FaultAttrib& fa_, bool on_, const std::string& dir, const std::string& dev_stat,
             const std::string& store_path, uint32_t episode_us_, std::vector<int> t)
        : m(m_), fa(fa_), tids(std::move(t)), on(on_), episode_us(episode_us_) {
        if (!on) return;
        metered = m.enter();
        if (!metered) return;
        m.open(dir);
        if (!dev_stat.empty()) m.open_dev_stat(dev_stat);  // tests' fake stat file
        else m.open_dev(store_path);                        // the store device, from st_dev
        m.start();
    }
    ~FaWindow() {
        if (!on) return;
        if (metered) {
            const FaDeltas d = m.finish(tids);
            fa.valid = true;
            fa.cgroup = m.open_();  // no cgroup file opened: the cgroup members stay off the line
            fa.dev = m.dev_open_();  // no /sys/dev/block entry: the dev members stay off the line
            fa.rq_us = d.rq_us;
            fa.rios = d.rios;
            fa.rbytes = d.rbytes;
            fa.steal = d.steal;
            fa.scan = d.scan;
            fa.psi_some_us = d.psi_some_us;
            fa.dev_r = d.dev_r;
            fa.dev_r_us = d.dev_r_us;
            fa.dev_w_mib = d.dev_w_mib;
            fa.dev_flush = d.dev_flush;
            fa.dev_ep = d.dev_r_us >= episode_us;
        }
        m.leave();
    }
};

//! What the serial pass's meter reads of the serial state's backend (SerialStats::probe): the reads that reached it,
//! and how long they took. DbHostBackend counts them already, and times each (the "db_*" figures), on the one thread
//! that executes the serial pass; the meter takes the difference between two samples.
silkworm::BackendReads serial_backend_reads(const void* backend) noexcept {
    return static_cast<const DbHostBackend*>(backend)->backend_reads();
}

//! --log-detail chain meter: the plan's graph joined with the re-exec rows. nullopt when the graph is not ok.
std::optional<BlockPipeline::Outcome::ChainPlan> chain_plan_of(const silkworm::RespecRun& run,
                                                               const silkworm::ReuseTable::Stats& rs) noexcept {
    try {
        silkworm::RespecRun::ChainGraph g = run.chain_graph();
        if (!g.ok) return std::nullopt;
        BlockPipeline::Outcome::ChainPlan c;
        c.pred = g.pred;
        c.unpub = g.unpub;
        c.comps = g.comps;
        c.ucomps = g.ucomps;
        std::vector<uint32_t> sz(g.comps + 1, 0);
        for (const uint32_t l : g.comp) ++sz[l];
        for (uint32_t k = 1; k <= g.comps; ++k) {
            c.members += sz[k];
            c.max = std::max(c.max, sz[k]);
        }
        for (const uint32_t l : g.ucomp) c.umembers += l != 0 ? 1u : 0u;
        static_assert(silkworm::ReuseTable::Stats::kRxClasses == 4);
        for (const auto& t : rs.rx_tx) {
            if (t.cls >= 4) continue;
            const auto& f = rs.rx[t.cls];
            const double us = f.gas != 0 ? static_cast<double>(t.gas) * static_cast<double>(f.ns) / 1000.0 / static_cast<double>(f.gas) : 0.0;
            const auto u = static_cast<uint32_t>(us + 0.5);
            const bool in = t.i < g.comp.size() && g.comp[t.i] != 0;
            const bool uin = t.i < g.ucomp.size() && g.ucomp[t.i] != 0;
            ++c.rx_n;
            c.rx_us[t.cls] += u;
            if (in) {
                ++c.in_n;
                c.in_us[t.cls] += u;
            }
            if (uin) {
                ++c.uin_n;
                c.uin_us[t.cls] += u;
            }
        }
        c.comp = std::move(g.comp);
        c.ucomp = std::move(g.ucomp);
        return c;
    } catch (...) {
        return std::nullopt;
    }
}

//! What one lap mark costs on this machine, in nanoseconds: marks in a row on a scratch table, against a probe that copies
//! the counters as the node's does, the least of three runs. The VALID line carries it ("ser_mark_ns"), so that the cost of
//! the meter is read off the line, not taken on faith.
uint32_t measure_mark_ns() noexcept {
    constexpr int kMarks = 2048;
    const silkworm::BackendReads counters{};
    uint64_t best = UINT64_MAX;
    for (int rep = 0; rep < 3; ++rep) {
        silkworm::SerialStats scratch;
        scratch.probe = [](const void* c) noexcept { return *static_cast<const silkworm::BackendReads*>(c); };
        scratch.probe_ctx = &counters;
        silkworm::SerialLap lap{&scratch};
        const auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < kMarks; ++i) lap.mark(silkworm::SerialStats::kWait);
        const auto ns = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t0).count());
        best = std::min<uint64_t>(best, ns / kMarks);
    }
    return static_cast<uint32_t>(std::min<uint64_t>(best, UINT32_MAX));
}

//! The meter's nanoseconds as the VALID line carries them (microseconds, never wrapping), and its counts.
BlockPipeline::Outcome::Micros::Serial serial_figures(const silkworm::SerialStats& st) noexcept {
    using Id = silkworm::SerialStats::Id;
    using Reads = silkworm::BackendReads;
    auto us = [](uint64_t ns) { return static_cast<uint32_t>(std::min<uint64_t>(ns / 1000, UINT32_MAX)); };
    BlockPipeline::Outcome::Micros::Serial f;
    f.block = us(st[Id::kBlock].ns);
    f.loop = us(st[Id::kLoop].ns);
    f.validate = us(st[Id::kValidate].ns);
    f.wait = us(st[Id::kWait].ns);
    f.acc = us(st[Id::kAcc].ns);
    f.slot = us(st[Id::kSlot].ns);
    f.code = us(st[Id::kCode].ns);
    f.rebase = us(st[Id::kRebase].ns);
    f.receipt = us(st[Id::kReceipt].ns);
    f.apply = us(st[Id::kApply].ns);
    f.drop = us(st[Id::kDrop].ns);
    f.reexec = us(st[Id::kReexec].ns);
    f.shadow = us(st[Id::kShadow].ns);
    f.nocap = us(st[Id::kNocap].ns);
    f.validate_db = us(st[Id::kValidate].wait_ns);
    f.acc_db = us(st[Id::kAcc].wait_ns);
    f.slot_db = us(st[Id::kSlot].wait_ns);
    f.code_db = us(st[Id::kCode].wait_ns);
    f.reexec_db = us(st[Id::kReexec].wait_ns);
    f.nocap_db = us(st[Id::kNocap].wait_ns);
    f.acc_keys = st.keys[Reads::kAccount];
    f.acc_first = st[Id::kAcc].first_total();
    f.acc_mdbx = st[Id::kAcc].db_total();
    f.slot_keys = st.keys[Reads::kSlot];
    f.slot_first = st[Id::kSlot].first_total();
    f.slot_mdbx = st[Id::kSlot].db_total();
    f.code_keys = st.keys[Reads::kCode];
    f.code_first = st[Id::kCode].first_total();
    f.code_mdbx = st[Id::kCode].db_total();
    f.validate_first = st[Id::kValidate].first_total();
    f.validate_mdbx = st[Id::kValidate].db_total();
    f.reexec_n = st[Id::kReexec].n;
    f.reexec_first = st[Id::kReexec].first_total();
    f.reexec_mdbx = st[Id::kReexec].db_total();
    f.nocap_n = st[Id::kNocap].n;
    f.nocap_first = st[Id::kNocap].first_total();
    f.nocap_mdbx = st[Id::kNocap].db_total();
    f.nocap_top_n = std::min<uint32_t>(st.nocap_top_n, silkworm::SerialStats::kTopNocap);
    for (uint32_t i = 0; i < f.nocap_top_n; ++i) f.nocap_top[i] = st.nocap_top[i];
    for (unsigned i = 0; i < Id::kLaps; ++i) f.marks += st.phase[i].n;
    return f;
}

//! Z6M_RACE_COVER: one key of a placeholder run's read set, as ColdRead's kind (0 account, 1 slot, 2 code).
struct CoverKey {
    uint8_t kind;
    evmc::address a;
    evmc::bytes32 k;
    bool operator==(const CoverKey& o) const noexcept {
        return kind == o.kind && std::memcmp(&a, &o.a, sizeof a) == 0 && std::memcmp(&k, &o.k, sizeof k) == 0;
    }
};

struct CoverKeyHash {
    size_t operator()(const CoverKey& x) const noexcept {
        uint64_t h = 1469598103934665603ull ^ x.kind;
        for (const uint8_t b : x.a.bytes) h = (h ^ b) * 1099511628211ull;
        for (const uint8_t b : x.k.bytes) h = (h ^ b) * 1099511628211ull;
        return static_cast<size_t>(h);
    }
};

//! Z6M_RACE_COVER: the placeholder run's backend. Every key it touches is recorded; a slot miss is a
//! placeholder (zero), an account or code read is the pre-state's real row -- a zero balance aborts the
//! transaction before its slots (m6-scout's scout), and a code must be there to run at all. Reads go
//! straight to the block's snapshot: no flat cache, no warming, no meter.
class PlaceholderBackend final : public ::zilkworm::HostBackend {
  public:
    PlaceholderBackend(const HostDb& db, const HostDb::Txn& txn, std::vector<::silkworm::ColdRead>& keys) noexcept
        : db_{db}, txn_{txn}, keys_{keys} {}
    bool get_account(const evmc::address& addr, ::zilkworm::Account& out) const noexcept override {
        keys_.push_back({0, addr, {}, 0});
        const auto row = db_.get_account(txn_, addr);
        if (!row) return false;
        out = row->to_pod(addr);
        return true;
    }
    bool get_storage(const evmc::address& addr, const evmc::bytes32& key, evmc::bytes32& out) const noexcept override {
        keys_.push_back({1, addr, key, 0});
        out = evmc::bytes32{};
        return false;
    }
    ByteView get_code(const evmc::bytes32& code_hash,
                               std::shared_ptr<const Bytes>* /*held*/ = nullptr) const noexcept override {
        keys_.push_back({2, {}, code_hash, 0});
        const auto body = db_.get_code(txn_, code_hash);
        return body ? *body : ByteView{};
    }
    std::optional<ByteView> get_node(const evmc::bytes32& hash) const noexcept override {
        return db_.get_node(txn_, hash);
    }
    std::optional<std::pair<evmc::bytes32, ByteView>> get_node_at(const evmc::bytes32& owner,
                                                              std::span<const uint8_t> path) const noexcept override {
        return db_.get_node_at(txn_, owner, path);
    }

  private:
    const HostDb& db_;
    const HostDb::Txn& txn_;
    std::vector<::silkworm::ColdRead>& keys_;
};

//! Z6M_RACE_COVER: the placeholder runs' witness sink -- nothing of them may leave.
struct CoverNullSink final : ::zilkworm::WitnessSink {
    void note_account(const evmc::address&, const ::zilkworm::Account&) noexcept override {}
    void note_absent_account(const evmc::address&) noexcept override {}
    void note_storage(const evmc::address&, const evmc::bytes32&, const evmc::bytes32&) noexcept override {}
    void note_code(const evmc::bytes32&, ByteView) noexcept override {}
    void note_node(const evmc::bytes32&, ByteView) noexcept override {}
};

//! The reaper holds at most this many blocks' worth (queued and being freed together); a block that finds
//! it so busy frees its own on the spot. Two: one being freed while the next block has just been answered.
constexpr size_t kReaperMaxPending = 2;
//! How long after the hand-over it leaves a block alone: the engine is answering VALID then, and the reaper's frees
//! slowed that down when they ran beside it (reaper.hpp). Nothing waits for them.
constexpr std::chrono::microseconds kReaperStartDelay{2000};
//! Its thread's niceness: none (0 leaves the one of the thread that made it). What it frees is nothing the next
//! payload waits for, but it frees into the allocator's arenas (glibc: one per thread, each behind a lock) of the
//! threads that built it -- the engine thread, the pool's workers -- which go on allocating from them, and a holder
//! of one of those locks that the scheduler has put behind a crowd of busy threads blocks whichever of them asks
//! next, until it is scheduled again. Measured on a model of this (a thread freeing 45,000 chunks of the engine
//! thread's arena 2 ms after the hand-over while the engine thread allocates and frees, beside busy threads of the
//! engine's own priority on 4 CPUs; 600 hand-overs a run, two runs): with the reaper 14 nice levels lower the
//! engine thread stalled for more than 30 ms in 3-6 % of the hand-overs with 4 busy threads and with 8 (up to
//! 177 ms; with 16 the reaper hardly ran: 109 ms for its 4 ms of work), and with the reaper 5 levels lower in
//! 1-2 % with 16 (up to 51 ms); with the reaper at their priority, never (longest stall 19 ms; 17 ms without a
//! reaper). Where the cores are idle, as at the tip between blocks, the niceness changes nothing; a catch-up on
//! the live node has 64 pool threads on 16 CPUs. Its CPU time (~4 ms a block) is what the engine thread spent on
//! the same frees before.
constexpr int kReaperNice = 0;

//! --fixed-off-path: the previous block's recorders, swapped out on the engine thread and freed with the block it held.
struct RetiredRecorders final : Reapable {
    WitnessRecorder recorder;
    bal::BlockRecorder bal_recorder;
    CollectingNodeSink sink;
};

//! What one execute() builds that is expensive to free, in one heap object, so that a block answered VALID
//! can hand it to the reaper (reaper.hpp) instead of freeing it before execute() returns: some 30 thousand
//! small allocations on a mainnet block (the node cache's two strings and a node per entry, the state's
//! hash-map nodes, every transaction's capture), 3.8 ms at the median.
//!
//! The members are the locals execute() used to have, in the order it declared them, and each one that
//! refers to another comes after it: the destructor runs them in the opposite order, as the scope did, so
//! nothing is destroyed while something it refers to is gone (`state` is over `empty_blob` and refers to
//! `backend`; `chain` and `rc` refer to `state`; `backend` reads through the snapshot `w`). execute() binds a
//! reference to each, so the rest of the function reads as it did.
struct BlockHeld final : Reapable {
    //! `capture_overlay`: the block executes on the batch's overlay (a batched
    //! catch-up block, or every block in no-commit mode) -- its snapshot takes
    //! the overlay, as do the workers execute() starts for it. Everything else
    //! reads mdbx alone.
    explicit BlockHeld(const HostDb& db, bool capture_overlay)
        : w{capture_overlay ? db.begin_read_overlay() : db.begin_read()} {}

    std::unique_ptr<RetiredRecorders> retired;  //!< refers to nothing; destroyed last
    //! The block's read snapshot. It belongs to the thread that began it, which must end it: an open one
    //! is never handed on (deferrable()).
    Result<HostDb::Txn> w;
    std::optional<DbHostBackend> backend;
    std::vector<uint8_t> empty_blob;  //!< what `state` is over
    std::optional<::zilkworm::DirectState> state;
    std::shared_ptr<const AncestorSet> anc_set;
    // What the speculative workers fill and read, joined before any of this is destroyed (see SpecPass).
    std::vector<prefetch::PathJob> spec_jobs;
    std::optional<SpecChains> spec_chains;     // the block's sender chains, claimed by the workers
    prefetch::NodeCache node_cache;
    // --warm-join-meter: the warm items in hand at the join and the fold/root hits on their post-stop fills.
    std::optional<prefetch::WarmJoinMeter> wjm;
    std::optional<silkworm::ReuseTable> reuse_table;
    // The re-speculation's plan and version map (respec.hpp): its threads read the table, the block and this map, and are
    // joined before any of it is destroyed (SpecPass's destructor). After the table, which it refers to.
    std::optional<silkworm::RespecRun> respec;
    // The speculative workers' trie-path warming (warm_queue.hpp): each holds a set with a node per path, some 3 thousand
    // on a mainnet block. Joined before any of this is destroyed, like the rest.
    std::optional<prefetch::WarmQueue> warm_queue;  // engaged when the warming is shared: the written keys' paths
    // --warm-reads: the read-only keys' paths, on their own queue; with late they wait for the after-reply drain.
    std::optional<prefetch::WarmQueue> warm_late_queue;
    std::optional<silkworm::protocol::Blockchain> chain;
    std::optional<RootChecker> rc;
    // The speculative pass (spec_pass.hpp): the workers, their bookkeeping and the re-speculation's threads.
    // The LAST member, so the first one destroyed: its destructor joins the pass's threads before any member
    // above is -- the order execute()'s LauncherGuard/RespecGuard enforced by declaration (step 16b).
    std::optional<SpecPass> spec_pass;

    //! Whether it may be destroyed on another thread: no read transaction is open.
    bool deferrable() const noexcept { return !w.has_value() || !*w; }
};

//! The owner of execute()'s BlockHeld. It is declared before every local that refers to what it holds, so it
//! goes out of scope after them all, which is where the members of BlockHeld used to be destroyed. If defer()
//! was called (the block is answered VALID) and nothing of the block is still tied to this thread, it hands the
//! objects to the reaper there; otherwise, and when the reaper would not take them, they are destroyed there and
//! then, in the same order as before. The pass's own joining is member order now (its dtor, first of BlockHeld's).
class HeldBlock {
  public:
    //! `reaper` may be null (nothing is deferred). `inlined` is set to 1 when the reaper was there but would
    //! not take the objects, so a slow teardown can be told from a slow reaper. `capture_overlay` hands
    //! the read snapshot the batch's overlay (block_pipeline.cpp execute()).
    HeldBlock(const HostDb& db, Reaper* reaper, uint32_t& inlined, bool capture_overlay)
        : held_{std::make_unique<BlockHeld>(db, capture_overlay)}, reaper_{reaper}, inlined_{inlined} {}
    HeldBlock(const HeldBlock&) = delete;
    HeldBlock& operator=(const HeldBlock&) = delete;
    ~HeldBlock() {
        if (handed_ || !deferred_ || reaper_ == nullptr || !held_ || !held_->deferrable()) return;  // freed below, here
        if (reaper_->submit(std::move(held_)) == Reaper::Took::kFull) inlined_ = 1;
    }

    BlockHeld* operator->() const noexcept { return held_.get(); }
    //! Both joins (SpecPass::settle) before every hand-over: the destructor of what is handed over may
    //! run later, on another thread, beside the next block's engine thread.
    void settle_pass() noexcept {
        if (held_ && held_->spec_pass) held_->spec_pass->settle();
    }
    //! The block was answered VALID and everything it held has been joined: free it on the reaper's thread.
    void defer() noexcept {
        settle_pass();
        deferred_ = true;
    }
    //! --root-writes-only: what the block held is what the after-reply work runs against, so the
    //! commit thread owns it now: this gives the objects up (the destructor does nothing after
    //! it), and the thread hands them to the reaper -- or frees them there -- when it is done.
    //! Should the thread fail to start, its lambda's captures are destroyed and the objects
    //! with them, on the spot: the read transaction was released before the reply, so that
    //! is safe on this thread too.
    std::unique_ptr<BlockHeld> hand_off() noexcept {
        settle_pass();
        handed_ = true;
        return std::move(held_);
    }

  private:
    std::unique_ptr<BlockHeld> held_;
    Reaper* const reaper_;
    uint32_t& inlined_;
    bool deferred_{false};
    bool handed_{false};
};

//! Every thread that begins a read transaction keeps a slot in libmdbx's reader
//! table until it exits (the environment is opened without MDBX_NOTLS). The
//! pool's threads each take one on their first read and keep it for life, and
//! the pool's rounds' readers are alive beside them. When the table is full begin_read() fails in whichever thread
//! comes last: a worker skips its work without a word, and an engine thread
//! answers SYNCING. So thread counts the table cannot hold are cut to ones it
//! can, and the cut is logged, instead of failing block after block.
//! The certain readers' threads (--p4-certain, --spec-scout): 0 when neither is on.
unsigned certain_readers(const BlockPipeline::Config& cfg) noexcept {
    if (cfg.spec_scout != BlockPipeline::Config::Scout::kOff) return std::max(4u, cfg.spec_scout_readers);
    return cfg.p4_certain || cfg.p4_certain_random ? 4u : 0u;
}

void fit_reader_budget(const HostDb& db, BlockPipeline::Config& cfg) {
    unsigned slots = 0;
    if (auto rt = db.begin_read()) {
        if (const MDBX_env* env = mdbx_txn_env(rt->raw())) (void)mdbx_env_get_maxreaders(env, &slots);
    }
    if (slots == 0) slots = db.options().max_readers;  // what was asked for; libmdbx rounds it up
    // Persistent threads that are not ours: the engine and diff API workers (4 and
    // 2 by default), main, the catch-up threads, the pool thread, and a few
    // transient ones (a commit's, a pool round's).
    constexpr unsigned kOthers = 32;
    const unsigned certain = certain_readers(cfg);  // kept for life
    const unsigned room = slots > kOthers + certain ? slots - kOthers - certain : 0;
    const unsigned pool = std::max({cfg.prewarm_threads, cfg.prefetch_threads, 2u});
    // The re-speculation's threads are kept for life too.
    const unsigned asked_respec = respec_enabled(cfg) ? cfg.respec_threads : 0u;
    // The early-fold threads are kept for life.
    const unsigned early = cfg.early_storage_fold ? cfg.early_fold_threads : 0u;
    // --nocap-ahead: a thread that has walked keeps its reader slot for life (the txn ends, the slot stays its own).
    // Its threads take what the others leave; with none left the flag does nothing, and says so once.
    if ((cfg.nocap_ahead || cfg.nocap_ahead_random) && cfg.nocap_ahead_threads > 0) {
        const unsigned used = pool + cfg.pool_prewarm_threads + asked_respec + early;
        const unsigned asked = cfg.nocap_ahead_threads;
        cfg.nocap_ahead_threads = std::min(asked, room > used ? room - used : 0u);
        if (cfg.nocap_ahead_threads == 0) {
            sys_println("{\"nocap_ahead\":{\"threads\":0,\"asked\":" + std::to_string(asked) + ",\"slots\":" +
                        std::to_string(slots) + ",\"why\":\"reader budget\"}}");
        }
    }
    if (pool + cfg.pool_prewarm_threads + asked_respec + early <= room) return;
    const unsigned asked_pool = pool, asked_rounds = cfg.pool_prewarm_threads;
    cfg.pool_prewarm_threads = std::min(cfg.pool_prewarm_threads, room / 4);
    if (asked_respec != 0) cfg.respec_threads = std::min(cfg.respec_threads, room / 8);
    const unsigned using_respec = respec_enabled(cfg) ? cfg.respec_threads : 0u;
    const unsigned pool_room = std::max(room - cfg.pool_prewarm_threads - using_respec - early, 2u);
    cfg.prewarm_threads = std::min(cfg.prewarm_threads, pool_room);
    cfg.prefetch_threads = std::min(cfg.prefetch_threads, pool_room);
    sys_println(std::string{"{\"reader_budget\":{\"slots\":"} + std::to_string(slots) +
                ",\"others\":" + std::to_string(kOthers) + ",\"asked\":{\"pool\":" + std::to_string(asked_pool) +
                ",\"pool_rounds\":" + std::to_string(asked_rounds) +
                ",\"respec\":" + std::to_string(asked_respec) +
                "},\"using\":{\"prewarm\":" + std::to_string(cfg.prewarm_threads) +
                ",\"prefetch\":" + std::to_string(cfg.prefetch_threads) +
                ",\"pool_rounds\":" + std::to_string(cfg.pool_prewarm_threads) +
                ",\"respec\":" + std::to_string(using_respec) + "}}}");
}

}  // namespace


BlockPipeline::BlockPipeline(HostDb& db, Config cfg)
    : db_{db},
      cfg_{std::move(cfg)},
      shared_nodes_{cfg_.shared_node_cache_bytes, cfg_.cache_policy,
                    cfg_.cache_owner_cap_pct * cfg_.shared_node_cache_bytes / 100},
      // The cap is a share of the slot table -- the only flat table it bounds
      // -- not of the whole flat budget, which the slots hold half of: 20
      // would have been a fortieth of the table, twice the help's fifth.
      flat_cache_{cfg_.flat_cache_bytes, cfg_.cache_policy,
                  cfg_.cache_owner_cap_pct * (cfg_.flat_cache_bytes * FlatCache::kSlotPercent / 100) /
                      100} {
    flat_cache_.set_keep_pool_fills(cfg_.pool_fill_keep);
    if (cfg_.read_meter && cfg_.log_detail) {
        // The device inflight meter: its file resolves once here (--read-meter; --log-detail prints it).
        read_meter_.open_meter(std::string{}, db_.path().string());
    }
    // Batch mode reads its ancestors out of the window (the headers of blocks
    // the database does not hold exist only there); with the cache off, the
    // first block of the batch would rebuild the set from the database and
    // find nothing above its head. The mode is refused, not run wrong.
    if (cfg_.catchup_commit_batch != 1 && !cfg_.ancestor_cache) {
        sys_println("*** --catchup-commit-batch needs the ancestor cache; the flag is off, so batching is disabled "
                    "(per-block commits) ***");
        cfg_.catchup_commit_batch = 1;
    }
#ifdef __linux__
    // The mask threads of ours go back to when the engine thread's pin must not
    // be inherited. Read here, before any of them has pinned itself.
    (void)cpus::startup();
#endif
    fit_reader_budget(db_, cfg_);
    if (cfg_.reap_teardown) {
        // At most two blocks' worth waiting at once: a reaper that cannot keep up costs what freeing on the
        // spot always cost, and memory stays bounded. Its thread keeps off the engine's CPU, like the commit's.
        try {
            auto r = std::make_unique<Reaper>(kReaperMaxPending, kReaperNice,
                                              [engine_cpu = cfg_.engine_cpu] { leave_engine_cpu(engine_cpu); },
                                              kReaperStartDelay);
            if (r->live()) reaper_ = std::move(r);
        } catch (...) {
            // No reaper: every block frees what it held on the spot.
        }
    }
    if (cfg_.serial_meter) serial_mark_ns_ = measure_mark_ns();
    const bool no_commit = cfg_.catchup_commit_batch == 0;  // per block, plan_block decides
    if (no_commit) db_.set_never_commit(true);  // before anything can run: the database refuses writes from here on
    if (cfg_.keep_witness > 0 && cfg_.emit_witness) {
        // No-commit: witnesses stay servable from memory; no file is read or written.
        witness_store_ = std::make_unique<WitnessStore>(cfg_.keep_witness, no_commit ? std::filesystem::path{} : cfg_.witness_dir,
                                                        /*incremental=*/true);
        if (!no_commit) {
            // A kill between a commit and the persist leaves witnesses of blocks the database does not hold: cut them to its head.
            uint64_t db_head = 0;
            if (auto rt = db_.begin_read()) db_head = db_.get_meta(*rt).head;
            witness_store_->trim_to(db_head);
        }
    }
    if (cfg_.catchup_commit_batch != 1) {
        // The batched catch-up commit (--catchup-commit-batch; catchup_batch.hpp): the
        // overlay goes over the database, the flush thread lands pending blocks in
        // chunks on its own, and the witness thread persists staged witnesses as they
        // are staged (a deep batch would otherwise outlive the store's memory window).
        CatchupBatch::Deps bd{};
        bd.db = &db_;
        bd.witness_store = witness_store_.get();
        bd.after_commit = cfg_.after_commit;
        // The catch-up's trace lines are plain text: the sink's JSON classifier cannot place them, so route them here.
        bd.log = [](const std::string& line) {
            if (std::string_view{line}.starts_with("cl-catchup-commit trace: ")) {
                sys_debugln(line);
            } else {
                sys_println(line);
            }
        };
        bd.on_landed = [this](uint64_t blocks, uint32_t commit_ms, const CatchupBatch::LandedPhases& phases) {
            // What the per-block commit_now publishes (its last_commit_phases_
            // hand-over, and the stamp the pool's window loop guards on): the
            // flush's chunk takes the same slots, its caches' stay 0 -- in
            // batch mode they are applied per block on the engine thread.
            last_commit_phases_.begin_write.store(phases.begin_write, std::memory_order_relaxed);
            last_commit_phases_.block.store(phases.block, std::memory_order_relaxed);
            last_commit_phases_.txn.store(phases.txn, std::memory_order_relaxed);
            last_commit_phases_.shared.store(0, std::memory_order_relaxed);
            last_commit_phases_.flat.store(0, std::memory_order_relaxed);
            last_commit_phases_.after.store(phases.after, std::memory_order_relaxed);
            last_commit_phases_.syncs.store(phases.syncs, std::memory_order_relaxed);
            last_commit_phases_.sync_us.store(phases.sync_us, std::memory_order_relaxed);
            last_commit_phases_.sync_fails.store(phases.sync_fails, std::memory_order_relaxed);
            last_commit_phases_.majflt.store(phases.majflt, std::memory_order_relaxed);
            last_commit_phases_.bytes.store(phases.bytes, std::memory_order_relaxed);
            last_commit_at_ms_.store(std::chrono::duration_cast<std::chrono::milliseconds>(
                                         std::chrono::steady_clock::now().time_since_epoch()).count());
            {
                std::lock_guard lk{pool_mu_};
                pool_kick_ = true;
            }
            pool_cv_.notify_one();
            (void)blocks;
            (void)commit_ms;  // the phase slots carry it in us (this branch's line has no single ms figure)
        };
        bd.on_append = [this](uint64_t number, const BlockHeader& h) {
            // No-commit mode: the block's write set joined the overlay and
            // nothing will ever land. What the per-block commit does when a
            // block lands, done at the append: the stamp the pool's prewarm
            // window opens on (the per-block commit_now sets it after its
            // commit) and the pool kick -- the timing path stays the
            // committing one's, which is what the mode is measured against.
            // The head's header goes to the pool too: its admission reads the
            // head's gas limit and revision out of the database, which the
            // overlay head is not in.
            last_commit_at_ms_.store(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now().time_since_epoch())
                    .count());
            if (pool_ != nullptr) pool_->note_head(number, h.gas_limit, h.timestamp);
            {
                std::lock_guard lk{pool_mu_};
                pool_kick_ = true;
            }
            pool_cv_.notify_one();
        };
        bd.on_reset = [this] {
            // A flush failed: the database is the truth again, and nothing the
            // caches or the ancestor window hold can follow it.
            shared_nodes_.invalidate();
            flat_cache_.invalidate();
            ancestor_cache_.clear();
            refresh_head();
        };
        if (no_commit) sys_println("*** NO-COMMIT MODE (--catchup-commit-batch 0): nothing is ever "
                                                       "written to the database; every block is lost on exit or kill ***");
        // Auto memory mode: the first derivation seeds the bound; execute()
        // re-derives it at each block start (the same thread, no lock).
        CatchupBatch::Limits limits{cfg_.catchup_commit_batch, cfg_.catchup_commit_mem_bytes,
                                    cfg_.catchup_commit_mem_auto, cfg_.catchup_commit_batch_auto};
        if (cfg_.catchup_commit_mem_auto) {
            limits.max_bytes = mem_budget_.bytes();
            const MemSample s = mem_budget_.sample();
            char buf[160];
            std::snprintf(buf, sizeof buf,
                          "cl-catchup-commit: auto memory bound %.1f GiB (total %.1f GiB, rss(anon) %.1f GiB, "
                          "reserve %.1f GiB)",
                          limits.max_bytes / 1073741824.0, s.total / 1073741824.0, s.rss / 1073741824.0,
                          kAutoMemReserve / 1073741824.0);
            sys_println(buf);
        }
        batch_.start(std::move(bd), limits);
        if (batch_.active()) db_.set_overlay(&batch_);
        overlay_quiet_.store(!batch_.active(), std::memory_order_release);  // a restart begins with a catch-up
    }
    // The speculative workers. The waker is made first; its touch thread skips while executing_.
    if (cfg_.prewake != Prewake::Mode::kOff) {
        prewake_ = std::make_unique<Prewake>(cfg_.prewake, cfg_.engine_cpu, &executing_);
    }
    const unsigned n = std::max({cfg_.prewarm_threads, cfg_.prefetch_threads, 2u});
    pool_threads_ = std::make_unique<ThreadPool>(n, prewake_.get());
    if (cfg_.front_overlap) {
        // The front pass's own workers (front_begin): decode, raw-byte hash and
        // senders of one payload while the engine thread goes on. Its size
        // follows the pool's, whose sender pass it takes over -- the same work
        // wants the same width.
        front_pool_ = std::make_unique<ThreadPool>(n, prewake_.get());
    }
    if (cfg_.read_memo || cfg_.read_memo_random) read_memo_ = std::make_unique<BlockReadMemo>();
    if (const unsigned readers = certain_readers(cfg_); readers != 0) {
        // The readers of a block's certain keys (--p4-certain) and of its scout misses (--spec-scout): their own
        // threads, so the reads run beside execution and never on the engine thread. Four for the certain keys:
        // the speculative workers' reads are the other half of the drive's queue depth (see Config::warm_width).
        certain_ = std::make_unique<CertainPrefetch>(db_, flat_cache_, readers, prewake_.get());
    }
    if (respec_enabled(cfg_)) {
        // The re-speculation's own threads (respec.hpp): the speculative pool runs one batch at a time and its threads are
        // warming trie paths when the serial pass starts.
        const unsigned t = cfg_.respec_threads;
        respec_pool_ = std::make_unique<ThreadPool>(t, prewake_.get());
    }
    if ((cfg_.nocap_ahead || cfg_.nocap_ahead_random) && cfg_.nocap_ahead_threads > 0) {
        nocap_ahead_ = std::make_unique<NocapAhead>(cfg_.nocap_ahead_threads, cfg_.engine_cpu);
    }
    // Made here: threads made by the engine thread inherit its one-CPU pin.
    if (cfg_.early_storage_fold && cfg_.early_fold_threads > 0) early_pool_ = std::make_unique<EarlyFoldPool>(cfg_.early_fold_threads, prewake_.get());
    if (cfg_.absent_filter != AbsenceFilter::Mode::kOff) {
        absent_ = std::make_shared<AbsenceFilter>(cfg_.absent_filter);
        db_.set_absent_filter(absent_);  // reads probe, commit_block/unwind_to insert
        const auto file = db_.absent_filter_path();
        if (!absent_->load_and_replay(db_, file)) {
            // No usable file: build. Inserts are armed from the build's start
            // (begin_build), so a commit during the scan is in the filter; the
            // filter answers "absent" only from the scan's end.
            if (!absent_->begin_build(db_)) {
                sys_println("{\"absent_filter\":\"build_failed\"}");
                absent_.reset();
                db_.set_absent_filter(nullptr);
            } else {
                absent_thread_ = std::thread([this, file] { absent_loop_(file); });
            }
        } else {
            const bool resumed = absent_->state() == AbsenceFilter::State::kBuilding;  // a partial file
            sys_println(std::string{"{\"absent_filter\":\""} + (resumed ? "resumed" : "loaded") + "\",\"height\":" +
                        std::to_string(absent_->saved_height()) + ",\"gib\":" +
                        std::to_string(absent_->gib()) + ",\"pct\":" + std::to_string(absent_->scan_pct()) + "}");
            absent_thread_ = std::thread([this, file] { absent_loop_(file); });
        }
    }
    if (!cfg_.warm_record.empty()) {
        warm_rec_ = std::make_unique<WarmRecorder>(
            db_, WarmRecorder::Config{.dir = cfg_.warm_record, .budget_bytes = cfg_.warm_record_bytes,
                                      .threads = cfg_.warm_record_threads, .halflife_blocks = cfg_.warm_record_halflife,
                                      .snapshot_s = cfg_.warm_record_snapshot_s, .engine_cpu = cfg_.engine_cpu,
                                      .page_rewarm = !cfg_.warm_refill,  // the refill replaces the page rewarm
                                      .track_writes = cfg_.warm_refill,
                                      .record_ahead_max = cfg_.warm_record_ahead_max,
                                      .snap_io = cfg_.warm_snap_io},
            &busy_, &pool_round_);
        const auto l = warm_rec_->start();
        sys_println(std::string{"{\"warmrec\":\"load\",\"ok\":"} + (l.ok ? "true" : "false") +
                    ",\"head\":" + std::to_string(l.head) + ",\"store_head\":" + std::to_string(l.store_head) +
                    ",\"keys\":" + std::to_string(l.keys) + ",\"planned\":" + std::to_string(l.planned) +
                    ",\"planned_mib\":" + std::to_string(l.planned_bytes >> 20) +
                    ",\"budget_mib\":" + std::to_string(l.budget >> 20) + ",\"ms\":" + std::to_string(l.ms) +
                    ",\"why\":\"" + dbtrace::json_escape(l.why) + "\"}");
    }
    if (cfg_.fill_warm) {
        std::vector<evmc::bytes32> recorded;
        if (warm_rec_) recorded = warm_rec_->code_keys();
        std::string cursor;  // beside the warm record; without one there is nothing to resume
        if (!cfg_.warm_record.empty())
            cursor = (std::filesystem::path{cfg_.warm_record} / "fill.cursor").string();
        const size_t n_recorded = recorded.size();
        fill_warm_ = std::make_unique<FillWarm>(
            db_, FillWarm::Config{.free_bytes = cfg_.fill_warm_free_bytes, .mibps = cfg_.fill_warm_mibps,
                                    .psi_max10 = cfg_.fill_warm_psi, .max_bytes = cfg_.fill_warm_max_bytes,
                                    .cursor_path = cursor, .engine_cpu = cfg_.engine_cpu},
            &busy_, &pool_round_, std::move(recorded));
        char mibps[24];
        std::snprintf(mibps, sizeof mibps, "%.2f", cfg_.fill_warm_mibps);
        sys_println(std::string{"{\"fillwarm\":\"start\",\"recorded\":"} + std::to_string(n_recorded) +
                    ",\"free_mib\":" + std::to_string(cfg_.fill_warm_free_bytes >> 20) +
                    ",\"mibps\":" + mibps +
                    ",\"max_mib\":" + std::to_string(cfg_.fill_warm_max_bytes >> 20) +
                    ",\"cursor\":\"" + dbtrace::json_escape(cursor) + "\"}");
    }
}

void BlockPipeline::start_warm_refill(const std::filesystem::path& dump_dir, bool dump_loaded,
                                      const std::filesystem::path& node_dump_dir, bool node_dump_loaded) {
    if (!cfg_.warm_refill || warm_refill_ != nullptr) return;
    if (!flat_cache_.enabled()) {
        sys_println("{\"warmrefill\":\"off\",\"why\":\"flat cache off\"}");
        return;
    }
    try {
        warm_refill_ = std::make_unique<WarmRefill>(
            db_, flat_cache_,
            WarmRefill::Config{.record_dir = cfg_.warm_record, .dump_dir = dump_dir,
                              .dump_loaded = dump_loaded, .record_ahead_max = cfg_.warm_record_ahead_max,
                              .threads = cfg_.warm_refill_threads,
                              .pressure_pages_per_s = cfg_.warm_refill_pressure,
                              .engine_cpu = cfg_.engine_cpu,
                              .nodes = shared_nodes_.enabled() ? &shared_nodes_ : nullptr,
                              .node_dump_dir = node_dump_dir, .node_dump_loaded = node_dump_loaded,
                              .paths_max = cfg_.warm_refill_paths,
                              .slot_window = cfg_.warm_refill_slot_window,
                              .reply_ms = &reply_ms_, .recorder = warm_rec_.get(),
                              // A refill fill = mdbx at the flat tag: overlay empty (this gate, per chunk), txn head ==
                              // tag at open (open_at_tag_), tag unmoved at the fill (the reader epoch, admit_locked).
                              .overlay = [this] { return refill_overlay_held(); }},
            &busy_, &pool_round_);
        warm_refill_->start();
    } catch (...) {
        sys_println("{\"warmrefill\":\"start_failed\"}");
        warm_refill_.reset();
    }
}

bool BlockPipeline::load_cap_adapt(const std::filesystem::path& file, std::string& why) {
    return cap_adapt_.load(file, why);
}

bool BlockPipeline::save_cap_adapt(const std::filesystem::path& file, std::string& why) {
    return cap_adapt_.save(file, why);
}

BlockPipeline::~BlockPipeline() {
    warm_refill_.reset();  // joins its readers before the cache and the store they read go
    fill_warm_.reset();  // joins its thread and persists the cursor before anything it reads goes
    certain_.reset();  // joins the certain readers before the cache and the store they read go away
    if (absent_thread_.joinable()) {
        absent_stop_.store(true);
        absent_thread_.join();
    }
    {
        std::lock_guard lk{sdrv_mu_};
        sdrv_stop_ = true;
    }
    sdrv_cv_.notify_all();
    if (sdrv_.joinable()) sdrv_.join();
    stop_.store(true);
    // The commit thread appends to the batch (no-commit): join it before the batch stops.
    if (commit_.joinable()) commit_.join();
    // The batch's threads: the flush and witness threads read d_.db, d_.witness_store and d_.after_commit,
    // so they are joined before the rest goes; stop() persists the landed blocks' queued witnesses.
    batch_.stop();
    // The overlay goes next: a reader that had not yet captured it (the pool
    // thread is joined below and reads begin_read_overlay) sees none, and the
    // ones that did hold a pointer to the batch -- a member, alive through
    // this body -- whose maps nothing mutates from here on.
    db_.set_overlay(nullptr);
    {
        std::lock_guard lk{pool_mu_};
        pool_kick_ = true;
    }
    pool_cv_.notify_all();
    if (pool_thread_.joinable()) pool_thread_.join();
    if (commit_.joinable()) commit_.join();
    if (respec_launcher_.joinable()) respec_launcher_.join();  // execute() joins it; this is for a throw it did not expect
    reaper_.reset();  // frees whatever blocks still wait there, before anything they refer to goes
    if (warm_rec_) {  // the commit has landed: the dump's head is the store's
        const auto d = warm_rec_->stop();
        const std::string io = cfg_.warm_snap_io == SnapIo::kBuffered  // buffered keeps the line as it was
                               ? std::string{}
                               : ",\"io\":\"" + std::string{snap_io_name(d.io)} +
                                     "\",\"seq\":" + std::to_string(d.seq) + ",\"bytes\":" + std::to_string(d.bytes);
        sys_println(std::string{"{\"warmrec\":\"dump\",\"ok\":"} + (d.ok ? "true" : "false") +
                    ",\"head\":" + std::to_string(d.head) + ",\"keys\":" + std::to_string(d.keys) +
                    ",\"mib\":" + std::to_string(d.bytes >> 20) + ",\"ms\":" + std::to_string(d.ms) + io +
                    ",\"why\":\"" + dbtrace::json_escape(d.why) + "\"}");
    }
    // Every thread that probes or inserts (commit, batch flush, pool, rewarm) is joined:
    // the bits go to the file beside the store, then the filter goes.
    if (absent_ && absent_->state() != AbsenceFilter::State::kOff)  // a building scan saves its partial
        (void)absent_save_(db_.absent_filter_path(), false);
    if (absent_) db_.set_absent_filter(nullptr);
    absent_.reset();
    // The batch's threads were joined at the top of this body (stop()); what
    // is still pending is dropped by the batch's destructor, never committed:
    // the database keeps the chunks that landed, and in no-commit mode it
    // keeps everything it started with.
}

void BlockPipeline::set_txpool(TxPool* pool) {
    pool_ = pool;
    if (pool_ != nullptr && !pool_thread_.joinable()) {
        pool_thread_ = std::thread([this] { pool_loop_(); });
    }
}

std::string BlockPipeline::fill_json() const {
    return fill_warm_ ? fill_warm_->json() : std::string{};
}

void BlockPipeline::absent_loop_(const std::filesystem::path& file) noexcept {
    unsigned last_pct = 0;
    bool io_warned = false;
    auto next_save = std::chrono::steady_clock::now();
    auto next_ckpt = next_save + std::chrono::seconds(AbsenceFilter::kCheckpointSeconds);
    unsigned ckpt_pct = absent_->scan_pct();
    AbsentPacer pacer{cfg_.absent_build_pressure};
    auto next_mem = next_save;
    auto next_slow = next_save;
    for (;;) {
        const AbsenceFilter::State st = absent_->state();
        if (st == AbsenceFilter::State::kOff) {  // a false negative: the file must not load again
            std::error_code ec;
            std::filesystem::remove(file, ec);
            return;
        }
        if (absent_stop_.load(std::memory_order_relaxed)) return;
        if (st == AbsenceFilter::State::kBuilding) {
            if (busy_.load(std::memory_order_relaxed)) {  // a payload in flight: yield to it
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            // reclaim pressure: the scan faults the store's pages; at the cgroup cap that evicts execution's
            const auto now = std::chrono::steady_clock::now();
            if (now >= next_mem) {
                next_mem = now + std::chrono::milliseconds(AbsentPacer::kSampleMs);
                const CgroupSample cs = read_cgroup_counters();
                const auto ms = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count());
                absent_pace_.store(pacer.update(cs.ok, cs.pgsteal, cs.workingset_refault_file, ms),
                                   std::memory_order_relaxed);
            }
            if (pacer.act() == AbsentPacer::Act::kPause) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }
            if (pacer.act() == AbsentPacer::Act::kSlow) {
                if (now < next_slow) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    continue;
                }
                next_slow = now + std::chrono::milliseconds(AbsentPacer::kSlowStepMs);
            }
            const size_t n = absent_->build_step(db_);
            if (n == AbsenceFilter::kStepError) {
                if (!io_warned) {  // once per build: the retry is paced, not a spin
                    io_warned = true;
                    sys_println("{\"absent_filter\":\"scan_io_error\"}");
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }
            if (n == 0 && absent_->scan_done()) {
                absent_->finish_build();
                if (const auto h = absent_save_(file, true))
                    sys_println(std::string{"{\"absent_filter\":\"ready\",\"height\":"} +
                                std::to_string(*h) + ",\"gib\":" + std::to_string(absent_->gib()) +
                                ",\"keys\":" + std::to_string(absent_->keys()) + "}");
                continue;
            }
            // a partial file every kCheckpointSeconds once the scan moved kCheckpointPct: a kill keeps the progress
            if (now >= next_ckpt) {
                next_ckpt = std::chrono::steady_clock::now() + std::chrono::seconds(AbsenceFilter::kCheckpointSeconds);
                if (absent_->scan_pct() >= ckpt_pct + AbsenceFilter::kCheckpointPct && absent_save_(file, true))
                    ckpt_pct = absent_->scan_pct();
            }
            // progress, at most every 10%: the scan is tens of minutes
            const unsigned pct = absent_->scan_pct() / 10;
            if (pct != last_pct) {
                last_pct = pct;
                sys_println(std::string{"{\"absent_filter\":\"scan\",\"pct\":"} +
                            std::to_string(pct * 10) + "}");
            }
            std::this_thread::sleep_for(std::chrono::microseconds(500));
            continue;
        }
        // Ready: the sampled checks, and a fresh file every kPersistEveryBlocks heads
        // so a start can replay the gap from the undo journal (retention is larger).
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        (void)absent_->run_checks(db_);
        const auto now = std::chrono::steady_clock::now();
        if (now < next_save || absent_stop_.load(std::memory_order_relaxed)) continue;
        next_save = now + std::chrono::seconds(30);
        uint64_t head = 0;
        {
            auto t = db_.begin_read();
            if (!t) continue;
            head = db_.get_meta(*t).head;
        }
        if (head >= absent_->saved_height() + AbsenceFilter::kPersistEveryBlocks) (void)absent_save_(file, true);
    }
}

std::optional<uint64_t> BlockPipeline::absent_save_(const std::filesystem::path& file, bool paced) noexcept {
    Meta m{};
    {
        auto t = db_.begin_read();
        if (!t) return std::nullopt;
        m = db_.get_meta(*t);
    }  // no read txn pinned across the GiB write
    const auto pause = [this] {
        while ((busy_.load(std::memory_order_relaxed) || pool_round_.load(std::memory_order_relaxed)) &&
               !absent_stop_.load(std::memory_order_relaxed))
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        std::this_thread::sleep_for(std::chrono::microseconds(200));
    };
    const bool ok = paced ? absent_->save(file, m.head, m.head_hash, pause) : absent_->save(file, m.head, m.head_hash);
    return ok ? std::optional<uint64_t>{m.head} : std::nullopt;
}

std::string BlockPipeline::absent_json() const {
    if (!absent_) return {};
    const AbsenceFilter::Counters c = absent_->counters();
    const AbsenceFilter::State st = absent_->state();
    std::string s = std::string{",\"absent\":{\"probes\":"} + std::to_string(c.probes) +
                    ",\"hit\":" + std::to_string(c.absent) + ",\"bad\":" + std::to_string(c.bad) + ",\"chk\":" + std::to_string(c.chk) +
                    ",\"gib\":" + std::to_string(absent_->gib()) + ",\"state\":\"";
    switch (st) {
        case AbsenceFilter::State::kOff: s += "off"; break;
        case AbsenceFilter::State::kBuilding:
            switch (absent_pace_.load(std::memory_order_relaxed)) {
                case AbsentPacer::Act::kPause: s += "pause"; break;
                case AbsentPacer::Act::kSlow: s += "slow"; break;
                case AbsentPacer::Act::kRun: s += "scan"; break;
            }
            s += std::to_string(absent_->scan_pct());
            break;
        case AbsenceFilter::State::kReady: s += "ready"; break;
    }
    s += "\"}";
    return s;
}

std::string BlockPipeline::pressure_json() const {
    if (!cfg_.mem_pressure_adapt) return {};
    std::lock_guard lk{refault_mu_};  // note() writes plain members; the reader takes the same lock
    return std::string{",\"pressure\":{\"on\":"} + (pressure_.active() ? "1" : "0") +
           ",\"blocks\":" + std::to_string(pressure_.blocks()) + ",\"blocks_on\":" + std::to_string(pressure_.blocks_on()) +
           ",\"entered\":" + std::to_string(pressure_.entered()) +
           ",\"rf_base\":" + std::to_string(static_cast<int64_t>(pressure_.baseline())) + "}";
}

std::optional<Bytes> BlockPipeline::witness(uint64_t block) const {
    return witness_store_ ? witness_store_->get(block) : std::nullopt;
}

void BlockPipeline::fail_block(bool on_overlay) {
    assert(!on_overlay || batch_.active());
    if (on_overlay) batch_.abandon_uncommitted();  // its on_reset refreshes the head: the only owner on this path
    else refresh_head();
}

void BlockPipeline::fail_block(Outcome& out, bool on_overlay, Error e) {
    fail_block(on_overlay);
    out.status = Outcome::Status::kInternalError;
    out.internal = e;
}

Result<void> BlockPipeline::sync() {
    // Whoever needs the database at the head has a batched catch-up land first (no-op in no-commit mode).
    if (batch_.active()) {
        if (auto r = batch_.flush_pending(); !r) {
            fail_block(true);
            return r;
        }
        // The epoch moves inside reclaim, before the drop (a pool fill must not straddle it).
        batch_.reclaim([this] { flat_cache_.bump_epoch(); });
    }
    if (commit_.joinable()) commit_.join();
    if (commit_err_) {
        const Error e = *commit_err_;
        commit_err_.reset();
        fail_block(batch_.never_commit());  // no-commit: the overlay rows above the frozen head go too
        return std::unexpected(e);
    }
    return {};
}

// --front-overlap: the pass engine_newPayload dispatched, and the front work
// it runs. The driver is a thread of its own so that the engine thread never
// waits on the pool for a batch it published (the caller of parallel_for
// waits), and the gate keeps one pass on the front pool at a time -- the pool
// runs one batch, as the other two do.
FrontPass::~FrontPass() {
    // A pass nobody will execute (answered INVALID, kept for a forkchoice, malformed): the senders are
    // nobody's business, and a driver waiting for them stops at once.
    if (st_ != nullptr) st_->cancel.store(true, std::memory_order_relaxed);
    if (driver_.joinable()) driver_.join();
    if (st_ != nullptr && st_->streamed) st_->wait_flag(st_->done);  // run by the stream driver, not driver_
}
FrontPass::FrontPass(FrontPass&& o) noexcept : st_{std::move(o.st_)}, driver_{std::move(o.driver_)} {}
FrontPass& FrontPass::operator=(FrontPass&& o) noexcept {
    if (this == &o) return *this;
    if (driver_.joinable()) driver_.join();
    if (st_ != nullptr && st_->streamed) st_->wait_flag(st_->done);
    st_ = std::move(o.st_);
    driver_ = std::move(o.driver_);
    return *this;
}
void FrontPass::wait_hashes() noexcept {
    if (st_ == nullptr) return;
    st_->wait_flag(st_->hashes_ready);
}
void FrontPass::wait() noexcept {
    if (st_ == nullptr) return;
    st_->wait_flag(st_->done);
}
std::vector<silkworm::Transaction> FrontPass::take_txs() noexcept {
    if (st_ == nullptr) return {};
    wait();
    return std::move(st_->txs);
}

Result<void> BlockPipeline::flush_batch() {
    if (!batch_.active()) return {};
    if (auto r = batch_.flush_pending(); !r) {
        fail_block(true);
        return r;
    }
    return {};
}

BlockPipeline::StopDrain BlockPipeline::flush_batch_until(std::chrono::steady_clock::time_point deadline) {
    StopDrain out;
    if (!batch_.active()) return out;
    const size_t unlanded0 = batch_.unlanded_blocks();
    const uint64_t landed0 = batch_.landed_blocks();
    size_t left = 0;
    auto r = batch_.flush_pending_until(deadline, left);
    const auto t_chunk = std::chrono::steady_clock::now();  // the chunk's own wait starts past the flush
    if (!r) {
        out.err = r.error();
        fail_block(true);
    } else if (left != 0) {
        // The deadline with a healthy flush: halt it, let the chunk in flight commit, drop the rest.
        batch_.abandon_uncommitted();
    } else {
        batch_.wait_inflight();  // only the last chunk was in flight: it lands past the deadline, and it counts
    }
    out.chunk_ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t_chunk).count());
    out.landed = static_cast<size_t>(batch_.landed_blocks() - landed0);
    out.dropped = unlanded0 > out.landed ? unlanded0 - out.landed : 0;
    return out;
}

FrontPass BlockPipeline::front_begin(std::vector<silkworm::Bytes>* raw_txs, uint64_t block_number) {
    if (front_pool_ == nullptr) return FrontPass{};  // --front-overlap off: the caller's bytes stay its own
    auto st = std::make_shared<FrontPass::State>();
    st->n = raw_txs->size();
    st->raw = std::move(*raw_txs);
    st->txs.resize(st->n);
    st->hashes.resize(st->n);
    st->block_number = block_number;
    // A number is what the meters and the pool's skip set key on: without one (a test, a scan that
    // could not read it) nothing is issued.
    st->certain = block_number != 0 && (cfg_.p4_certain || (cfg_.p4_certain_random && certain_arm(block_number)));
    st->pool_senders_arm = block_number != 0 && pool_ != nullptr &&
                            (cfg_.pool_senders || (cfg_.pool_senders_random && pool_senders_arm(block_number)));
    st->born_ns.store(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count(),
        std::memory_order_relaxed);
    FrontPass p;
    p.st_ = st;
    try {
        p.driver_ = std::thread([this, st] {
            cpus::restore_startup();  // made by the engine thread: not its pin (--engine-pin-first-byte too)
            front_run_(*st);
        });
    } catch (...) {
        // No thread to be had: run the same work here, before the engine
        // thread moves on -- the pass waits never wait for anything then, and
        // the results are the ones the pass would have brought. The certain
        // keys have no reader thread beside this one: none are issued.
        st->certain = false;
        front_run_(*st);
    }
    return p;
}

namespace {

    int64_t now_ns() noexcept {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count();
    }

    // Phase A of a streamed pass ends with its last item: the root, then the flag.
    void stream_finish(FrontPass::State& st) {
        const bool ok = !st.feed_abort.load(std::memory_order_acquire) && !st.hex_bad.load(std::memory_order_acquire);
        if (ok) {
            st.tx_root = st.trie->root(st.leaf_refs);
        } else {
            st.failed.store(true, std::memory_order_release);  // no phase B; the caller falls back
        }
        st.a_end_ns.store(now_ns(), std::memory_order_relaxed);
        st.flag(st.hashes_ready);
    }

}  // namespace

FrontPass BlockPipeline::front_stream_begin(size_t n, uint64_t block_number) {
    if (front_pool_ == nullptr || n > NpScan::kMaxTxs) return FrontPass{};  // the cap bounds every per-tx array
    auto st = std::make_shared<FrontPass::State>();
    st->n = n;
    st->streamed = true;
    st->block_number = block_number;
    // A number is what the meters and the pool's skip set key on: without one (a test, a scan that
    // could not read it) nothing is issued.
    st->certain = block_number != 0 && (cfg_.p4_certain || (cfg_.p4_certain_random && certain_arm(block_number)));
    st->pool_senders_arm = block_number != 0 && pool_ != nullptr &&
                            (cfg_.pool_senders || (cfg_.pool_senders_random && pool_senders_arm(block_number)));
    st->hex.resize(n);  // the feed's; the rest is sized on the driver (the txs' first touch faults pages in)
    st->born_ns.store(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count(),
        std::memory_order_relaxed);
    {
        std::lock_guard lk{sdrv_mu_};
        if (!sdrv_.joinable()) {
            // No inline fallback: the feed comes after this returns, so the pass needs a thread.
            try {
                sdrv_ = std::thread([this] {
                    cpus::restore_startup();  // made by the engine thread: not its pin
                    sdrv_loop_();
                });
            } catch (...) {
                return FrontPass{};
            }
        }
        sdrv_q_.push_back(st);
    }
    sdrv_cv_.notify_one();
    FrontPass p;
    p.st_ = st;
    return p;
}

void BlockPipeline::sdrv_loop_() {
    for (;;) {
        std::shared_ptr<FrontPass::State> st;
        {
            std::unique_lock lk{sdrv_mu_};
            sdrv_cv_.wait(lk, [&] { return sdrv_stop_ || !sdrv_q_.empty(); });
            if (sdrv_q_.empty()) return;  // stopping, and nothing left: a queued pass's owner waits for its done
            st = std::move(sdrv_q_.front());
            sdrv_q_.pop_front();
        }
        const size_t n = st->n;
        front_stream_run_(*st);
        st.reset();
        // The next pass's transaction vector, its pages touched now, between passes (a fresh one faults in ~45 us).
        sdrv_spare_ = {};
        sdrv_spare_.resize(n + n / 4 + 64);
        sdrv_spare_.clear();
    }
}

void FrontPass::stream_work(State& st, bool engine) noexcept {
    for (;;) {
        const size_t i = st.next_item.fetch_add(1, std::memory_order_relaxed);
        if (i >= st.n) return;
        bool fed = true;
        for (unsigned k = 0; st.fed.load(std::memory_order_acquire) <= i; ++k) {
            if (st.feed_abort.load(std::memory_order_acquire)) {
                fed = false;
                break;
            }
            if (k < 256) {
#if defined(__x86_64__) || defined(__i386__)
                __builtin_ia32_pause();
#endif
            } else {
                std::this_thread::yield();
            }
        }
        if (fed) {
            if (i == 0) st.first_ns.store(now_ns(), std::memory_order_relaxed);
            if (!hex_strict(st.hex[i], st.raw[i])) {
                st.hex_bad.store(true, std::memory_order_release);
            } else {
                try {
                    st.trie->leaf_ref(i, silkworm::ByteView{st.raw[i]}, st.leaf_refs[i]);
                    ByteView v{st.raw[i].data(), st.raw[i].size()};
                    if (silkworm::rlp::decode_transaction(v, st.txs[i], silkworm::rlp::Eip2718Wrapping::kNone)) {
                        st.hashes[i] = std::bit_cast<evmc::bytes32>(silkworm::keccak256(st.raw[i]));  // as front_run_
                        st.txs[i].seed_hash(st.hashes[i]);
                    } else {
                        st.failed.store(true, std::memory_order_release);
                    }
                } catch (...) {
                    st.failed.store(true, std::memory_order_release);
                }
            }
        }
        if (engine) st.helped.fetch_add(1, std::memory_order_relaxed);
        if (st.items_done.fetch_add(1, std::memory_order_acq_rel) + 1 == st.n) stream_finish(st);
    }
}

void FrontPass::help() noexcept {
    if (st_ == nullptr || !st_->streamed) return;
    st_->wait_flag(st_->sized);
    stream_work(*st_, true);
}

namespace {

// --pool-senders: transaction i's sender -- the pool's when it held the hash (same bytes, so the same
// signed transaction and the same sender), recovered here otherwise. Every 64th pool sender is recomputed
// from the bytes first: one that disagrees, or whose recovery fails, is dropped and the transaction
// recovers here, so a wrong sender never stands.
void front_sender_(FrontPass::State& st, size_t i) {
    bool use_pool = i < st.pool_held.size() && st.pool_held[i] != 0;
    if (use_pool && (i & 63u) == 0 && i < st.raw.size()) {
        silkworm::Transaction fresh;
        ByteView v{st.raw[i].data(), st.raw[i].size()};
        bool same = false;
        if (silkworm::rlp::decode_transaction(v, fresh, silkworm::rlp::Eip2718Wrapping::kNone)) {
            if (const auto s = fresh.sender(); s) same = *s == st.pool_snd[i];
        }
        if (!same) {
            st.pool_sender_bad.fetch_add(1, std::memory_order_relaxed);
            use_pool = false;  // the pool's answer does not stand; recover here, on the same bytes
        }
    }
    if (use_pool) {
        st.txs[i].set_sender(st.pool_snd[i]);
    } else {
        (void)st.txs[i].sender();
    }
}

}  // namespace

void BlockPipeline::front_pool_senders_(FrontPass::State& st) {
    if (!st.pool_senders_arm || pool_ == nullptr) return;
    try {
        st.pool_sender_hits = pool_->senders_for(st.hashes, st.pool_snd, st.pool_held);
    } catch (...) {
        st.pool_held.clear();  // recover them all
        st.pool_sender_hits = 0;
    }
}

void BlockPipeline::front_stream_run_(FrontPass::State& st) {
    std::lock_guard gate{front_gate_mu_};
    st.drv_ns.store(now_ns(), std::memory_order_relaxed);
    const size_t n = st.n;
    st.trie = std::make_unique<IndexTrie>(n);
    st.raw.resize(n);
    st.leaf_refs.resize(n);
    st.txs = std::move(sdrv_spare_);  // sdrv_loop_'s, pages in
    st.txs.resize(n);
    st.hashes.resize(n);
    st.sized_ns.store(now_ns(), std::memory_order_relaxed);
    st.flag(st.sized);  // help() may start
    const unsigned width = std::min<unsigned>(
        front_pool_->size(), std::min<unsigned>(24u, static_cast<unsigned>(std::max<size_t>(n, 1))));
    if (n == 0) {
        stream_finish(st);
    } else {
        front_pool_->parallel_for(width, [&](unsigned) { FrontPass::stream_work(st); });
    }
    st.wait_flag(st.hashes_ready);  // the last item may be another thread's (the engine thread helps)
    // Phase B, front_run_'s.
    if (!st.failed.load(std::memory_order_acquire)) {
        if (st.certain) st.tx_jobs.resize(n);
        front_pool_senders_(st);
        std::atomic<size_t> next{0};
        front_pool_->parallel_for(width, [&](unsigned) {
            for (;;) {
                const size_t i = next.fetch_add(1);
                if (i >= n) break;
                if (st.cancel.load(std::memory_order_relaxed)) break;
                try {
                    front_sender_(st, i);
                    if (st.certain) st.tx_jobs[i] = certain_tx_jobs(st.txs[i]);
                } catch (...) {
                }
            }
        });
    }
    st.end_ns.store(now_ns(), std::memory_order_release);
    st.flag(st.done);
    if (st.certain) certain_front_(st);
}

void BlockPipeline::front_run_(FrontPass::State& st) {
    std::lock_guard gate{front_gate_mu_};
    const size_t n = st.n;
    const unsigned width = std::min<unsigned>(
        front_pool_->size(), std::min<unsigned>(24u, static_cast<unsigned>(std::max<size_t>(n, 1))));
    // Phase A: decode and hash, one transaction per task. A task that fails
    // marks the pass (the payload is malformed, as if the engine thread had
    // hit the bytes itself) and lets the others run on.
    {
        std::atomic<size_t> next{0};
        front_pool_->parallel_for(width, [&](unsigned) {
            for (;;) {
                const size_t i = next.fetch_add(1);
                if (i >= n) break;
                try {
                    ByteView v{st.raw[i].data(), st.raw[i].size()};
                    if (!silkworm::rlp::decode_transaction(v, st.txs[i], silkworm::rlp::Eip2718Wrapping::kNone)) {
                        st.failed.store(true, std::memory_order_release);
                        continue;
                    }
                    // The hash the pool stamps by, and everything downstream
                    // reads, is keccak of the transaction's own bytes -- for a
                    // canonical encoding the hash a re-encode would give, and
                    // the value the trie commits to verbatim. Typed and legacy
                    // alike: re-encode is the type byte plus the list, exactly
                    // the envelope that arrived (the test pins the equality).
                    st.hashes[i] = std::bit_cast<evmc::bytes32>(silkworm::keccak256(st.raw[i]));
                    st.txs[i].seed_hash(st.hashes[i]);
                } catch (...) {
                    st.failed.store(true, std::memory_order_release);
                }
            }
        });
    }
    st.flag(st.hashes_ready);
    // Phase B: the senders. The signatures are independent; recovery here is
    // what the serial pass used to do at its start, moved beside the engine
    // thread's header work, so that the workers find every sender cached. A
    // throw leaves that transaction's sender lazy -- the serial pass recovers
    // it as it reaches it, as it always could. A payload answered without
    // executing (a decode that failed, an early INVALID, a block kept for a
    // forkchoice) sets cancel: the senders are nobody's business then, and the
    // recovery stops taking more of them the moment it sees the flag.
    if (!st.failed.load(std::memory_order_acquire)) {
        if (st.certain) st.tx_jobs.resize(n);
        front_pool_senders_(st);
        std::atomic<size_t> next{0};
        front_pool_->parallel_for(width, [&](unsigned) {
            for (;;) {
                const size_t i = next.fetch_add(1);
                if (i >= n) break;
                if (st.cancel.load(std::memory_order_relaxed)) break;
                try {
                    front_sender_(st, i);
                    if (st.certain) st.tx_jobs[i] = certain_tx_jobs(st.txs[i]);
                } catch (...) {
                    // the sender stays lazy: the serial pass recovers it, as above
                }
            }
        });
    }
    st.end_ns.store(
        std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch())
            .count(),
        std::memory_order_release);
    st.flag(st.done);
    if (st.certain) certain_front_(st);
}

void BlockPipeline::certain_front_(FrontPass::State& st) {
    if (certain_ == nullptr || !st.certain) return;
    if (st.cancel.load(std::memory_order_relaxed)) return;
    // Another block's workers are the readers' only customers: this block's dispatch may publish while
    // it executes (the front work runs beside the engine), a different payload's must not take the readers.
    const uint64_t running = executing_block_.load(std::memory_order_relaxed);
    if (executing_.load(std::memory_order_relaxed) && running != 0 && running != st.block_number) return;
    std::vector<evmc::bytes32> warmed;
    if (pool_ != nullptr) {
        // The pool's pre-executed set (skip_prewarm) arrives just before execute(); a 1 ms poll keeps a
        // cancelled pass, or a block that never executes, from waiting on it long.
        constexpr int kWaitMs = 20;
        std::unique_lock lk{certain_skip_mu_};
        for (int i = 0; i < kWaitMs; ++i) {
            const bool ready = certain_skip_cv_.wait_for(lk, std::chrono::milliseconds{1}, [&] {
                return st.cancel.load(std::memory_order_relaxed) ||
                       (certain_skip_set_ && certain_skip_block_ == st.block_number);
            });
            if (ready) break;
        }
        if (st.cancel.load(std::memory_order_relaxed)) return;
        if (certain_skip_set_ && certain_skip_block_ == st.block_number) warmed = certain_skip_;
    }
    auto skip = certain_skip_mask(st.hashes, warmed);
    try {
        certain_->publish(st.block_number, certain_merge(st.tx_jobs, skip));
    } catch (...) {
    }
}

BlockPlan BlockPipeline::plan_block(const Config& cfg, bool catchup, bool batch_active) noexcept {
    BlockPlan p;
    if (cfg.catchup_commit_batch == 0) {
        if (batch_active) p.commit = BlockPlan::Commit::overlay_only;
    } else if (catchup && cfg.catchup_commit_batch >= 2 && batch_active) {
        p.commit = BlockPlan::Commit::batch;
    }
    p.defer_witness = cfg.witness_defer && cfg.emit_witness && p.commit != BlockPlan::Commit::batch;
    p.root_writes_only = cfg.root_writes_only && p.defer_witness;
    return p;
}

std::vector<int> BlockPipeline::fa_tids() const {
    // The pool runs the speculation, the prefetch and the warming: the block's worker threads.
    std::vector<int> v;
    if (pool_threads_ != nullptr)
        for (const int t : pool_threads_->tids())
            if (t > 0) v.push_back(t);
    return v;
}

BlockPipeline::Outcome BlockPipeline::execute(Block&& block, FrontPass* front, bool catchup,
                                              const std::vector<uint8_t>* pool_stamped,
                                              const std::vector<uint8_t>* pool_warmed) {
    Outcome out{};
    // --p4-certain: however this block leaves, its certain readers stop with it. A terminal verdict (INVALID)
    // finishes the block, so a late front driver's publish is dropped; SYNCING and errors only abort it --
    // the same block is retried, and the retry's publish must land. The normal path finishes at workers-done.
    bool certain_finished = false;
    struct CertainStop {
        CertainPrefetch* p;
        uint64_t number;
        const bool* finished;
        const Outcome* out;
        ~CertainStop() {
            if (p == nullptr || *finished) return;
            if (out->status == Outcome::Status::kInvalid) {
                (void)p->finish(number);
            } else {
                p->abort(number);
            }
        }
    } certain_stop{certain_.get(), block.header.number, &certain_finished, &out};
    // --io-width-choices: the block's cap on the prefetch readers and warm threads that take work; the rest idle.
    const unsigned io_w = io_width_for(cfg_, block.header.number);
    if (io_w != 0) out.io_w = io_w;
    // --log-detail's fa meter: cgroup and store-device start/end readings and the worker pools' schedstat.
    FaWindow fa_window{fa_meter_, out.fa, cfg_.log_detail,
                       cfg_.test_hooks != nullptr ? cfg_.test_hooks->fa_dir : std::string{},
                       cfg_.test_hooks != nullptr ? cfg_.test_hooks->fa_dev_stat : std::string{},
                       cfg_.log_detail ? db_.path().string() : std::string{},
                       cfg_.fa_episode_us,
                       cfg_.log_detail ? fa_tids() : std::vector<int>{}};
    // execute()'s exit after TotalUs: t_exit0 = TotalUs done, t_exit1 = the stats dtors done (EnginePin reads it).
    std::chrono::steady_clock::time_point t_exit0{}, t_exit1{};
    if (reaper_) out.us.reap = reaper_->last_us();
    const BlockPlan plan = plan_block(cfg_, catchup, batch_.active());
    if (plan.on_overlay()) overlay_quiet_.store(false, std::memory_order_release);  // before its caches move
    if (warm_rec_) warm_rec_->set_height(block.header.number);
    if (warm_refill_) {
        warm_refill_->set_height(block.header.number);
        warm_refill_->set_head_time(block.header.timestamp);
    }
#ifdef __linux__
    // Whichever thread runs the block is pinned for the call, and has its own
    // mask back after it. The pin used to stay for the thread's life, on the
    // assumption that it does engine work only; the catch-up thread also applies
    // diffs, and the reader threads that starts inherited the single CPU.
    // --engine-pin-first-byte: the HTTP server pinned this thread at the request's
    // first body byte and gives the mask back after the reply, so neither the pin nor
    // its unpin is serialized before the reply here.
    const bool server_pin = cl_stamps.pin_on != 0;
    struct EnginePin {
        Outcome& o;
        const std::chrono::steady_clock::time_point& from;
        cpu_set_t before;
        bool active{false};
        ~EnginePin() {
            if (active) (void)sched_setaffinity(0, sizeof(before), &before);
            if (from != std::chrono::steady_clock::time_point{}) {
                o.us.exit_pin_us = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - from).count());
            }
        }
    } engine_pin{out, t_exit1};
    const auto t_pin0 = std::chrono::steady_clock::now();
    if (!server_pin && cfg_.engine_cpu >= 0 &&
        sched_getaffinity(0, sizeof(engine_pin.before), &engine_pin.before) == 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(static_cast<size_t>(cfg_.engine_cpu), &set);
        engine_pin.active = sched_setaffinity(0, sizeof(set), &set) == 0;
    }
    out.us.ent_pin_us = server_pin ? 0 : static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t_pin0).count());
#endif
    engine_tid_.store(this_tid(), std::memory_order_relaxed);
    executing_block_.store(block.header.number, std::memory_order_relaxed);
    const BusyGuard busy_guard{*this};  // nests inside the arrival's guard
    executing_.store(true);
    struct Executing {
        std::atomic<bool>& f;
        ~Executing() { f.store(false); }
    } executing_guard{executing_};
    // --code-readahead: the block's arm, for every reader of the block (engine, workers, prefetch,
    // certain). Like the extent's, applied once the wait below has joined the previous commit and held
    // until the next block arms its own: that commit's after-reply reads follow their own block's draw.
    const bool code_ra = block.header.number != 0 &&
                          (cfg_.code_readahead || (cfg_.code_readahead_random && code_readahead_arm(block.header.number)));
    if (cfg_.code_readahead || cfg_.code_readahead_random) out.code_ra_arm = code_ra;
    // --extent-prefault: the block's arm, set once the wait below has joined the previous commit and held until the next block arms its own (the after-reply commit and late warm follow it).
    const auto ext_pf = block.header.number != 0 && cfg_.extent_prefault_random
                             ? static_cast<ExtentPrefault>(extent_prefault_arm(block.header.number))
                             : cfg_.extent_prefault;
    if (cfg_.extent_prefault != ExtentPrefault::kOn || cfg_.extent_prefault_random) {
        out.extent_pf_arm = static_cast<uint8_t>(ext_pf);
    }
    if (cfg_.chain == nullptr) {
        out.status = Outcome::Status::kInternalError;
        out.internal = Error::kBadPayload;
        return out;
    }
    // The previous block's commit may still be running. It must land before
    // this block's snapshot is taken (the snapshot has to include it) and
    // before any write transaction can begin (mdbx has one writer).
    using clock = std::chrono::steady_clock;
    // Microseconds, for Outcome::Micros: the stretches the line's "us" object prints.
    auto us_between = [](clock::time_point a, clock::time_point b) {
        return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(b - a).count());
    };
    auto us_since = [us_between](clock::time_point t) { return us_between(t, clock::now()); };
    // Major faults are counted from before the pipeline's own clock starts, so the
    // sample is not inside any stretch; the phases below are deltas of later samples.
    const auto t_flt0 = clock::now();
    FaultProbe faults;
    const uint64_t mf_start = faults.sample();
    const uint64_t mf_thread_start = major_faults(false);
    const std::optional<uint64_t> rb_start = faults.rbytes();
    out.us.ent_fault_us = us_since(t_flt0);
    // set_role_now moves between stages; the scope restores the caller's role on every exit.
    const dbtrace::RoleScope engine_role{dbtrace::kRoleEngineOther};
    const uint64_t db_t0 = dbtrace::enabled() ? dbtrace::now_ns() : 0;  // the frame's t0 is this entry
    // --log-detail (§1.7.1): the engine thread's own CPU and the wall, here at execute()'s
    // start; TotalUs's destructor closes the engine class's off-CPU time from them. The
    // only consumer is meas-gated, so off the flag these are two clock reads nobody reads:
    // gated like everything else of the attribution.
    const uint64_t eng_wall0 = cfg_.log_detail ? steady_wall_ns() : 0;
    const uint64_t eng_cpu0 = cfg_.log_detail ? thread_cpu_ns() : 0;
    // Set just before the success return: what runs after it is the destructors of
    // everything this block held, and TotalUs times them (Micros::teardown).
    clock::time_point t_leave{};
    bool faults_closed = false;
    const auto t_sync = clock::now();
    if (plan.on_overlay()) {
        if (commit_.joinable()) commit_.join();  // as sync(): the previous block's commit or no-commit late work
        if (auto e = batch_.take_error()) {  // take_error already abandoned (on_reset refreshed the head)
            out.status = Outcome::Status::kInternalError;
            out.internal = *e;
            return out;
        }
        if (commit_err_) {
            const Error e = *commit_err_;
            commit_err_.reset();
            fail_block(out, true, e);
            return out;
        }
        // Land what is pending before this block's snapshot opens; no-commit cannot land, so it stops loudly here.
        if (cfg_.catchup_commit_mem_auto) {
            batch_.set_max_bytes(mem_budget_.bytes());  // auto: the live-memory bound, re-derived per block
            if (block.header.number % kAutoMemLogEvery == 0) {
                const MemSample s = mem_budget_.sample();
                sys_println("cl-catchup-commit: auto block " + std::to_string(block.header.number) +
                            "  overlay " + std::to_string(batch_.pending_bytes()) +
                            "  budget " + std::to_string(mem_budget_.bytes()) +
                            "  total " + std::to_string(s.total) +
                            "  rss " + std::to_string(s.rss) +
                            "  psi10 " + std::to_string(s.psi_some10));
            }
        }
        if (batch_.over_mem_bound()) {
            if (plan.commit == BlockPlan::Commit::overlay_only) {
                sys_println(std::string{"{\"catchup_commit_refused\":{\"block\":"} +
                            std::to_string(block.header.number) +
                            ",\"bytes\":" + std::to_string(batch_.pending_bytes()) +
                            ",\"why\":\"the no-commit overlay is at --catchup-commit-mem-gb; it cannot flush, so "
                            "the catch-up stops here\"}}");
                out.status = Outcome::Status::kInternalError;
                out.internal = Error::kOverlayFull;
                return out;
            }
            // Backpressure: wait only until under the bound, never for the whole backlog (EngineApi::mu_ is held).
            if (auto r = batch_.flush_to_bound(); !r) {
                fail_block(out, true, r.error());
                return out;
            }
        }
        // The auto shape's block cap; an explicit N never waits here (over_block_cap).
        if (batch_.over_block_cap()) {
            if (auto r = batch_.flush_to_cap(); !r) {
                fail_block(out, true, r.error());
                return out;
            }
        }
    } else {
        if (auto r = sync(); !r) {
            out.status = Outcome::Status::kInternalError;
            out.internal = r.error();
            return out;
        }
    }
    // The wait is over here: commit_wait is exactly the stretch that waited
    // for earlier commits (sync()'s flush and join, the batch branch's join
    // and take_error, the bound flush), and refresh_head is what follows --
    // the head re-read and the caches' retag on the per-block path, the
    // reclaim on the batch one. (This used to read head first and time
    // nothing: the flag-off line's refresh_head slot was ~0 and its commit_wait
    // had absorbed it.)
    // The previous commit is joined: this block's advice arm and its meter start here.
    db_.reset_extent_meter();
    db_.set_extent_prefault(ext_pf);
    db_.reset_code_ra_meter();
    db_.set_code_readahead(code_ra);
    const auto t_refresh = clock::now();
    if (!plan.on_overlay()) refresh_head();
    // Between blocks, no reader older than a landed commit; also after a per-block sync(), so the maps never shadow its commits.
    batch_.reclaim([this] { flat_cache_.bump_epoch(); });
    if (!plan.on_overlay()) overlay_quiet_.store(!batch_.holds_rows(), std::memory_order_release);  // sync() drained it
    const auto t_setup = clock::now();
    out.us.commit_wait = us_between(t_sync, t_refresh);
    out.us.refresh_head = us_between(t_refresh, t_setup);
    out.us.sync = us_between(t_sync, t_setup);
    struct ExitStats {
        Outcome& o;
        const clock::time_point& from;
        clock::time_point& stamp;
        ~ExitStats() {
            stamp = clock::now();
            if (from != clock::time_point{}) {
                o.us.exit_stats_us = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(stamp - from).count());
            }
        }
    } exit_stats{out, t_exit0, t_exit1};
    const auto code_stats0 = silkworm::shared_code_cache_stats();
    struct CodeStats {
        Outcome& o;
        std::pair<uint64_t, uint64_t> s0;
        ~CodeStats() {
            const auto s1 = silkworm::shared_code_cache_stats();
            o.code_hits = s1.first - s0.first;
            o.code_misses = s1.second - s0.second;
        }
    } code_stats{out, code_stats0};
    struct SharedStats {
        Outcome& o;
        const prefetch::SharedNodeCache& c;
        prefetch::SharedNodeCache::Stats s0;
        ~SharedStats() {
            const auto s1 = c.stats();
            o.shared_node_hits = static_cast<size_t>(s1.hits - s0.hits);
            o.shared_node_misses = static_cast<size_t>(s1.misses - s0.misses);
            o.shared_node_entries = c.entries();
            o.shared_node_bytes = c.bytes();
            o.shared_node_evict = static_cast<size_t>(s1.evictions - s0.evictions);
            o.shared_owner_evict = static_cast<size_t>(s1.owner_evictions - s0.owner_evictions);
            o.shared_wt = s1.write_throughs;
            o.shared_targeted = s1.targeted;
        }
    } shared_stats{out, shared_nodes_, shared_nodes_.stats()};
    // What the flat cache has answered so far: the block's share is the difference.
    const FlatCache::Stats flat0 = flat_cache_.enabled() ? flat_cache_.stats() : FlatCache::Stats{};
    // The absence filter is a cache of "not in the store" too: a false "absent" is the same
    // kind of wrong answer, so a block that got one gets a re-run from the database.
    AbsenceFilter* const absent_filter = db_.absent_filter().get();
    const uint64_t absent0 = absent_filter != nullptr ? absent_filter->counters().absent : 0;
    // --precompile-cache: the block's arm, off on a re-run by min_gas 0, and cleared by a re-run when
    // it answered for the failed run (rerun_without_reuse). The block's share of the counters is the
    // difference.
    if (cfg_.precompile_cache || cfg_.precompile_cache_random) {
        const bool on = (cfg_.precompile_cache || precompile_cache_arm(block.header.number)) && !no_reuse_once_;
        out.pcache_arm = on;
        silkworm::precompile_cache::set_min_gas(on ? cfg_.precompile_cache_min_gas : 0);
    }
    const auto pcache0 = silkworm::precompile_cache::stats();
    struct TotalUs {
        Outcome& o;
        clock::time_point t0;
        const clock::time_point& leaving;  //!< see t_leave
        FaultProbe& faults;
        uint64_t faults0, thread_faults0;
        std::optional<uint64_t> rbytes0;
        const bool& faults_closed;  //!< the success path has written the fault totals already
        clock::time_point& exit0;   //!< stamped as the destructor ends
        //! --log-detail (§1.7.1): the engine class's entry samples and whether to meter at all.
        bool meas;
        uint64_t eng_wall0, eng_cpu0;
        //! The device inflight meter's samples at execute()'s start (--read-meter with --log-detail).
        bool crit_meas;
        ReadMeter::Meters crit0;
        ReadMeter& meter;
        ~TotalUs() {
            const auto t1 = clock::now();
            o.us.pipeline = static_cast<uint32_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
            if (crit_meas) {
                const auto m1 = meter.meters();
                o.us.crit_meter = true;
                o.us.crit_samples = static_cast<uint32_t>(std::min<uint64_t>(m1.samples - crit0.samples, UINT32_MAX));
                for (unsigned k = 0; k < ReadMeter::kBuckets; ++k) {
                    o.us.crit_inflight[k] = static_cast<uint32_t>(std::min<uint64_t>(m1.inflight[k] - crit0.inflight[k],
                                                                           UINT32_MAX));
                }
            }
            // Only a block that reached its success return has a teardown to report. One
            // that fell back keeps the re-run's (it was assigned into `out`), and the
            // total here covers both runs, as it always has.
            if (leaving != clock::time_point{}) {
                o.us.teardown = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(t1 - leaving).count());
            }
            if (!faults_closed) {
                o.majflt.total = faults_between(faults0, faults.sample());
                o.majflt.engine = faults_between(thread_faults0, major_faults(false));
                FaultProbe::close_io(o.io, rbytes0, faults.rbytes());
            }
            // The engine class's off-CPU time: this thread's own wall minus its own CPU
            // over all of execute() (its faults are majflt.engine, closed above -- the
            // totals here cover a re-run too, as those do). Off-CPU is clipped.
            if (meas) {
                const uint64_t wall1 = steady_wall_ns(), cpu1 = thread_cpu_ns();
                const uint64_t wall = wall1 >= eng_wall0 ? wall1 - eng_wall0 : 0;
                const uint64_t cpu = cpu1 >= eng_cpu0 ? cpu1 - eng_cpu0 : 0;
                o.attrib.engine_off_us = static_cast<uint32_t>(
                    std::min<uint64_t>(wall >= cpu ? (wall - cpu) / 1000 : 0, UINT32_MAX));
            }
            o.us.probe = faults.spent_us();
            exit0 = clock::now();
        }
    } total_us{out, t_sync, t_leave, faults, mf_start, mf_thread_start, rb_start, faults_closed, t_exit0, cfg_.log_detail,
               eng_wall0, eng_cpu0, cfg_.read_meter && cfg_.log_detail,
               cfg_.read_meter && cfg_.log_detail ? read_meter_.meters() : ReadMeter::Meters{}, read_meter_};

    // Step 1. The Engine API contract, not an optimisation: a payload whose
    // parent we do not have is SYNCING, which is exactly what a consensus
    // client expects from an execution layer that is behind.
    if (block.header.number != head_.number + 1 || block.header.parent_hash != head_.hash) {
        out.status = Outcome::Status::kSyncing;
        return out;
    }
    // The previous commit has landed and the parent matches: only now does this block's frame open.
    if (dbtrace::enabled()) dbtrace::begin_block(block.header.number, block.header.hash(), block.header.gas_used, db_t0);

    try {
        // --front-overlap: the pass joins its decode here (the transactions
        // move into the block where the senders used to be recovered, below).
        // Nothing before the join touches a transaction but the count.
        const size_t tx_count = front != nullptr ? front->n() : block.transactions.size();
        // Same count the VALID line prints.
        dbtrace::note_txs(static_cast<uint32_t>(tx_count > 0xFFFFFFFFull ? 0xFFFFFFFFull : tx_count));
        if (front != nullptr) {
            front->wait_hashes();
            if (front->failed()) {
                // Unreachable from the engine API (a failed decode is answered
                // before the block reaches here); kInternalError keeps a caller
                // that skips that check from executing a half-decoded block.
                out.status = Outcome::Status::kInternalError;
                out.internal = Error::kBadSnapshot;
                return out;
            }
        }
        // The flat cache's reader for everything this block reads, noted BEFORE the
        // snapshot is opened (see FlatCache): refresh_head() has tagged the cache with
        // the head this block executes on, and no commit can land until the block is done.
        const FlatCache::Reader flat_reader = flat_cache_.reader();
        // What this block builds that is costly to free -- the snapshot, the state, the node cache, the reuse
        // table, ... -- is in `held`, a heap object that goes out of scope after every local below. On the
        // success path (held.defer(), at the end) it is handed to the reaper and freed after VALID has been
        // answered; on every other exit it is destroyed right there, as the locals were. The names below are
        // references into it.
        assert(!plan.on_overlay() || !commit_.joinable());  // the overlay is complete only once the last commit is joined
        HeldBlock held{db_, reaper_.get(), out.us.reap_inline, plan.on_overlay()};
        // A read snapshot, not a write transaction: nothing is written until
        // the block has been executed and its root verified, and by then the
        // write set is self-contained and can be committed by another thread.
        auto& w = held->w;
        if (!w) {
            out.status = Outcome::Status::kInternalError;
            out.internal = w.error();
            return out;
        }
        const auto t_rd = clock::now();

        const bool fixed_off = cfg_.fixed_off_path_random ? fixed_off_arm(block.header.number) : cfg_.fixed_off_path;
        if (cfg_.fixed_off_path_random) out.fixed_off_arm = fixed_off;
        if (fixed_off) {
            // The previous block's commit was joined above: nothing reads the old contents any more.
            auto old = std::make_unique<RetiredRecorders>();
            std::swap(recorder_, old->recorder);
            std::swap(bal_recorder_, old->bal_recorder);
            std::swap(sink_, old->sink);
            held->retired = std::move(old);
        } else {
            recorder_.reset();
            bal_recorder_.reset();
            sink_.reset();
        }
        const auto t_rs = clock::now();

        // Every value the recorder sees is as of the parent block.
        auto& backend = held->backend.emplace(db_, *w, cfg_.verify_account_trie);
        backend.set_read_meter(&read_meter_);  // the device inflight meter samples the serial pass's lookups
        backend.set_flat_cache(flat_reader);
        // --read-memo: off on the overlay and in a re-run; no putter of the last block is alive (joined at its hand-over).
        if (read_memo_) {
            const bool arm = cfg_.read_memo_random ? read_memo_arm(block.header.number) : cfg_.read_memo;
            if (cfg_.read_memo_random) out.read_memo_arm = arm;
            if (arm && !no_reuse_once_ && !plan.on_overlay()) {
                read_memo_->begin(w->id());
                backend.set_memo_reader(read_memo_.get());
            } else {
                read_memo_->end();
            }
        }
        // --log-detail (§1.7.3): the serial backend's cold reads join the block's histogram
        // when the exec stretch closes (below, at the read counts).
        backend.set_detail(cfg_.log_detail);

        auto& empty_blob = held->empty_blob;
        empty_blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
        auto& state = held->state.emplace(std::span<uint8_t>{empty_blob.data(), empty_blob.size()});
        if (!state.sanitize()) {
            out.status = Outcome::Status::kInternalError;
            out.internal = Error::kWitnessIncomplete;
            return out;
        }
        state.attach_host(backend, recorder_);
        state.set_probe_meter(cfg_.log_detail);  // the rebase lap's split rides the detail line
        // --rebase-acct: the block's arm, before its first read; random draws by the number.
        const bool rebase_acct = cfg_.rebase_acct_random ? rebase_acct_arm(block.header.number) : cfg_.rebase_acct;
        if (cfg_.rebase_acct || cfg_.rebase_acct_random) out.rebase_acct_arm = rebase_acct;
        state.set_rebase_acct(rebase_acct);
        // --loop-code-ref: the block's arm, before its first code read; random draws by the number.
        const bool loop_code_ref = cfg_.loop_code_ref_random ? loop_code_ref_arm(block.header.number) : cfg_.loop_code_ref;
        if (cfg_.loop_code_ref || cfg_.loop_code_ref_random) out.loop_code_ref_arm = loop_code_ref;
        state.set_code_ref(loop_code_ref);

        // Ancestors, for BLOCKHASH and for check_root's prev-root lookup. The cache has them from the
        // previous block when its head is this block's parent (ancestor_cache.hpp); otherwise they
        // are read, decoded and hashed here, as they always were.
        const auto t_anc = clock::now();
        out.us.begin_read = us_between(t_setup, t_rd);
        out.us.reset = us_between(t_rd, t_rs);
        out.us.state = us_between(t_rs, t_anc);
        out.us.setup = us_between(t_setup, t_anc);
        AncestorCache::How anc_how{};
        held->anc_set = ancestor_cache_.for_head(db_, *w, block.header.number - 1, block.header.parent_hash, anc_how);
        const std::shared_ptr<const AncestorSet>& anc_set = held->anc_set;
        const std::vector<BlockHeader>& ancestors = anc_set->headers;
        if (ancestors.empty()) {
            out.status = Outcome::Status::kInternalError;
            out.internal = Error::kNotFound;  // the parent header must be stored
            return out;
        }
        // What insert_header(h) did for each, from the hashes already computed: every header is
        // answerable by read_header (the header check asks for the parent, the root check for its
        // state root) and BLOCKHASH has its entry. `headers` and `hashes` are parallel.
        for (size_t i = 0; i < ancestors.size(); ++i) state.insert_header(ancestors[i], entry_hash(anc_set->hashes[i]));
        if (cfg_.ancestor_cache && anc_how == AncestorCache::How::kRebuilt) {
            // Once at start, and after an unwind, a reorg or a catch-up: the only trace of the cache in
            // the log, since a hit takes no time to speak of.
            sys_println(std::string{"{\"ancestor_cache\":{\"rebuilt\":"} + std::to_string(block.header.number - 1) +
                        ",\"headers\":" + std::to_string(ancestors.size()) + ",\"chained\":" +
                        (anc_set->chained ? "true" : "false") + ",\"us\":" +
                        std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(clock::now() - t_anc).count()) +
                        "}}");
        }

        // Sender recovery is lazy and serial inside execution: one ECDSA
        // recovery per transaction, on the executing thread, as each is
        // reached. The signatures are independent, so recover them first on
        // every core; execution then finds the senders cached.
        const auto t_snd = clock::now();
        out.us.ancestors = us_between(t_anc, t_snd);
        // The speculation's header check, taken out of the guard below so that
        // --front-overlap can run it beside the senders' wait: it reads the
        // state and the parent's gas limit and writes nothing the serial pass
        // would see, and nothing between here and the guard touches either
        // (the workers start after the guard). Its limits come with it, for
        // the same reason. Joined at the guard; the destructor joins on any
        // other way out. Without the pass the check runs where it always did,
        // inline, and this job stays empty.
        const bool spec_possible = cfg_.prewarm_threads > 1 && tx_count >= 4 &&
                                   ancestors.back().number + 1 == block.header.number;
        const bool hdr_async = front != nullptr && spec_possible;
        const auto t_hdr = clock::now();
        struct HeaderJob {
            std::thread t;
            bool ok{false};  //!< rules found and the header passed
            bool threw{false};  //!< the check threw: kInternalError, as the inline check's throw answers
            std::optional<SpecLimits> lim;
            std::atomic<int64_t> wall_ns{0};
            void join() {
                if (t.joinable()) t.join();
            }
            ~HeaderJob() { join(); }
        } hdr_job;
        if (hdr_async) {
            const uint64_t parent_gas_limit = ancestors.back().gas_limit;
            auto work = [this, &hdr_job, &block, &state, parent_gas_limit, t_hdr] {
                try {
                    const auto rules = silkworm::protocol::rule_set_factory(*cfg_.chain);
                    hdr_job.ok = rules != nullptr &&
                                 rules->validate_block_header(block.header, state,
                                                              /*with_future_timestamp_check=*/false) ==
                                     silkworm::ValidationResult::kOk;
                    if (hdr_job.ok) hdr_job.lim = spec_limits(block.header, parent_gas_limit, *cfg_.chain);
                } catch (...) {
                    // The inline check's throw reaches execute()'s catch, which
                    // answers kInternalError (kDbIo); a thread's cannot, so it
                    // is mapped to the same answer where the job is joined.
                    hdr_job.ok = false;
                    hdr_job.threw = true;
                }
                hdr_job.wall_ns.store(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - t_hdr).count(),
                    std::memory_order_release);
            };
            try {
                hdr_job.t = std::thread([this, work] {
                    leave_engine_cpu(cfg_.engine_cpu);  // not the engine's pin: beside the senders, not on its core
                    work();
                });
            } catch (...) {
                work();  // no thread to be had: the engine thread checks here, as it always did
            }
        }
        // --front-overlap: the pass has had the senders since arrival -- the
        // whole front decode ran beside the header work above (and before that,
        // beside the payload's parse). This wait is what is left of it: a
        // serial pass that starts as soon as the senders are in. Every sender
        // is cached here, as the loop below would have left them, and exactly
        // one task ever wrote one (FrontPass): the same single-writer rule the
        // loop below exists for. With no pass, recover them here, on the pool,
        // as always. Always, not only for large blocks: the serial execution
        // can now start while speculative workers still run, and
        // Transaction::sender() caches its result without a lock -- every
        // sender must be cached before two threads can reach the same
        // transaction.
        if (front != nullptr) {
            front->wait();
            block.transactions = front->take_txs();
            out.us.front = static_cast<uint32_t>(std::max<int64_t>(0, front->wall_us()));
            if (cfg_.p4_certain || cfg_.p4_certain_random) out.certain_arm = front->certain();
            if (cfg_.pool_senders || cfg_.pool_senders_random) {
                out.pool_senders_arm = front->pool_senders();
                out.us.pool_sender_hits = static_cast<uint32_t>(front->pool_sender_hits());
                out.us.pool_sender_bad = front->pool_sender_bad();
            }
        } else if (block.transactions.size() >= 2) {
            const unsigned nthreads = std::min<unsigned>(
                pool_threads_->size(), std::min<unsigned>(24u, static_cast<unsigned>(block.transactions.size())));
            std::atomic<size_t> next{0};
            if (cfg_.sender_batch_hash) {
                pool_threads_->parallel_for(nthreads, [&](unsigned) {
                    // --sender-batch-hash: the signing RLPs are hashed in
                    // 4-way batches of equal-length lanes (the AVX2 keccak;
                    // recover_senders hashes unequal lanes scalar), the
                    // recoveries stay the scalar libsecp256k1 calls; each
                    // thread claims a chunk of four at a time, and a chunk
                    // whose senders the pool already stamped contributes less.
                    for (;;) {
                        const size_t i = next.fetch_add(4);
                        if (i >= block.transactions.size()) break;
                        const size_t n = std::min<size_t>(4, block.transactions.size() - i);
                        silkworm::Transaction* txs[4];
                        for (size_t k = 0; k < n; ++k) txs[k] = &block.transactions[i + k];
                        silkworm::Transaction::recover_senders(txs, n);
                    }
                });
            } else {
                pool_threads_->parallel_for(nthreads, [&](unsigned) {
                    // The default: one transaction per claim, one sender()
                    // call each.
                    for (;;) {
                        const size_t i = next.fetch_add(1);
                        if (i >= block.transactions.size()) break;
                        (void)block.transactions[i].sender();
                    }
                });
            }
        }
        const auto t_note = clock::now();
        out.us.senders = us_between(t_snd, t_note);
        // The pool takes its mutex here: no Micros stretch covers it (Micros::pool_note).
        if (pool_ != nullptr) pool_->note_senders(block);

        // Speculative pre-execution. The serial execution below was measured
        // at ~70 % waiting on mdbx: ~2,700 flat-state lookups per block, each
        // a page-cache miss on a 131 GB table. Which keys a block reads is not
        // known until it runs -- so run it first, in parallel, against the
        // parent state, and throw the results away. Each worker gets its own
        // snapshot, state and EVM, and the transactions of one sender stay on
        // one worker in order (so their nonces chain and the later ones are
        // not rejected before they read anything). What the workers read is
        // then in memory for the real execution, and the keys they touched
        // give the trie paths to prefetch while it runs.
        const uint64_t mf_pre = faults.sample();
        const auto t_pre = clock::now();
        dbtrace::mark(dbtrace::kMarkSpec);
        out.us.pool_note = us_between(t_note, t_pre);
        // The pass itself (spec_pass.hpp): the workers, their launcher, the barrier and the re-speculation's
        // threads are all members of it, and it is `held`'s last member -- its destructor joins the threads
        // before anything they read is destroyed, which execute()'s LauncherGuard/RespecGuard used to enforce
        // by declaration order (step 16b). What it reads of the pipeline is bound here, at the same spot the
        // locals used to be declared.
        auto& sp = held->spec_pass.emplace(&prewarm_launcher_, &respec_launcher_, cfg_, db_, *pool_threads_,
                                           respec_pool_.get(), block, flat_reader, out,
                                           shared_nodes_.enabled() ? &shared_nodes_ : nullptr, skip_prewarm_,
                                           held->spec_jobs, held->spec_chains, held->node_cache, held->reuse_table,
                                           held->warm_queue, held->warm_late_queue, held->respec, cap_adapt_,
                                           held->anc_set, plan.on_overlay() ? db_.overlay() : nullptr);
        if (read_memo_ && read_memo_->open()) sp.read_memo = read_memo_.get();
        if (cfg_.log_detail) {
            for (const auto& tx : block.transactions) {
                if (tx.to) sp.stat_bloom.add(*tx.to);
                if (const auto s = tx.sender()) sp.stat_bloom.add(*s);
            }
            backend.set_static(&sp.stat_bloom);
        }
        if (cfg_.spec_scout != Config::Scout::kOff && certain_ != nullptr && block.header.number != 0) {
            const ScoutAuto sa = ScoutAuto::unpack(scout_auto_.load(std::memory_order_relaxed));
            switch (cfg_.spec_scout) {
                case Config::Scout::kOn: sp.scout = true; break;
                case Config::Scout::kRandom: sp.scout = scout_arm(block.header.number); break;
                case Config::Scout::kAuto: sp.scout = sa.on; break;
                case Config::Scout::kOff: break;
            }
            sp.scout_pool = certain_.get();
            // --scout-miss-budget random: its own salt, so the budget arm pairs independently of the scout's.
            sp.scout_miss_budget = cfg_.spec_scout_miss_budget_random
                                       ? (scout_budget_arm(block.header.number) ? 16u : 0u)
                                       : cfg_.spec_scout_miss_budget;
            out.us.scout_budget = sp.scout_miss_budget;
            if (cfg_.spec_scout != Config::Scout::kOn) out.scout_arm = sp.scout;
            out.us.scout_ewma_us = sa.ewma_us;
        }
        auto& spec_jobs = held->spec_jobs;  // the workers' read set, consumed by the prefetch below
        // Nodes the warming threads read go straight into the per-block
        // cache (sharded; no merge).
        auto& node_cache = held->node_cache;
        node_cache.reserve(16384);
        if (cfg_.warm_join_meter) held->wjm.emplace();
        prefetch::WarmJoinMeter* const wjm = held->wjm ? &*held->wjm : nullptr;
        node_cache.set_join_meter(wjm);
        sp.wjm = wjm;
        sp.nocap = nocap_ahead_.get();
        // The workers run before the payload has been validated, so only a block
        // that can still be valid is speculated. Its header is judged first, by
        // the check the serial pass makes before anything else: the workers build
        // the EVM's block context from it, and the blob base fee in that context
        // is a series that runs for as long as the excess blob gas lets it (minutes
        // or more, when crafted), so no field of a header is used before it has
        // passed. Then its transactions (see SpecLimits): one the serial pass
        // would reject before executing anything gets the serial pass alone, at
        // once. The limits come from the parent's header, which must be the one
        // stored for the block's parent.
        bool speculate = spec_possible;
        std::optional<SpecLimits> spec_lim;
        if (speculate) {
            if (hdr_async) {
                // The check ran beside the senders' wait; what is left here is
                // the join, and what the transaction admission below makes of
                // the result. (hdr_job.lim is present exactly when ok.)
                hdr_job.join();
                out.us.hdr = static_cast<uint32_t>(hdr_job.wall_ns.load(std::memory_order_acquire) / 1000);
                if (hdr_job.threw) {
                    out.status = Outcome::Status::kInternalError;
                    out.internal = Error::kDbIo;
                    return out;
                }
                speculate = hdr_job.ok;
                spec_lim = std::move(hdr_job.lim);
            } else {
                const auto t_hdr_in = clock::now();
                const auto header_rules = silkworm::protocol::rule_set_factory(*cfg_.chain);
                speculate = header_rules != nullptr &&
                            header_rules->validate_block_header(block.header, state,
                                                                /*with_future_timestamp_check=*/false) ==
                                silkworm::ValidationResult::kOk;
                if (speculate) {
                    spec_lim = spec_limits(block.header, ancestors.back().gas_limit, *cfg_.chain);
                }
                out.us.hdr = us_between(t_hdr_in, clock::now());
            }
            for (size_t i = 0; speculate && i < block.transactions.size(); ++i) {
                speculate = spec_lim->admits(block.transactions[i]);
            }
        }
        // Per-transaction captures of the speculative pass, for the serial
        // pass to validate (shadow) or apply.
        auto& reuse_table = held->reuse_table;
        // Not on Amsterdam: zilkworm's ExecutionProcessor::execute_transaction does that fork's per-transaction
        // bookkeeping (the EIP-8037 gas dimensions, the EIP-7928 access list's records and index), which an applied
        // capture would skip. The speculative pass still warms; the serial pass executes every transaction.
        const evmc_revision rev = cfg_.chain->revision(block.header.number, block.header.timestamp);
        const bool reuse_fork_ok = rev < EVMC_AMSTERDAM;
        const bool bal_on = cfg_.bal_on(rev);
        if (cfg_.reuse_mode != 0 && !no_reuse_once_ && speculate && reuse_fork_ok) {
            reuse_table.emplace(block.transactions.size(), cfg_.reuse_mode == 2 ? silkworm::ReuseTable::Mode::kApply
                                                                                : silkworm::ReuseTable::Mode::kShadow);
            // --log-detail (§1.7.2): the awaited-capture figures, and which transactions the
            // pool had stamped (the engine API's marks for this block; null elsewhere).
            reuse_table->meas = cfg_.log_detail;
            reuse_table->never_meter = cfg_.log_detail && cfg_.never_meter;
            if (reuse_table->never_meter) reuse_table->enable_never_meter();
            reuse_table->pool_stamped = pool_stamped;
            reuse_table->rebase_acct = rebase_acct;  // the state's arm, for the capture commit
            if (cfg_.log_detail) reuse_table->enable_race_meter();
            if (race_cover_on() && cfg_.log_detail) {
                // Z6M_RACE_COVER: the serial backend's mdbx answers, by transaction. Behind --log-detail too
                // (a measurement mode), never an inherited env on a timed live node.
                reuse_table->cover.keys.resize(block.transactions.size() + 2);
                backend.set_cold_keys(&reuse_table->cover);
            }
        }
        auto& warm_queue = held->warm_queue;  // engaged when the warming is shared (SpecPass::launch)
        auto& spec_chains = held->spec_chains;
        if (speculate) {
            // The pass: the block's sender chains, the workers set on the pool by the launcher thread, and
            // the barrier wait -- released when every worker has run, or at the cap (the race).
            sp.launch(*spec_lim, t_pre, io_w);
            if (sp.stream_ring) {  // --warm-stream: the pass's own runs feed the ring
                backend.set_key_tap(&*sp.stream_ring);
                sp.stream_tapped = &backend;
            }
        }
        // The speculative read set's trie paths are prefetched while the real
        // execution runs; the fold's own prefetch below then only has the
        // difference left to pull.
        const uint64_t mf_run = faults.sample();
        const auto t_run = clock::now();
        // --log-detail: the serial pass starts here; the re-exec rows' arrival times count from it.
        if (cfg_.log_detail && reuse_table) reuse_table->arr_t0_ns = t_run.time_since_epoch().count();
        dbtrace::mark(dbtrace::kMarkSerial);
        dbtrace::set_role_now(dbtrace::kRoleEngineSerial);
        {
            const bool launched = sp.t_launch1 != clock::time_point{};
            out.us.prewarm = us_between(t_pre, t_run);
            out.us.spec_setup = us_between(t_pre, launched ? sp.t_launch0 : t_run);
            out.us.launch = launched ? us_between(sp.t_launch0, sp.t_launch1) : uint32_t{0};
            out.us.spec_wait = launched ? us_between(sp.t_launch1, t_run) : uint32_t{0};
            out.majflt.spec = faults_between(mf_pre, mf_run);
        }
        for (const auto& a : cfg_.preload) {
            (void)state.get_balance(a);  // materializes through the DB
        }
        for (const auto& [a, k] : cfg_.preload_storage) {
            (void)state.read_storage(a, k);
        }

        // Step 5. check_state_root=false: the root check happens below, where
        // the sink is attached and the result is inspectable.
        auto& chain = held->chain.emplace(state, *cfg_.chain, cfg_.genesis);
        if (bal_on) {
            bal_recorder_.begin(state, block);
            chain.set_access_observer(&bal_recorder_);
        }
        if (reuse_table) {
            chain.set_reuse(&*reuse_table);
            reuse_table->serial_meter = cfg_.serial_meter;
            reuse_table->ser.probe = &serial_backend_reads;
            reuse_table->ser.probe_ctx = &backend;
        }
        // The receipts root and the logs bloom, computed off this thread
        // (core/execution/defer.hpp): the serial pass posts them at its very
        // end, and they run here on the pool's errand thread while the engine
        // prefetches and folds -- ~0.5 ms of RLP and hashing that used to sit
        // on the engine thread between the serial pass and the root check.
        // finish_deferred() joins them and answers what they found; a guard
        // joins on every other way out, before `held` (which owns the chain
        // and its receipts) goes. Declared after `held` so that it dies
        // first.
        struct DeferredChecks final : silkworm::DeferredJobs {
            ThreadPool& pool;
            std::vector<ThreadPool::ErrandHandle> jobs;
            explicit DeferredChecks(ThreadPool& p) : pool{p} {}
            void post(std::function<void()> fn) override { jobs.push_back(pool.submit(std::move(fn))); }
            void wait() noexcept override {
                for (auto& j : jobs) {
                    if (j != nullptr) j->wait();
                }
                jobs.clear();
            }
        } deferred_checks{*pool_threads_};
        chain.set_deferred(&deferred_checks);
        // Joins the posted checks on every way out, and once explicitly where
        // the answer depends on them: before the root check (the checks'
        // order as execute_block ran them is kept -- a receipts-root failure
        // is found before the state root's), and before a re-run resets what
        // they read.
        auto finish_deferred = [&chain, &deferred_checks]() noexcept {
            if (const auto derr = chain.finish_deferred_checks(); derr != silkworm::ValidationResult::kOk) {
                return derr;
            }
            deferred_checks.wait();
            return silkworm::ValidationResult::kOk;
        };
        // Re-speculation (respec.hpp, SpecPass::respec_plan): the transactions whose first capture the serial pass
        // would find stale are run again, on threads of their own, against the state the earlier ones are predicted
        // to leave, while the serial pass goes on through the ones before them. It needs every first capture (the
        // workers have all run; with the race it plans on the ones that have published -- the runs it starts for the
        // rest are wasted, never wrong). The sweep that predicts is on this thread, before the serial pass starts --
        // the serial pass starts
        // with the whole plan made: a prediction is never late, and round two never waits for one (--respec-late-sweep
        // lifts the first half: the plan sweeps to the end here, and the sweep kept going beside the pass predicts
        // the captures that publish after it as they come).
        silkworm::RespecRun* respec = sp.respec_plan();
        sp.arm_nocap();
        if (nocap_ahead_fault_for_test.load(std::memory_order_relaxed) && nocap_ahead_fault_for_test.exchange(false)) {
            if (cfg_.test_hooks != nullptr && cfg_.test_hooks->nocap_ahead_hold_us != 0) {
                std::this_thread::sleep_for(std::chrono::microseconds{cfg_.test_hooks->nocap_ahead_hold_us});
            }
            throw std::bad_alloc{};
        }
        // Declared after `held`: gone before the state it watches.
        std::optional<EarlyFolds> early;
        const bool early_rwo = plan.root_writes_only && !recorder_.over_budget();
        const bool fold_warm =
            cfg_.fold_warm || (cfg_.fold_warm_random && fold_warm_arm(block.header.number));
        if (cfg_.early_storage_fold) {
            out.us.early_fold_mode = 2;  // asked for, not running
            const unsigned fold_threads_now =
                no_reuse_once_ ? 0u : std::min(parallel_folds_setting().load(), pool_threads_->size());
            if (early_pool_ && fold_threads_now > 0 && reuse_table && early_rwo && state.host_backed() &&
                sink_.fork() != nullptr) {
                const TestHooks* const eth = cfg_.test_hooks;
                const bool parts = cfg_.fold_parts_random ? fold_parts_arm(block.header.number) : cfg_.fold_parts;
                if (cfg_.fold_parts || cfg_.fold_parts_random) out.fold_parts_arm = parts;
                if (cfg_.fold_warm || cfg_.fold_warm_random) out.fold_warm_arm = fold_warm;
                early.emplace(EarlyFolds::Env{
                    *early_pool_,
                    [this, &node_cache, on_overlay = plan.on_overlay()] { return open_early_backend(db_, on_overlay, node_cache); },
                    state, *reuse_table, block.transactions.size(), &sink_,
                    eth != nullptr && eth->early_fold_first_write, eth != nullptr ? eth->early_fold_delay_us : 0u,
                    cfg_.engine_cpu, eth != nullptr && eth->early_fold_wrong_root, parts, &backend,
                    eth != nullptr && eth->early_fold_unclean_for_test, eth != nullptr && eth->early_fold_hold_for_test});
                early->begin();
                chain.set_applied_observer(&*early);
                out.us.early_fold_mode = 1;
            }
        }
        DoubleRead dbl;
        if (cfg_.p4_double_read) backend.set_double_read(&dbl);
        const auto t_ins0 = clock::now();
        const auto err = chain.insert_block(block, /*check_state_root=*/false);
        const auto t_ins1 = clock::now();
        backend.set_double_read(nullptr);
        chain.set_applied_observer(nullptr);
        backend.set_cold_keys(nullptr);  // Z6M_RACE_COVER: the runs above are the real run's; nothing after is
        if (early) early->finish_loop();
        if (early && cfg_.test_hooks != nullptr && cfg_.test_hooks->early_fold_settle) early->settle();
        // The serial pass is over: what the re-speculation has not run is of no use, and its threads must be gone before
        // anything they read (the table, the block, which a re-run moves) is touched again.
        const auto t_stop = std::chrono::steady_clock::now();
        sp.stop_respec();
        const auto stop_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - t_stop).count();
        if (respec != nullptr) respec->finish();
        const auto t_stop1 = clock::now();
        out.us.xt_pre_us = us_between(t_run, t_ins0);
        out.us.xt_insert_us = us_between(t_ins0, t_ins1);
        out.us.xt_respec_us = us_between(t_ins1, t_stop1);
        out.us.dbl_n = static_cast<uint32_t>(std::min<uint64_t>(dbl.n, UINT32_MAX));
        out.us.dbl_first_us = static_cast<uint32_t>(std::min<uint64_t>(dbl.first_ns / 1000, UINT32_MAX));
        out.us.dbl_second_us = static_cast<uint32_t>(std::min<uint64_t>(dbl.second_ns / 1000, UINT32_MAX));
        if (race_cover_on() && cfg_.log_detail && reuse_table && !reuse_table->cover.keys.empty()) {
            // Z6M_RACE_COVER, off the clock and after the pass: each transaction whose real run read at least
            // 100 cold keys runs again as a placeholder scout on the block's pre-state, and the keys it touches
            // are compared with the keys the real run read. The rows are (tx, real, found, touched).
            // A throw here is the meter's own: the block's answer stands as it was.
            try {
                const auto rules_c = silkworm::protocol::rule_set_factory(*cfg_.chain);
                size_t heavy = 0, real_tot = 0, found_tot = 0, touch_tot = 0;
                const uint64_t cover_us0 = steady_wall_ns();
                std::string rows;
                std::unordered_set<CoverKey, CoverKeyHash> real_set, touch_set;
                std::vector<::silkworm::ColdRead> touch;
                for (size_t i = 0; rules_c != nullptr && i < block.transactions.size(); ++i) {
                    // The real run's cold keys: the pass's own reads (no capture) and the worker's, which the
                    // hook's cold log records into the capture.
                    real_set.clear();
                    for (const auto& k : reuse_table->cover.keys[i + 1]) {
                        real_set.insert(CoverKey{k.kind, k.addr, k.key});
                    }
                    for (const auto& k : reuse_table->slot(i).cold) {
                        real_set.insert(CoverKey{k.kind, k.addr, k.key});
                    }
                    if (real_set.size() < 100) continue;
                    touch.clear();
                    auto blob_c = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
                    ::zilkworm::DirectState state_c{std::span<uint8_t>{blob_c.data(), blob_c.size()}};
                    if (!state_c.sanitize()) continue;
                    PlaceholderBackend backend_c{db_, *w, touch};
                    CoverNullSink sink_c;
                    state_c.attach_host(backend_c, sink_c);
                    for (size_t a = 0; a < ancestors.size(); ++a) {
                        state_c.insert_header(ancestors[a], entry_hash(anc_set->hashes[a]));
                    }
                    silkworm::ExecutionProcessor proc_c{block, *rules_c, state_c, *cfg_.chain};
                    silkworm::Receipt receipt_c;
                    proc_c.execute_transaction(block.transactions[i], receipt_c);
                    touch_set.clear();
                    for (const auto& k : touch) touch_set.insert(CoverKey{k.kind, k.addr, k.key});
                    size_t found = 0;
                    for (const auto& k : touch_set) found += real_set.count(k);
                    ++heavy;
                    real_tot += real_set.size();
                    found_tot += found;
                    touch_tot += touch_set.size();
                    rows += (heavy == 1 ? "[" : ",[") + std::to_string(i) + "," +
                            std::to_string(real_set.size()) + "," + std::to_string(found) + "," +
                            std::to_string(touch_set.size()) + "]";
                }
                if (heavy != 0) {
                    sys_println(std::string{"{\"race_cover\":{\"block\":"} + std::to_string(block.header.number) +
                                ",\"heavy\":" + std::to_string(heavy) + ",\"real\":" + std::to_string(real_tot) +
                                ",\"found\":" + std::to_string(found_tot) + ",\"touch\":" + std::to_string(touch_tot) +
                                ",\"us\":" + std::to_string((steady_wall_ns() - cover_us0) / 1000) + ",\"rows\":[" + rows +
                                "]}}");
                }
            } catch (...) {
            }
        }
        if (reuse_table) {
            const auto& rs = reuse_table->stats;
            out.reuse_used = true;
            // The re-speculation's class is complete here: its threads were joined above
            // (§1.7.1). Nothing copied with --log-detail off.
            if (cfg_.log_detail) {
                out.attrib.respec_mf =
                    static_cast<uint32_t>(std::min<uint64_t>(sp.k_respec.mf.load(std::memory_order_relaxed), UINT32_MAX));
                out.attrib.respec_off_us = static_cast<uint32_t>(
                    std::min<uint64_t>(sp.k_respec.off_ns.load(std::memory_order_relaxed) / 1000, UINT32_MAX));
            }
            out.reuse_ready = rs.ready;
            out.reuse_valid = rs.valid;
            out.reuse_conflict = rs.conflict;
            out.reuse_mismatch = rs.mismatch;
            out.reuse_applied = rs.applied;
            out.us.spec_exec_missing = reuse_table->stats.missing;
            out.us.spec_await1_us =
                static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_waited_us, UINT32_MAX));
            // The race's waits beside the budgeted ones (--spec-race-reexec-max-gas): on a capture a worker was
            // making, on a queued one too heavy to execute at once, and how many of the waits fell back to the
            // pass's own execution -- with, of the running waits, the ones the safety cap ended (a mark that
            // outlived its worker: a bug).
            out.us.spec_race_run_n =
                static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_run_waits, UINT32_MAX));
            out.us.spec_race_run_us =
                static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_run_waited_us, UINT32_MAX));
            out.us.spec_race_queued_n =
                static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_queued_waits, UINT32_MAX));
            out.us.spec_race_fallback_n =
                static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_fallbacks, UINT32_MAX));
            out.us.spec_race_run_caps =
                static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_run_caps, UINT32_MAX));
            if (reuse_table->serial_race) {
                const auto& sr = reuse_table->srace;
                out.srace = Outcome::SerialRace{sr.n, sr.ser, sr.wkr, sr.tie, sr.dropped.load(std::memory_order_relaxed),
                                                     sr.ser_us, sr.wkr_us};
            }
            if (reuse_table->pa_armed) {
                const auto& a = reuse_table->ahead;
                constexpr auto r = std::memory_order_relaxed;
                out.pa = Outcome::PassAhead{a.walks.load(r), a.ran.load(r), a.kept.load(r), a.gas.load(r), a.late.load(r),
                                            a.behind.load(r), a.held, a.failed, a.busy_us.load(r)};
            }
            if (reuse_table->wn_armed) {
                const auto& nw = reuse_table->never_walk;
                constexpr auto r = std::memory_order_relaxed;
                out.wn = Outcome::WalkerNever{nw.ran.load(r), nw.held, nw.failed, nw.late.load(r), nw.redo.load(r),
                                              nw.busy_us.load(r), nw.gas.load(r)};
            }
            // --log-detail (§1.7.2): what each waited-for capture's own run cost, over the
            // block's race waits. Nothing read at the waits with the flag off.
            if (cfg_.log_detail) {
                out.race_tx.n = reuse_table->race_tx.n;
                out.race_tx.stamped = reuse_table->race_tx.stamped;
                out.race_tx.wall_us =
                    static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_tx.wall_us, UINT32_MAX));
                out.race_tx.wall_max_us =
                    static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_tx.wall_max_us, UINT32_MAX));
                out.race_tx.cpu_us =
                    static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_tx.cpu_us, UINT32_MAX));
                out.race_tx.majflt =
                    static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_tx.majflt, UINT32_MAX));
                out.race_tx.db_n =
                    static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_tx.db_n, UINT32_MAX));
                out.race_tx.db_us =
                    static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_tx.db_us, UINT32_MAX));
                out.race_tx.db_us_max =
                    static_cast<uint32_t>(std::min<uint64_t>(reuse_table->race_tx.db_us_max, UINT32_MAX));
                // The last awaited transaction's worker began this long after execute() began
                // (eng_wall0, the engine class's entry sample, is the block's start in the same clock).
                const uint64_t t0_ns = reuse_table->race_tx.last_t0_ns;
                out.race_tx.start_us =
                    t0_ns >= eng_wall0 && eng_wall0 != 0
                        ? static_cast<uint32_t>(std::min<uint64_t>((t0_ns - eng_wall0) / 1000, UINT32_MAX))
                        : 0;
                out.race_tx.gas = reuse_table->race_tx.last_gas;
                out.race_tx.gas_used = reuse_table->race_tx.last_gas_used;
                out.pub_us.resize(reuse_table->size());
                for (size_t i = 0; i < out.pub_us.size(); ++i) out.pub_us[i] = reuse_table->pub_us(i);
                out.reexec_tx = rs.rx_tx;
                out.never_meter = reuse_table->never_meter;
                out.race_rows = rs.race_rows;
                out.raced_rows = rs.raced_rows;
            }
            out.reuse_first_mismatch = rs.first_mismatch;
            out.us.ser = serial_figures(reuse_table->ser);
            // The rebase lap's split (DirectState's probe meter, ns -> us like serial_figures).
            out.us.ser.slot_note = static_cast<uint32_t>(std::min<uint64_t>(state.probe_slot_note_ns() / 1000, UINT32_MAX));
            out.us.ser.slot_notes = state.probe_slot_notes();
            out.us.ser.code_copy = static_cast<uint32_t>(std::min<uint64_t>(state.probe_code_copy_ns() / 1000, UINT32_MAX));
            out.us.ser.code_copies = state.probe_code_copies();
            out.us.ser.mark_ns = serial_mark_ns_;
            out.us.ser.reexec_l = rs.reexec_l;
            out.us.ser.reexec_gap1 = rs.reexec_gap1;
            out.us.ser.reexec_r = rs.reexec_r;
            out.us.ser.reexec_nq_never = rs.rx_nq_never;
            out.us.ser.reexec_nq_skipped = rs.rx_nq_skipped;
            out.us.ser.reexec_nq_late = rs.rx_nq_late;
            static_assert(silkworm::ReuseTable::Stats::kRxClasses == std::extent_v<decltype(out.us.ser.rx)>);
            for (unsigned c = 0; c < silkworm::ReuseTable::Stats::kRxClasses; ++c) {
                const auto& f = rs.rx[c];
                auto& o = out.us.ser.rx[c];
                o.n = f.n;
                o.us = static_cast<uint32_t>(std::min<uint64_t>(f.ns / 1000, UINT32_MAX));
                o.gas = static_cast<uint32_t>(std::min<uint64_t>(f.gas, UINT32_MAX));
                o.evm_us = static_cast<uint32_t>(std::min<uint64_t>(f.evm_ns / 1000, UINT32_MAX));
            }
            std::vector<std::pair<uint32_t, std::string>> top;
            for (const auto& [k, n] : rs.conflict_keys) top.emplace_back(n, k);
            std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
            for (size_t i = 0; i < top.size() && i < 4; ++i) {
                if (i) out.reuse_top_conflicts += ' ';
                out.reuse_top_conflicts += top[i].second + "x" + std::to_string(top[i].first);
            }
            if (respec != nullptr && cfg_.log_detail) out.chain_plan = chain_plan_of(*respec, rs);
            if (respec != nullptr) {
                auto& r = out.us.respec;
                auto us = [](uint64_t ns) { return static_cast<uint32_t>(std::min<uint64_t>(ns / 1000, UINT32_MAX)); };
                r.predicted = respec->predicted();
                r.queued = respec->queued();
                r.run = respec->run();
                r.held = rs.r2_held;
                r.failed = rs.r2_failed;
                r.missed = rs.r2_missed;
                r.false_pred = rs.r2_false;
                r.stolen = rs.r2_stolen;
                r.late = rs.r2_late;
                r.fed = rs.r2_fed;
                r.dead = respec->late() + respec->stale() + respec->invalid() + respec->left();
                r.unmodelled = respec->unmodelled();
                r.gas_out = respec->gas_out();
                r.gas_in = respec->gas_in();
                r.heavy = respec->heavy();
                r.stop_us = us(static_cast<uint64_t>(stop_ns));
                r.map_us = us(respec->map_ns());
                r.begin_us = us(respec->begin_ns());  // plan_begin's own: off the path under --respec-plan-begin-early
                r.wait_us = static_cast<uint32_t>(std::min<uint64_t>(reuse_table->round_two_waited_us, UINT32_MAX));  // kept without the meter
                r.check_us = us(reuse_table->ser[silkworm::SerialStats::kRespec].ns);                                // the meter's: 0 without it
                // The grace (--respec-claim-grace-us) and the late sweep (--respec-late-sweep), each beside the figures
                // they change: the grace waits against `stolen`, the late sweep's predictions against `predicted`.
                r.grace_n = rs.r2_grace_n;
                r.grace_claimed = rs.r2_grace_claimed;
                r.grace_us = static_cast<uint32_t>(std::min<uint64_t>(reuse_table->r2_grace_waited_us, UINT32_MAX));
                r.late_txs = respec->late_txs();
                r.late_queued = respec->late_queued();
                r.late_us = us(respec->late_sweep_ns());
                if (respec->sweep_meter()) {  // --sweep-meter: the plan sweep's split, 1 marks it metered
                    r.sw = 1;
                    r.sw_pred_us = us(respec->sw_pred_ns());
                    r.sw_add_us = us(respec->sw_add_ns());
                    r.sw_deps_us = us(respec->sw_deps_ns());
                    r.sw_jobs_us = us(respec->sw_jobs_ns());
                    r.sw_wait_txs = respec->sw_wait_txs();
                    r.sw_wait_us = us(respec->sw_wait_ns());
                }
                if (respec->round3()) {
                    // The third round's own figures, beside the second's (the fields say what each counts).
                    r.r3 = 1;
                    r.r3_predicted = respec->r3_predicted();
                    r.r3_clean = respec->r3_clean();
                    r.r3_queued = respec->r3_queued();
                    r.r3_run = respec->r3_run();
                    r.r3_skipped = respec->r3_skipped();
                    r.r3_held = rs.r3_held;
                    r.r3_applied = rs.r3_applied;
                    r.r3_failed = rs.r3_failed;
                    r.r3_stolen = rs.r3_stolen;
                    r.r3_late = rs.r3_late;
                    r.r3_missed = rs.r3_missed;
                    r.r3_wait_us = static_cast<uint32_t>(std::min<uint64_t>(reuse_table->round_three_waited_us, UINT32_MAX));
                    r.r3_check_us = us(reuse_table->ser[silkworm::SerialStats::kRespec3].ns);
                }
            }
        }
        // --log-detail (§1.7.5): the block's transactions and their speculative runs
        // split by the pool's warmed marks (poolsplit). The workers' per-transaction
        // slots are read only after the launcher has joined them: here, and in the
        // re-run below (which joins before it carries the first run's figures). Reset
        // on every call, so a second call recomputes instead of adding.
        auto note_poolsplit = [&] {
            // A mark vector that does not cover the block is no marks: the split exists
            // on the pool's data, and misclassifying every transaction would say more
            // than it knows. Without a ReuseTable there are no run figures at all, so the
            // object is left unset rather than published with zeros nothing measured.
            if (pool_warmed == nullptr || pool_warmed->size() != tx_count || !cfg_.log_detail || !reuse_table) return;
            auto& ps = out.poolsplit;
            ps = Outcome::PoolSplit{};
            ps.valid = true;
            const size_t slots = std::min<size_t>(tx_count, reuse_table->size());
            for (size_t i = 0; i < tx_count; ++i) {
                const bool warm = i < pool_warmed->size() && (*pool_warmed)[i] != 0;
                uint32_t& n = warm ? ps.pool_n : ps.np_n;
                uint32_t& ran = warm ? ps.pool_ran : ps.np_ran;
                uint32_t& mf = warm ? ps.pool_mf : ps.np_mf;
                uint32_t& cold = warm ? ps.pool_cold_us : ps.np_cold_us;
                if (n < UINT32_MAX) ++n;
                if (i >= slots) continue;
                const auto& m = reuse_table->slot(i).meas;  // the run's thread's own faults and cold-read wait
                if (m.wall_ns == 0) continue;  // no worker ran this slot: the pass, spec_lim, a dropped chain
                if (ran < UINT32_MAX) ++ran;
                mf = static_cast<uint32_t>(std::min<uint64_t>(uint64_t{mf} + m.majflt, UINT32_MAX));
                cold = static_cast<uint32_t>(std::min<uint64_t>(uint64_t{cold} + m.db_us, UINT32_MAX));
                uint32_t& dbn = warm ? ps.pool_db_n : ps.np_db_n;
                dbn = static_cast<uint32_t>(std::min<uint64_t>(uint64_t{dbn} + m.db_n, UINT32_MAX));
            }
        };
        // The block access list's row (Config::record_bal): built from the bal recorder's events and the witness
        // recorder's accounts, encoded (SSZ, RLP) and hashed on a thread of its own, started here for the same reason
        // the fold's parts are -- once the serial pass is done both recorders' account sets are complete, and the fold
        // writes only the witness recorder's node map -- and joined after the check, before the write set's reads can
        // note into the recorder. Declared before the re-run, which joins it before the recorders are reset.
        struct BalJob {
            std::thread thread;
            Bytes row;
            uint32_t us{0};
            void join() noexcept {
                if (thread.joinable()) thread.join();
            }
            ~BalJob() { join(); }
        };
        std::optional<BalJob> bal_job;
        // A capture applied that should not have been is our bug, never the
        // block's: before any verdict, the block runs again from scratch
        // without reuse, and that run's answer is the answer.
        auto rerun_without_reuse = [&](const std::string& why) -> Outcome {
            if (early) early->end();
            (void)finish_deferred();  // its jobs read the receipts, which the re-run refills
            bal_job.reset();  // its thread reads both recorders, which the re-run resets
            sp.stop_respec();  // before the block moves: its threads read it
            sp.spec_cancel.store(true);  // this run's speculation is moot; the re-run speculates for itself
            if (sp.warm_queue) sp.warm_queue->wake();  // threads waiting for paths stop too
            if (sp.warm_late) sp.warm_late->wake();
            sp.join_launcher();
            note_poolsplit();  // the workers are joined: the first run's split (§1.7.5)
            w->abort();  // one read transaction per thread; the re-run opens its own
            if (!plan.on_overlay()) {
                // In the batch the headers above the database's head exist
                // only in the ancestor window: clearing it would send the
                // re-run to read them from a database that does not have
                // them. The window is a chain of overlaid headers, whose
                // hashes commit to each other; it is as trustworthy as the
                // run it came from, and the re-run reads it again like any
                // other block does.
                ancestor_cache_.clear();
            }
            // In the batch the re-run confirms against the overlay, not the
            // database: the unlanded ancestors are in the window and their
            // state rows are in the overlay maps -- the very bytes the flush
            // lands, and the only view of them the database cannot give yet.
            // The re-run's snapshot is fresh (execute() start) and the flat
            // cache was dropped above, so an INVALID verdict it reaches rests
            // on that consistent state, as the per-block re-run's rests on the
            // database's.
            // Whatever the flat cache holds may be what went wrong, and a re-run that
            // inherited it could go wrong the same way: it starts from the database.
            flat_cache_.invalidate();
            // The precompile cache is bypassed by the re-run (min_gas 0). When it answered anything
            // for this block it is also cleared: a failure beside a hit is the only symptom a cache
            // defect has, and neither the re-run nor a later block may inherit it.
            if (out.pcache_arm.value_or(false) && silkworm::precompile_cache::stats().hits > pcache0.hits) {
                silkworm::precompile_cache::clear();
            }
            sys_println(std::string{"{\"reuse_fallback\":{\"block\":"} + std::to_string(block.header.number) +
                        ",\"why\":\"" + why + "\",\"applied\":" +
                        std::to_string(reuse_table ? reuse_table->stats.applied : 0) + "}}");
            // The re-run's verdict must rest on the database: an "absent" from the filter
            // is the same kind of cache answer the flat cache gave, so the re-run bypasses
            // it (the commit's inserts stay armed).
            struct AbsentBypass {
                AbsenceFilter* f{nullptr};
                explicit AbsentBypass(AbsenceFilter* af) noexcept : f{af} {
                    if (f != nullptr) f->set_bypass(true);
                }
                ~AbsentBypass() {
                    if (f != nullptr) f->set_bypass(false);
                }
            } absent_bypass{absent_filter};
            no_reuse_once_ = true;
            Outcome again = execute(std::move(block), nullptr, catchup);  // the re-run batches with its first run
            no_reuse_once_ = false;
            // The re-run has no ReuseTable, so its own outcome says nothing about
            // reuse and the VALID line (which prints the reuse object only when
            // reuse_used) would not show that this block fell back. The first run's
            // figures are the ones that led here: they go with the flag.
            again.reuse_used = true;
            again.reuse_fallback = true;
            again.witness_code_fallbacks = out.witness_code_fallbacks;
            again.reuse_ready = out.reuse_ready;
            again.reuse_valid = out.reuse_valid;
            again.reuse_conflict = out.reuse_conflict;
            again.reuse_mismatch = out.reuse_mismatch;
            again.reuse_applied = out.reuse_applied;
            again.reuse_first_mismatch = out.reuse_first_mismatch;
            again.reuse_top_conflicts = out.reuse_top_conflicts;
            again.us.ser = out.us.ser;  // the serial pass that had the table, like the figures above
            again.reexec_tx = out.reexec_tx;
            again.never_meter = out.never_meter;
            again.race_rows = out.race_rows;
            again.raced_rows = out.raced_rows;
            again.chain_plan = out.chain_plan;
            again.us.respec = out.us.respec;
            // The re-run ran without the pass (execute() takes no FrontPass),
            // so its own us.front is 0: the first run's is the one the VALID
            // line's "front" should carry, like the figures above.
            again.us.front = out.us.front;
            again.poolsplit = out.poolsplit;  // the first run's spec runs; the re-run has no marks for its own
            return again;
        };
        // A stale flat row has no symptom of its own: it surfaces as a wrong nonce, a fee
        // the sender cannot pay or a root that differs, which is what a bad block looks like
        // too. So after the cache has answered anything for this block, any failed check is
        // taken for the cache's until a run from the database says otherwise.
        auto flat_served = [&] {
            return (flat_cache_.enabled() && !no_reuse_once_ && flat_cache_.stats().hits() > flat0.hits()) ||
                   backend.read_stats().memo_hits > 0 ||
                   (out.pcache_arm.value_or(false) && silkworm::precompile_cache::stats().hits > pcache0.hits);
        };
        // The filter answered "absent" for this block: the re-run must read the store past it.
        auto absent_served = [&] {
            return !no_reuse_once_ && absent_filter != nullptr &&
                   absent_filter->counters().absent > absent0;
        };
        // What the re-run line says besides the failure: that the cache was dropped for it.
        const std::string flat_note = flat_cache_.enabled() ? " (flat cache cleared)" : "";
        if (err != silkworm::ValidationResult::kOk) {
            // The deferred receipts-root and bloom checks may still be
            // running: they read only what they were given, but the re-run
            // below resets and moves what else they touch, and the exit must
            // not leave them reading it. Joined here, before anything moves.
            (void)finish_deferred();
            if ((reuse_table && reuse_table->stats.applied > 0) || flat_served()) {
                // Assigned, not returned: every exit returns `out` itself, so the
                // guards that finish its timings on the way out write into the
                // object the caller gets (NRVO).
                out = rerun_without_reuse(std::string{magic_enum::enum_name(err)} + flat_note);
                return out;
            }
            if (absent_served()) {
                out = rerun_without_reuse(std::string{magic_enum::enum_name(err)} + " (absent filter bypassed)");
                return out;
            }
            if (anc_how == AncestorCache::How::kHit && !no_reuse_once_) {
                // BLOCKHASH and the parent's header came from the cache: no INVALID rests on them
                // until the database has said the same. (The re-run reads them from the database --
                // or, in the batch, through the overlay: see rerun_without_reuse below.)
                out = rerun_without_reuse(std::string{"ancestors: "} + std::string{magic_enum::enum_name(err)});
                return out;
            }
            if (state.ancestor_missing()) {
                // A validation error beside a legal BLOCKHASH the store has no header of (a short window,
                // right after a snapshot import): the execution ran on zero where the builder had the real
                // hash, so a receipt, a gas or a root it disagrees on is ours, not the block's. The same
                // answer the root check's failure gives below; the re-runs above have had their say.
                sys_println(std::string{"{\"blockhash_window_miss\":{\"block\":"} +
                            std::to_string(block.header.number) +
                            ",\"asked\":" + std::to_string(state.ancestor_missing_number()) + "}}");
                out.status = Outcome::Status::kInternalError;
                out.internal = Error::kWitnessIncomplete;
                return out;  // the write txn rolls back on destruction
            }
            out.status = Outcome::Status::kInvalid;
            out.latest_valid_hash = head_.hash;
            out.validation_error = std::string{magic_enum::enum_name(err)};
            return out;  // the write txn rolls back on destruction
        }

        out.us.exec = us_since(t_run);
        out.us.xt_rest_us = us_since(t_stop1);
        // --exec-start-cap adapt|adapt-ab: the score of the level this block ran (us.prewarm includes the cap's wait).
        // Adapt-arm blocks only: random draws a level for comparison but must not feed the table, and adapt-ab's fixed
        // arm is the 2000 us control, not a sample of the level the table would have picked.
        if (out.cap_level && *out.cap_arm == 2) {
            cap_adapt_.observe(*out.cap_bucket, *out.cap_level, uint64_t{out.us.prewarm} + out.us.exec,
                               block.header.number);
        }
        if (!cfg_.exec_cap_table.empty() && block.header.number % 100 == 0) {
            std::string why;
            if (!save_cap_adapt(cfg_.exec_cap_table, why)) {
                sys_println(std::string{"{\"cap_adapt_save_missed\":\""} + why + "\"}");
            }
        }
        {
            const auto& rs = backend.read_stats();
            out.db_accounts = rs.accounts;
            out.db_slots = rs.slots;
            out.db_codes = rs.codes;
            out.flat_main_acc_hits = rs.account_hits;
            out.flat_main_slot_hits = rs.slot_hits;
            out.flat_main_code_hits = rs.code_hits;
            out.memo_hits = static_cast<uint32_t>(rs.memo_hits);
            out.memo_puts = read_memo_ && read_memo_->open() ? static_cast<uint32_t>(read_memo_->puts()) : 0;
            out.flat_main_acc_hit_us = static_cast<uint32_t>(std::min<uint64_t>(rs.account_hit_ns / 1000, UINT32_MAX));
            out.flat_main_slot_hit_us = static_cast<uint32_t>(std::min<uint64_t>(rs.slot_hit_ns / 1000, UINT32_MAX));
            out.flat_main_code_hit_us = static_cast<uint32_t>(std::min<uint64_t>(rs.code_hit_ns / 1000, UINT32_MAX));
            // ReadStats splits its nanoseconds where it splits its counts, so each db_*
            // wait here is the time in exactly the reads its db_* count counts: the ones
            // mdbx answered. What the flat cache answered costs reads_ *_hit_ns and lives
            // in us.exec only, beside the execution it blocked.
            // --log-detail (§1.7.3): those miss windows hold the read meter's own cost
            // (the fault samples taken inside them); it leaves the waits it reports, which
            // is a no-op with the flag off (nothing was sampled, own is zero).
            const auto own = backend.miss_own_ns();
            const uint64_t db_account_ns = rs.account_ns >= own.acc ? rs.account_ns - own.acc : 0;
            const uint64_t db_slot_ns = rs.slot_ns >= own.slot ? rs.slot_ns - own.slot : 0;
            const uint64_t db_code_ns = rs.code_ns >= own.code ? rs.code_ns - own.code : 0;
            out.us.db_account = static_cast<uint32_t>(std::min<uint64_t>(db_account_ns / 1000, UINT32_MAX));
            out.us.db_slot = static_cast<uint32_t>(std::min<uint64_t>(db_slot_ns / 1000, UINT32_MAX));
            out.us.db_code = static_cast<uint32_t>(std::min<uint64_t>(db_code_ns / 1000, UINT32_MAX));
        }

        // --root-writes-only: with the witness deferred, the reply needs only the root,
        // so the prefetch and the fold before it walk the written keys' paths only and
        // the fold notes no nodes. What the witness needs -- the read-only proof walks
        // and the node notes -- runs after the reply, on the commit thread, in a second
        // check (finish_root_writes_only below); so do the write set, its undo journal
        // and the body RLP, which the root does not need either. Nothing between here
        // and the fold can change any of the three conditions: the recorder's node
        // notes are what over_budget reads, and with the flag on the fold makes none.
        const bool root_writes_only = plan.root_writes_only && !recorder_.over_budget();
        if (bal_on) {
            bal_job.emplace();
            auto work = [this, job = &*bal_job] {
                const auto t0 = clock::now();
                try {
                    // A list that cannot be built (a balance over the SSZ's uint128), or a row that cannot be
                    // encoded (no memory), leaves no row: the journal-derived list stands in for it.
                    if (auto list = bal_recorder_.build(recorder_)) job->row = bal::stored_row(*list);
                } catch (...) {
                    job->row.clear();
                }
                job->us = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(clock::now() - t0).count());
            };
            try {
                bal_job->thread = std::thread([this, work] {
                    leave_engine_cpu(cfg_.engine_cpu);  // not the engine's pin: beside the fold, not on its core
                    work();
                });
            } catch (...) {
                work();  // no thread to be had: the engine thread does it here, before the prefetch
            }
        }

        // Between execution and the fold, the touched keys are known and the
        // fold's trie reads are not yet issued: pull their paths into the page
        // cache with every core, so the fold -- which is serial -- finds them
        // in memory. This is what keeps the disk out of witness generation.
        const uint64_t mf_pf = faults.sample();
        const auto t_pf = clock::now();
        dbtrace::mark(dbtrace::kMarkPrefetch);
        dbtrace::set_role_now(dbtrace::kRolePrefetch);
        out.majflt.serial = faults_between(mf_run, mf_pf);
        // --warm-yield: from here to the launcher's join the warming takes no new path, so the payload's prefetch reads are
        // not issued behind warm reads on a slow drive. Off the flag, nothing below runs (the workers' own queue is as it was).
        const bool warm_yield =
            (cfg_.warm_yield || (cfg_.warm_yield_random && warm_yield_arm(block.header.number))) && sp.shared_warm && warm_queue &&
            cfg_.prefetch_threads > 1;  // no prefetch: nothing re-warms the cut paths
        if ((cfg_.warm_yield || cfg_.warm_yield_random) && sp.shared_warm && cfg_.prefetch_threads > 1) out.warm_yield_arm = warm_yield;
        struct YieldScope {  // the switch is cleared on every way out of the window
            prefetch::WarmQueue* q{nullptr};
            prefetch::WarmQueue* q_ro{nullptr};  // the read-only queue, only when this block warms it before the reply
            ~YieldScope() {
                if (q != nullptr) q->set_yield(false);
                if (q_ro != nullptr) q_ro->set_yield(false);
            }
        } yield_scope{warm_yield ? &*warm_queue : nullptr,
                       warm_yield && !sp.late_class && sp.warm_late ? &*sp.warm_late : nullptr};
        if (yield_scope.q != nullptr) yield_scope.q->set_yield(true);
        if (yield_scope.q_ro != nullptr) yield_scope.q_ro->set_yield(true);
        sp.join_launcher(root_writes_only);  // rwo: late_work warms the read-only paths the cut left, before its check
        if (yield_scope.q != nullptr) {
            yield_scope.q->set_yield(false);  // the join: the warming may go on (what it left is counted, not walked)
            yield_scope.q = nullptr;
        }
        if (yield_scope.q_ro != nullptr) {
            yield_scope.q_ro->set_yield(false);
            yield_scope.q_ro = nullptr;
        }
        // The workers' classes are complete here: the launcher has joined them (§1.7.1).
        // Relaxed loads of sums of relaxed adds; nothing copied with --log-detail off.
        if (cfg_.log_detail) {
            auto us32 = [](uint64_t ns) { return static_cast<uint32_t>(std::min<uint64_t>(ns / 1000, UINT32_MAX)); };
            out.attrib.spec_mf = static_cast<uint32_t>(std::min<uint64_t>(sp.k_spec.mf.load(std::memory_order_relaxed), UINT32_MAX));
            out.attrib.spec_off_us = us32(sp.k_spec.off_ns.load(std::memory_order_relaxed));
            out.attrib.race_mf = static_cast<uint32_t>(std::min<uint64_t>(sp.k_race.mf.load(std::memory_order_relaxed), UINT32_MAX));
            out.attrib.race_off_us = us32(sp.k_race.off_ns.load(std::memory_order_relaxed));
            out.attrib.warm_mf = static_cast<uint32_t>(std::min<uint64_t>(sp.k_warm.mf.load(std::memory_order_relaxed), UINT32_MAX));
            out.attrib.warm_off_us = us32(sp.k_warm.off_ns.load(std::memory_order_relaxed));
            const int64_t cw_stop = sp.join_stop_ns.load(std::memory_order_relaxed);
            const int64_t cw_end = sp.warm_end_ns.load(std::memory_order_relaxed);
            if (cw_stop != 0 && cw_end > cw_stop) out.us.pf_join_warm = us32(static_cast<uint64_t>(cw_end - cw_stop));
        }
        note_poolsplit();  // the workers are joined: the split by the pool's warmed marks (§1.7.5)
        out.prewarm_keys = spec_jobs.size();  // after the join: workers append under jobs_mu
        if ((cfg_.warm_stream || cfg_.warm_stream_random) && sp.t_launch1 != clock::time_point{}) {
            const auto u32 = [](uint64_t v) { return static_cast<uint32_t>(std::min<uint64_t>(v, UINT32_MAX)); };
            out.ws = BlockPipeline::Outcome::WarmStream{
                .arm = cfg_.warm_stream || warm_stream_arm(block.header.number),
                .pub = sp.ws_pub.load(std::memory_order_relaxed),
                .fl = sp.ws_fl.load(std::memory_order_relaxed),
                .cap = sp.ws_cap.load(std::memory_order_relaxed),
                .ring = sp.ws_ring.load(std::memory_order_relaxed),
                .drop = u32(sp.stream_ring ? sp.stream_ring->dropped() : 0)};
        }
        {
            // The speculative warming's figures. Each thread wrote its own slot and has been joined.
            const auto sm = prefetch::summarize(sp.warm_slots, sp.t_launch0);
            auto& u = out.us;
            u.warm_jobs = static_cast<uint32_t>(std::min<size_t>(spec_jobs.size(), UINT32_MAX));
            // A path a later transaction wrote is a copy in each class's queue (and is warmed in each).
            u.warm_wr_keys = static_cast<uint32_t>(
                std::min<size_t>(sp.shared_warm ? warm_queue->distinct() : 0, UINT32_MAX));
            u.warm_ro_keys = static_cast<uint32_t>(
                std::min<size_t>(sp.shared_warm && sp.warm_late ? sp.warm_late->distinct() : 0, UINT32_MAX));
            u.warm_distinct = static_cast<uint32_t>(
                std::min<uint64_t>(uint64_t{u.warm_wr_keys} + u.warm_ro_keys, UINT32_MAX));
            u.warm_ro_mf = sp.warm_ro_mf.load(std::memory_order_relaxed);
            u.warm_wr_mf = sp.warm_wr_mf.load(std::memory_order_relaxed);
            u.warm_done = sm.done;
            u.warm_threads = sm.threads;
            u.warm_max = sm.max_us;
            u.warm_mean = sm.mean_us;
            u.warm_span = sm.span_us;
            u.warm_tail = sm.tail_us;
            u.warm_width = sp.shared_warm ? sp.warm_width : 0u;
            u.warm_peak = sp.warm_peak.load();
            if (sp.shared_warm && warm_queue) {
                u.warm_yield_us = warm_queue->yield_us();
                u.warm_yield_jobs = warm_queue->yield_jobs();
                u.warm_yield_bypass = warm_queue->yield_bypass();
                if (sp.warm_late) {  // the read-only queue's, 0 unless this block warmed it before the reply
                    u.warm_yield_us += sp.warm_late->yield_us();
                    u.warm_yield_jobs += sp.warm_late->yield_jobs();
                    u.warm_yield_bypass += sp.warm_late->yield_bypass();
                }
            }
        }
        if (sp.t_launch1 != clock::time_point{}) {
            // The pass and how it went (Micros::spec_*). Each worker wrote its own slot and has been joined; the
            // chains' flags are read once the last of them has stopped claiming.
            std::chrono::nanoseconds busy{};
            std::chrono::nanoseconds straggler{};
            uint64_t max_tx_gas = 0;
            uint64_t overcap_txs = 0;
            clock::time_point last{};
            for (const SpecSlot& sl : sp.spec_slots) {
                busy += sl.busy;
                if (sl.busy > straggler) straggler = sl.busy;
                if (sl.txs > 0 && sl.end > last) last = sl.end;
                if (sl.max_tx_gas > max_tx_gas) max_tx_gas = sl.max_tx_gas;
                overcap_txs += sl.overcap_txs;
            }
            auto saturate = [](uint64_t v) { return static_cast<uint32_t>(std::min<uint64_t>(v, UINT32_MAX)); };
            auto ms = [&](std::chrono::nanoseconds d) {  // rounded to the nearest millisecond
                const auto ns = std::max(d, std::chrono::nanoseconds{0}) + std::chrono::microseconds{500};
                return saturate(static_cast<uint64_t>(ns / std::chrono::milliseconds{1}));
            };
            auto& u = out.us;
            u.spec_chains = saturate(spec_chains->chains());
            u.spec_busy_ms = ms(busy);
            u.spec_last_ms = last == clock::time_point{} ? 0u : ms(last - sp.t_launch1);
            u.spec_left_out = saturate(spec_chains->left_out_chains());
            u.spec_left_out_over_cap = saturate(spec_chains->over_cap_chains());
            u.spec_left_out_unclaimed = saturate(spec_chains->unclaimed_chains());
            u.spec_max_chain_txs = saturate(spec_chains->max_chain_txs());
            u.spec_max_chain_gas = saturate(spec_chains->max_chain_gas());
            u.overcap_chains = saturate(spec_chains->admitted_over_cap_chains());
            u.overcap_txs_run = saturate(overcap_txs);
            u.chain_warm_txs = saturate(sp.chain_warm_runs.load(std::memory_order_relaxed));
            u.chain_warm_reads = saturate(sp.chain_warm_reads.load(std::memory_order_relaxed));
            u.chain_warm_us = saturate(sp.chain_warm_ns.load(std::memory_order_relaxed) / 1000);
            u.nocap_ahead_txs = sp.nocap_stats.txs;
            u.nocap_ahead_early = sp.nocap_stats.early;
            u.nocap_ahead_wide = sp.nocap_stats.wide;
            u.nocap_ahead_cut = sp.nocap_stats.cut;
            u.nocap_ahead_skip = sp.nocap_stats.skipped;
            u.nocap_ahead_lat_us = sp.nocap_stats.lat_us;
            u.nocap_ahead_jobs = sp.nocap_stats.jobs;
            u.nocap_ahead_drop = sp.nocap_stats.dropped;
            u.nocap_ahead_reads = sp.nocap_stats.reads;
            u.nocap_ahead_us = saturate(sp.nocap_stats.ns / 1000);
            u.nocap_ahead_cpu_us = saturate(sp.nocap_stats.cpu_ns / 1000);
            u.nocap_ahead_stop_us = saturate(sp.nocap_stats.stop_ns / 1000);
            u.spec_max_tx_gas = saturate(max_tx_gas);
            u.spec_straggler_ms = ms(straggler);
            u.spec_last_index = saturate(sp.spec_last_index.load(std::memory_order_relaxed));
            auto since_launch = [&](const std::atomic<int64_t>& ns) -> uint32_t {
                const int64_t v = ns.load(std::memory_order_relaxed);
                const int64_t t1 = sp.t_launch1.time_since_epoch().count();
                return v == 0 || v <= t1 ? 0u : saturate(static_cast<uint64_t>((v - t1) / 1000));
            };
            u.spec_t50_us = since_launch(sp.spec_t50_ns);
            u.spec_t90_us = since_launch(sp.spec_t90_ns);
        }
        out.prefetched += sp.spec_warmed.load();
        if (certain_ != nullptr) {
            // The workers are done: the certain readers have no customer left. What they had read by now is
            // the block's figure; keys still unread go unread.
            const auto cs = certain_->finish(block.header.number);
            certain_finished = true;
            auto sat = [](uint64_t v) { return static_cast<uint32_t>(std::min<uint64_t>(v, UINT32_MAX)); };
            out.us.certain_n = sat(cs.n);
            out.us.certain_hit = sat(cs.hit);
            out.us.certain_us = sat(cs.us);
            if (sp.scout) {
                out.us.scout_runs = sat(sp.scout_runs.load(std::memory_order_relaxed));
                out.us.scout_keys = sat(cs.scout_keys);
                out.us.scout_hit = sat(sp.scout_hit.load(std::memory_order_relaxed));
                out.us.scout_discard = sat(sp.scout_discard.load(std::memory_order_relaxed));
                out.us.scout_budget_reads = sat(sp.scout_budget_reads.load(std::memory_order_relaxed));
                out.us.scout_us = sat(sp.scout_ns.load(std::memory_order_relaxed) / 1000);
            }
        }
        const auto t_pfj = clock::now();  // the speculative workers are done
        auto t_pfw = t_pfj;               // the job list is built
        if (cfg_.prefetch_threads > 1) {
            // The keys themselves, raw: a keccak per account and slot (~0.5 ms
            // of serial hashing for a mainnet block) used to run here, before
            // the warming could start. The warming threads hash their own
            // jobs -- each address once per thread-chunk, in the chunk-local
            // memo below -- and the engine thread only lists the raw keys.
            struct RawJob {
                evmc::address addr;
                bool is_slot{false};
                evmc::bytes32 slot{};
            };
            std::vector<RawJob> raw;
            // The paths the shared warming walked are in the node cache already: skip a published path unless it was
            // left queued (a stopped or yielded drain), and only when warmed + left = distinct (a throw loses paths
            // unrecorded). With --warm-reads late the read-only queue was not walked before this prefetch: warmed here.
            const auto voucher = [&](prefetch::WarmQueue& q, uint32_t done) -> const prefetch::WarmQueue* {
                return done + q.freeze_left() >= q.distinct() ? &q : nullptr;
            };
            const prefetch::WarmQueue* const warmed_wr =
                cfg_.prefetch_skip_warmed && sp.shared_warm && warm_queue
                    ? voucher(*warm_queue, sp.warm_wr_done.load(std::memory_order_relaxed))
                    : nullptr;
            const prefetch::WarmQueue* const warmed_ro =
                cfg_.prefetch_skip_warmed && sp.shared_warm && sp.warm_late && !sp.late_class
                    ? voucher(*sp.warm_late, sp.warm_ro_done.load(std::memory_order_relaxed))
                    : nullptr;
            if (root_writes_only) {
                // The fold ahead reads only the written keys' paths (the read-only
                // proofs are the after-reply check's), so the prefetch warms those
                // and only those: the keys in the change journal, an account for
                // each changed one and a slot for each of its changed slots.
                const auto& changed = state.changed_storage_journal();
                const auto& changed_addrs = state.changed_addresses_journal();
                // An account whose early fold has read its slots' paths needs no warming of them; --fold-warm
                // leaves them out only once the fold (every part too) is done.
                const auto pf_skips = [&](const evmc::address& a) {
                    if (!early) return false;
                    return fold_warm ? early->fold_done(a) : early->covers(a);
                };
                size_t n = 0;
                for (const auto& addr : changed_addrs) {
                    n += 1;
                    if (const auto js = changed.find(addr); js != changed.end() && !pf_skips(addr))
                        n += js->second.size();
                }
                raw.reserve(n);
                for (const auto& addr : changed_addrs) {
                    raw.push_back(RawJob{addr, false, {}});
                    if (const auto js = changed.find(addr); js != changed.end()) {
                        if (pf_skips(addr)) {
                            out.us.early_fold_pf_skip += static_cast<uint32_t>(js->second.size());
                            continue;
                        }
                        if (fold_warm && early && early->covers(addr))
                            out.us.fold_warm_slots += static_cast<uint32_t>(js->second.size());
                        for (const auto& slot : js->second) {
                            raw.push_back(RawJob{addr, true, slot});
                        }
                    }
                }
            } else {
                const auto& accounts = recorder_.accounts();
                size_t n = 0;
                for (const auto& [addr, rec] : accounts) n += 1 + rec.slots.size();
                raw.reserve(n);
                for (const auto& [addr, rec] : accounts) {
                    raw.push_back(RawJob{addr, false, {}});
                    for (const auto& [slot, pre] : rec.slots) {
                        (void)pre;
                        raw.push_back(RawJob{addr, true, slot});
                    }
                }
            }
            t_pfw = clock::now();
            if (!raw.empty()) {
                std::atomic<size_t> next{0}, positions{0};
                std::atomic<uint32_t> skipped{0};
                unsigned nt = std::min<unsigned>(pool_threads_->size(), cfg_.prefetch_threads);
                if (io_w != 0) nt = std::min(nt, io_w);  // --io-width-choices: the rest idle for this block
                if (cfg_.test_hooks && cfg_.test_hooks->prefetch_width_probe_for_test)
                    cfg_.test_hooks->prefetch_width_probe_for_test(nt);
                pool_threads_->parallel_for(nt, [&](unsigned) {
                    const dbtrace::RoleScope prefetch_role{dbtrace::kRolePrefetch};
                    // The prefetch reads this block's state: on the overlay when
                    // the block is a batch block, mdbx's alone otherwise.
                    auto rt = plan.on_overlay() ? db_.begin_read_overlay() : db_.begin_read();
                    if (!rt) return;
                    size_t mine = 0;
                    uint32_t mine_skipped = 0;
                    // The address this thread hashed last, and its hash: the
                    // raw jobs of one account are adjacent, so a chunk of 64
                    // asks for it a few times before the next account comes.
                    // The all-zero address has a hash of its own, and the
                    // memo starts empty -- a flag says whether last_addr is
                    // one the thread has hashed.
                    evmc::address last_addr{};
                    evmc::bytes32 last_owner{};
                    bool have_last{false};
                    auto owner_of = [&](const evmc::address& a) {
                        if (have_last && a == last_addr) return last_owner;
                        last_addr = a;
                        have_last = true;
                        last_owner = std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{a.bytes, 20}));
                        return last_owner;
                    };
                    for (;;) {
                        const size_t i = next.fetch_add(64);
                        if (i >= raw.size()) break;
                        for (size_t j = i; j < std::min(i + 64, raw.size()); ++j) {
                            const RawJob& r = raw[j];
                            const evmc::bytes32 key =
                                r.is_slot ? std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{r.slot.bytes, 32}))
                                          : owner_of(r.addr);
                            const prefetch::PathJob j2{r.is_slot ? owner_of(r.addr) : evmc::bytes32{}, key};
                            if ((warmed_wr != nullptr && warmed_wr->published(j2) && !warmed_wr->was_left(j2)) ||
                                (warmed_ro != nullptr && warmed_ro->published(j2) && !warmed_ro->was_left(j2))) {
                                ++mine_skipped;
                                continue;
                            }
                            mine += [&] {
                                return prefetch::warm_path(db_, *rt, j2.first, j2.second, nullptr, &node_cache,
                                                           sp.shared);
                            }();
                        }
                    }
                    positions.fetch_add(mine);
                    if (mine_skipped != 0) skipped.fetch_add(mine_skipped, std::memory_order_relaxed);
                });
                out.prefetched += positions.load();
                out.us.pf_skip = skipped.load();
            }
        }
        {
            const auto t_pfe = clock::now();
            out.us.prefetch = us_between(t_pf, t_pfe);
            out.us.pf_join = us_between(t_pf, t_pfj);
            out.us.pf_jobs = us_between(t_pfj, t_pfw);
            out.us.pf_warm = us_between(t_pfw, t_pfe);
        }
        // The merge below reads nothing from disk: its faults, if any, are the fold's.
        const uint64_t mf_prefetch_end = faults.sample();
        out.majflt.prefetch = faults_between(mf_pf, mf_prefetch_end);
        // Merge what the threads read into the per-block node cache and serve
        // the fold from it.
        const auto t_merge = clock::now();
        backend.set_node_cache(&node_cache);
        out.node_cache_size = node_cache.size();
        out.us.cache_merge = us_since(t_merge);
        const auto t_root = clock::now();
        dbtrace::mark(dbtrace::kMarkFold);
        dbtrace::set_role_now(dbtrace::kRoleFoldEngine);

        if (!cfg_.dump_reads_path.empty()) {
            if (std::FILE* f = std::fopen(cfg_.dump_reads_path.c_str(), "w")) {
                for (const auto& [addr, rec] : recorder_.accounts()) {
                    std::fprintf(f, "A %s\n",
                                 silkworm::to_hex(ByteView{addr.bytes, 20}).c_str());
                    for (const auto& [k, v] : rec.slots) {
                        (void)v;
                        std::fprintf(f, "S %s %s\n",
                                     silkworm::to_hex(ByteView{addr.bytes, 20}).c_str(),
                                     silkworm::to_hex(k).c_str());
                    }
                }
                std::fclose(f);
            }
        }

        // --parallel-folds: the storage folds on the helper pool, each worker reading nodes
        // from the per-block cache and, on a miss, from a snapshot of its own -- the block's
        // own view: a batched catch-up block's workers take the overlay, as its snapshot did
        // (pool_fold.hpp). The re-run after a failed check folds one after another, whatever
        // the flag says.
        std::atomic<size_t> fold_cache_hits{0}, fold_cache_misses{0};
        // --log-detail (§1.7.1): the fold's workers are a class of their own; the meter is
        // summed by the tasks through folds_cfg.run and read after the check below. All
        // zero with the flag off (the tasks' meter takes a null class).
        ClassMeter k_fold;
        const unsigned fold_threads =
            no_reuse_once_ ? 0u : std::min(parallel_folds_setting().load(), pool_threads_->size());
        ::silkworm::cmd::state_transition::ParallelFolds folds_cfg;
        // --parallel-account-fold: the account trie's fold on the same workers (dev/parallel_folds.hpp).
        const bool acct_fold_on = cfg_.parallel_account_fold;
        if (fold_threads > 0) {
            folds_cfg = make_parallel_folds(*pool_threads_, db_, node_cache, recorder_, fold_threads,
                                            fold_cache_hits, fold_cache_misses, plan.on_overlay(),
                                            cfg_.log_detail ? &k_fold : nullptr,
                                            cfg_.log_detail ? &sp.hist : nullptr);
            folds_cfg.account_fold = acct_fold_on;
            folds_cfg.acct_meter = cfg_.log_detail;
            folds_cfg.stor_meter = cfg_.log_detail;
            folds_cfg.account_min_updates = cfg_.account_fold_min_updates;
            folds_cfg.account_fold_deletes = cfg_.acct_fold_deletes;
            folds_cfg.account_wrong_root = cfg_.test_hooks != nullptr && cfg_.test_hooks->account_fold_wrong_root;
            // --root-writes-only: the workers copy no nodes and the merge replays none;
            // the witness gets them from the after-reply check.
            folds_cfg.notes = !root_writes_only;
            // The early folds are the writes-only fold's.
            if (early && root_writes_only) folds_cfg.early = &*early;
        }

        // The receipts root and the logs bloom, computed beside the prefetch
        // (above), are joined before the fold, so that their answer -- the
        // same error the serial pass would have returned -- is decided before
        // the state root's check runs, as the checks are ordered, and before
        // the reply. A failure here takes the path the insert_block error
        // took above, on the same terms: the re-runs, and the ancestor-missing
        // escape -- a receipt or a bloom this run got wrong because a legal
        // BLOCKHASH was answered from an empty window is missing data, not an
        // invalid block (the root check's failure below says the same).
        const auto t_fd0 = clock::now();
        const auto derr_fd = finish_deferred();
        out.us.fin_defer_us = us_since(t_fd0);
        if (const auto derr = derr_fd; derr != silkworm::ValidationResult::kOk) {
            if ((reuse_table && reuse_table->stats.applied > 0) || flat_served()) {
                out = rerun_without_reuse(std::string{magic_enum::enum_name(derr)} + flat_note);
                return out;
            }
            if (absent_served()) {
                out = rerun_without_reuse(std::string{magic_enum::enum_name(derr)} + " (absent filter bypassed)");
                return out;
            }
            if (anc_how == AncestorCache::How::kHit && !no_reuse_once_) {
                out = rerun_without_reuse(std::string{"ancestors: "} + std::string{magic_enum::enum_name(derr)});
                return out;
            }
            if (state.ancestor_missing()) {
                sys_println(std::string{"{\"blockhash_window_miss\":{\"block\":"} +
                            std::to_string(block.header.number) +
                            ",\"asked\":" + std::to_string(state.ancestor_missing_number()) + "}}");
                out.status = Outcome::Status::kInternalError;
                out.internal = Error::kWitnessIncomplete;
                return out;  // the write txn rolls back on destruction
            }
            out.status = Outcome::Status::kInvalid;
            out.latest_valid_hash = head_.hash;
            out.validation_error = std::string{magic_enum::enum_name(derr)};
            return out;
        }

        auto& rc = held->rc.emplace(state);
        rc.set_node_sink(&sink_);
        rc.set_acct_meter(cfg_.log_detail);
        rc.set_stor_meter(cfg_.log_detail);
        if (fold_threads > 0) rc.set_parallel_folds(&folds_cfg);
        // collect_write_set reads the change journal and must run after the
        // check, which is what computes the storage roots (§8.3).
        rc.retain_journal(true);
        rc.set_stamp(root_writes_only ? Stamp::none_reread : Stamp::none_last);
        if (root_writes_only) state.note_nodes(false);  // the reads are made again after the reply; the workers' switch is folds_cfg.notes
        const auto ns_fold0 = state.node_source_stats();
        const auto t_check_in = clock::now();
        auto res = rc.check(block.header, rev);
        if (root_writes_only && cfg_.test_hooks != nullptr && cfg_.test_hooks->verdict_refold_seam != 0) {
            res.ok = false;
            res.computed_root.bytes[0] ^= 1;
        }
        const auto t_check_out = clock::now();
        if (early) {
            early->end();
            const auto& em = early->meters();
            auto& u = out.us;
            u.early_fold_started = em.started;
            u.early_fold_used = em.used;
            u.early_fold_redone = em.redone;
            u.early_fold_late = em.late;
            u.early_fold_writers = em.writers;
            u.early_fold_unknown = em.unknown;
            u.early_fold_unknown_begin = em.unknown_begin;
            u.early_fold_hook_us = em.hook_us;
            u.early_fold_snap_us = em.snap_us;
            u.early_fold_work_us = em.work_us;
            u.early_fold_wait_us = res.folds.early_wait_us;
            u.early_fold_awaited = em.awaited;
            u.early_fold_await_slots = em.await_slots;
            u.early_fold_await_work_us = em.await_work_us;
            u.early_fold_await_busy = em.await_busy;
            u.early_fold_await_slots_cap = em.await_slots_cap;
            u.early_fold_await_slots_nocap = em.await_slots_nocap;
            u.fold_parts_n = em.parts_n;
            u.fold_parts_engine = em.parts_engine;
            u.early_fold_parts_unclean = em.parts_unclean;
        }
        if (root_writes_only) {
            // What the pre-reply fold read: position-served node reads, the
            // workers' included -- the count out.node_path_hits would have been.
            const auto& ns = state.node_source_stats();
            out.us.rwo = 1;
            out.us.rwo_nodes_before = static_cast<uint32_t>(
                std::min<uint64_t>((ns.path_hits - ns_fold0.path_hits) + res.folds.path_hits, UINT32_MAX));
        }
        // The same reads and counters the VALID line has always carried, read before
        // the after-reply check runs (with the flag on it is the only check whose
        // figures this line keeps: the later one's go to the next block's).
        out.path_checks = res.path_checks;
        out.path_bad = res.path_walk_bad;
        out.consumed_drift = res.path_consumed_drift;
        {
            const auto& ns = state.node_source_stats();
            out.node_path_hits = ns.path_hits + res.folds.path_hits;
            out.node_hash_fallbacks = ns.hash_fallbacks;
            out.node_path_bad = ns.path_hash_bad;
        }
        {
            const auto& ta = backend.trie_agreement();
            out.acc_trie_agree = ta.agree + ta.absent_agree;
            out.acc_trie_disagree = ta.value_disagree + ta.presence_disagree;
            out.acc_trie_unresolved = ta.missing_node + ta.malformed;
        }
        // The check is over: from here the write set's reads (a key the block
        // never read is noted into the recorder the first time it is) must not meet a thread that reads the recorder.
        if (bal_job) bal_job->join();
        out.missing_nodes = res.missing_nodes;
        out.missing_node_hashes = state.missing_node_hashes();
        out.state_root = res.computed_root;

        const TestHooks* const th = cfg_.test_hooks;
        if (res.ok && th && th->reuse_fallback_every > 0 && !no_reuse_once_ &&
            block.header.number % th->reuse_fallback_every == 0 &&
            ((reuse_table && reuse_table->stats.applied > 0) || shared_nodes_.enabled() ||
             flat_cache_.enabled() || res.folds.parallel > 0 || res.folds.acct_parts > 0)) {
            if (shared_nodes_.enabled()) shared_nodes_.invalidate();
            out = rerun_without_reuse("forced by the test hook reuse_fallback_every");
            return out;
        }
        if (!res.ok) {
            // A node the cross-block cache served that the database no longer
            // holds is not the node the fold asked for: either a position holds
            // another node than the one its parent names (path_hash_bad, then
            // the hash-keyed table answers) or, with no such table, nothing
            // answers (missing_nodes). A root that merely differs from the
            // header's, with every node found and every position as expected, is
            // the payload's, not the cache's: it keeps the cache and is answered
            // below, without a second execution.
            // A fault with no missing count (a branch child that would not unfold) is the same kind of loss.
            const bool lost = res.missing_nodes > 0 || res.fault != TrieFault::none;
            if (shared_nodes_.enabled() && !no_reuse_once_ &&
                (lost || state.node_source_stats().path_hash_bad > 0)) {
                // Drop the cache and run the block again from the database
                // before any verdict.
                shared_nodes_.invalidate();
                out = rerun_without_reuse(lost ? "missing nodes (node cache cleared)" : "stale node (node cache cleared)");
                return out;
            }
            if ((reuse_table && reuse_table->stats.applied > 0) || flat_served()) {
                out = rerun_without_reuse(
                    std::string{lost ? "missing nodes" : "state root"} + flat_note);
                return out;
            }
            if (absent_served()) {
                out = rerun_without_reuse(
                    std::string{lost ? "missing nodes" : "state root"} + " (absent filter bypassed)");
                return out;
            }
            if (anc_how == AncestorCache::How::kHit && !no_reuse_once_) {
                // A parent's state root that is not the database's usually shows as missing nodes (the
                // fold starts from a root that is not there), not as a root that differs; when the fold
                // goes on regardless (a stale position, then the node found there), the witness check
                // below is what refuses the parent.
                out = rerun_without_reuse(lost ? "missing nodes (ancestors read again)" : "state root (ancestors read again)");
                return out;
            }
            // Folds that ran on other threads are the new code here: before any verdict
            // the block is folded again one after another, which is what decides.
            if ((res.folds.parallel > 0 || res.folds.early > 0 || res.folds.acct_parts > 0) && !no_reuse_once_) {
                out = rerun_without_reuse("state root (parallel or early folds)");
                return out;
            }
            // Nothing above re-runs it: this is the verdict, and the last moment the block's write set exists.
            if (const auto bh = block.header.hash(); !cfg_.mismatch_dir.empty() && mismatch_dumped_ != bh) {
                mismatch_dumped_ = bh;
                auto mws = collect_write_set(state, sink_, rc.computed_storage_roots(), block.header, rev);
                mws.undo = project_undo(recorder_, mws);
                RootMismatchInfo mi{};
                mi.number = block.header.number;
                mi.block_hash = bh;
                mi.expected_root = block.header.state_root;
                mi.computed_root = res.computed_root;
                mi.prev_root = res.prev_root;
                mi.prev_root_valid = res.prev_root_valid;
                mi.missing_nodes = res.missing_nodes;
                mi.path_checks = res.path_checks;
                mi.path_walk_bad = res.path_walk_bad;
                mi.path_consumed_drift = res.path_consumed_drift;
                mi.path_hash_bad = state.node_source_stats().path_hash_bad;
                mi.hash_fallbacks = state.node_source_stats().hash_fallbacks;
                const auto stubs = db_.stub_stats();
                mi.stub_reads = stubs.stub_reads;
                mi.stub_unresolved = stubs.stub_unresolved;
                mi.stub_hash_bad = stubs.stub_hash_bad;
                mi.reuse_used = reuse_table && reuse_table->stats.applied > 0;
                mi.flat_served = flat_served();
                mi.shared_nodes = shared_nodes_.enabled();
                const auto where = write_root_mismatch(cfg_.mismatch_dir, mi, mws);
                const auto hex_of = [](const evmc::bytes32& h) { return "0x" + silkworm::to_hex(ByteView{h.bytes, 32}); };
                sys_println(std::string{"{\"root_mismatch\":"} + std::to_string(mi.number) + ",\"hash\":\"" + hex_of(bh) +
                            "\",\"expected\":\"" + hex_of(mi.expected_root) + "\",\"computed\":\"" + hex_of(mi.computed_root) +
                            "\",\"missing_nodes\":" + std::to_string(mi.missing_nodes) +
                            ",\"path_hash_bad\":" + std::to_string(mi.path_hash_bad) +
                            ",\"path_walk_bad\":" + std::to_string(mi.path_walk_bad) +
                            ",\"accounts\":" + std::to_string(mws.accounts.size()) +
                            ",\"slots\":" + std::to_string(mws.storage.size()) +
                            ",\"nodes_put\":" + std::to_string(mws.nodes_put.size()) + ",\"dump\":\"" +
                            (where ? where->string() : std::string{"unwritten"}) + "\"}");
            }
            if (res.fault != TrieFault::none) {
                // The store disagreed with itself: a missing node, a row that is no node, or a walk that
                // could not go on. NOT an invalid block: answering INVALID would tell the consensus layer
                // a good block is bad.
                out.status = Outcome::Status::kInternalError;
                out.internal = error_of(res.fault);
            } else if (state.ancestor_missing()) {
                // Execution read the hash of an ancestor this store has no header of -- a legal BLOCKHASH,
                // older than the store's reach: right after a snapshot import the window is shorter than
                // 256 blocks. The serial pass answered zero where the block's builder had the real hash, so
                // the root this run computed cannot be the header's whoever built the block. Our data, not
                // the block's: INVALID would tell the consensus layer a good block is bad. (The window and
                // the header walk flag the miss alike; a zero the spec itself asks for -- a number older
                // than 256 blocks -- flags nothing, and a root that matches is a VALID block all the same.)
                // Named, so the cause is not just the root_mismatch dump's numbers: the mismatch is the
                // window's, and the dump above (a --mismatch-dir run's) shows the block's shape besides.
                sys_println(std::string{"{\"blockhash_window_miss\":{\"block\":"} +
                            std::to_string(block.header.number) +
                            ",\"asked\":" + std::to_string(state.ancestor_missing_number()) + "}}");
                out.status = Outcome::Status::kInternalError;
                out.internal = Error::kWitnessIncomplete;
            } else {
                // The verdict. (The prefetch fills the shared cache unverified: a corrupt verdict drops it.)
                // A root that differs is the block's only if every node our store served is the
                // node its hash names. A payload corrupted in place keeps the stored fingerprint the reference
                // compare sees, so only a rehash can tell; a mismatch is our store's damage, never the block's.
                if (root_writes_only) {
                    // The fold above noted nothing: read it again with the notes on, so the rehash sees what it served.
                    state.note_nodes(true);
                    rc.set_parallel_folds(nullptr);
                    rc.set_node_sink(nullptr);
                    rc.set_stamp(Stamp::none_last);
                    auto again = rc.check(block.header, rev);  // the same walk as above: it found no fault then
                    if (th && th->verdict_refold_seam == 2) { again.fault = TrieFault::absent; again.ok = false; }
                    state.note_nodes(false);
                    if (again.fault != TrieFault::none || again.ok) {  // ok: the serial fold has the header's root, so the first fold was wrong
                        out.status = Outcome::Status::kInternalError;
                        out.internal = again.ok ? Error::kRootMismatch : error_of(again.fault);
                        return out;
                    }
                }
                if (recorder_.node_conflict()) {
                    sys_println("{\"node_payload_bad\":{\"where\":\"verdict\",\"conflict\":true}}");
                    if (shared_nodes_.enabled()) shared_nodes_.invalidate();
                    out.status = Outcome::Status::kInternalError;
                    out.internal = Error::kDbCorrupt;
                    return out;
                }
                for (const auto& [hash, rlp] : recorder_.nodes()) {
                    const auto got = std::bit_cast<evmc::bytes32>(
                        silkworm::keccak256(ByteView{rlp.data(), rlp.size()}));
                    if (std::memcmp(got.bytes, hash.bytes, 32) != 0) {
                        sys_println(std::string{"{\"node_payload_bad\":{\"where\":\"verdict\",\"hash\":\""} +
                                    silkworm::to_hex(ByteView{hash.bytes, 32}) + "\"}}");
                        if (shared_nodes_.enabled()) shared_nodes_.invalidate();
                        out.status = Outcome::Status::kInternalError;
                        out.internal = Error::kDbCorrupt;
                        return out;
                    }
                }
                out.status = Outcome::Status::kInvalid;
                out.latest_valid_hash = head_.hash;
                out.validation_error = "state root mismatch";
            }
            return out;
        }

        const auto t_root_end = clock::now();
        out.us.root = us_between(t_root, t_root_end);
        out.us.root_us = res.us;
        out.us.root_us.pre = us_between(t_root, t_check_in);
        out.us.root_us.check = us_between(t_check_in, t_check_out);
        out.us.root_us.post = us_between(t_check_out, t_root_end);
        out.majflt.fold = faults_between(mf_prefetch_end, faults.sample());
        // --warm-join-meter: the fold and root check have made every read they will; what of the items
        // past the join's stop did they hit? Only the blocks the smoke counts.
        if (wjm != nullptr && out.us.pf_join >= 300) {
            const auto m = wjm->snapshot();
            auto& u = out.us;
            u.wjm_n = m.n;
            u.wjm_us = m.us;
            u.wjm_free_us = m.free_us;
            u.wjm_free_n = m.free_n;
            u.wjm_wall_us = m.wall_us;
            u.wjm_wall_free_us = m.wall_free_us;
            u.wjm_tail_us = m.tail_us;
            for (size_t k = 0; k < m.top.size(); ++k) {
                u.wjm_k[k] = m.top[k].kind;
                u.wjm_g[k] = m.top[k].gas;
                u.wjm_u[k] = m.top[k].us;
                u.wjm_c[k] = m.top[k].uses;
                u.wjm_s[k] = m.top[k].used;
            }
        }
        // The fold's class and the block's cold-read histogram, complete with the check
        // (its tasks all joined inside it, §1.7.1/§1.7.3). Nothing copied with the flag off.
        if (cfg_.log_detail) {
            out.attrib.fold_mf =
                static_cast<uint32_t>(std::min<uint64_t>(k_fold.mf.load(std::memory_order_relaxed), UINT32_MAX));
            out.attrib.fold_off_us = static_cast<uint32_t>(
                std::min<uint64_t>(k_fold.off_ns.load(std::memory_order_relaxed) / 1000, UINT32_MAX));
            // The serial backend joins once, here: the histogram is cumulative per backend, so a
            // join after the check carries the exec stretch's reads and the check's own (the
            // fold workers joined inside the check).
            backend.join_miss_hist(sp.hist);
            auto u32 = [](uint64_t v) { return static_cast<uint32_t>(std::min<uint64_t>(v, UINT32_MAX)); };
            auto fig = [&u32](const MissHistTotals::Table& t) {
                BlockPipeline::Outcome::ColdMiss f;
                f.n = u32(t.n.load(std::memory_order_relaxed));
                f.ns_us = u32(t.ns.load(std::memory_order_relaxed) / 1000);
                f.fns_us = u32(t.fns.load(std::memory_order_relaxed) / 1000);
                f.h0 = u32(t.h0.load(std::memory_order_relaxed));
                f.h1 = u32(t.h1.load(std::memory_order_relaxed));
                f.h2 = u32(t.h2.load(std::memory_order_relaxed));
                f.h3 = u32(t.h3.load(std::memory_order_relaxed));
                return f;
            };
            out.coldmiss.acc = fig(sp.hist.acc);
            out.coldmiss.slot = fig(sp.hist.slot);
            out.coldmiss.code = fig(sp.hist.code);
            out.coldmiss.node = fig(sp.hist.node);
            out.coldmiss_static = {u32(sp.hist.acc.stat.load(std::memory_order_relaxed)), out.coldmiss.acc.n,
                                   u32(sp.hist.code.stat.load(std::memory_order_relaxed)), out.coldmiss.code.n};
            if (cfg_.spec_scout == Config::Scout::kAuto) {
                uint64_t fns = 0, flt = 0;  // faulting reads only: a read that took no fault says nothing of the drive
                for (const MissHistTotals::Table* t : {&sp.hist.acc, &sp.hist.slot, &sp.hist.code}) {
                    fns += t->fns.load(std::memory_order_relaxed);
                    flt += t->h1.load(std::memory_order_relaxed) + 2 * t->h2.load(std::memory_order_relaxed) +
                           3 * t->h3.load(std::memory_order_relaxed);
                }
                scout_auto_.store(scout_auto_step(scout_auto_.load(std::memory_order_relaxed), fns, flt,
                                                  cfg_.spec_scout_auto_us),
                                  std::memory_order_relaxed);
            }
            // flat_miss_absent (M2): the metered misses that found no row, split by who
            // read. engine = the serial backend's own (the check's included); awaited = the
            // awaited runs'; other = the rest of the hist (the workers, the re-speculation,
            // the fold's backends). The counts are sums of the same meter, so the parts
            // tile the total.
            const auto& rs2 = backend.read_stats();
            auto absent = [&u32](uint64_t total, uint64_t engine, uint64_t awaited) {
                BlockPipeline::Outcome::FlatMissAbsent::Kind k;
                k.engine = u32(engine);
                k.awaited = u32(awaited);
                k.total = u32(total);
                k.other = u32(total >= engine + awaited ? total - engine - awaited : 0);
                return k;
            };
            out.flat_miss_absent.valid = true;
            out.flat_miss_absent.acc =
                absent(sp.hist.acc.absent.load(std::memory_order_relaxed), rs2.absent_accounts,
                       reuse_table ? reuse_table->race_tx.absent_acc : 0);
            out.flat_miss_absent.slot =
                absent(sp.hist.slot.absent.load(std::memory_order_relaxed), rs2.absent_slots,
                       reuse_table ? reuse_table->race_tx.absent_slot : 0);
        }
        // 0: off for this block; 1: the account fold ran on the workers; 2: on, and it ran here (a block too small, a
        // deleted account, a root that is not a branch, no --parallel-folds, or a part that failed); 3: on, and the root the
        // workers gave was not the block's own, so the serial fold ran: the split was wrong about a block that is valid,
        // which must never be seen (the answer is the serial fold's, so the block is not harmed).
        out.us.acct_fold_mode =
            !acct_fold_on ? 0u
            : res.folds.acct_parts > 0 ? 1u
            : res.folds.acct_why == static_cast<uint8_t>(::silkworm::cmd::state_transition::AccountFoldWhy::kMismatch) ? 3u
                                                                                                                       : 2u;
        out.us.acct_fold_parts = res.folds.acct_parts;
        out.us.folds_parallel = res.folds.parallel;
        out.us.folds_redo = res.folds.redo;
        out.us.acct_fold_why = acct_fold_on && res.folds.acct_parts == 0 ? res.folds.acct_why : 0u;
        out.us.acct_fold_dels = res.folds.acct_dels;
        out.node_cache_hits = backend.node_cache_hits() + fold_cache_hits.load();
        out.node_cache_misses = backend.node_cache_misses() + fold_cache_misses.load();
        out.node_positions = sink_.distinct_positions();
        const auto t_ws = clock::now();
        dbtrace::mark(dbtrace::kMarkWitness);
        dbtrace::set_role_now(dbtrace::kRoleWitness);
        BlockWriteSet ws{};
        Bytes deferred_bal_row;  // --root-writes-only: the row the helper built, into the write set after the reply
        if (root_writes_only) {
            // The write set needs no part of the root: it is collected on the commit
            // thread, beside the fold that gives the witness its notes, together with
            // its undo journal and the body RLP. The row the access list's helper
            // built goes with it; the journal it reads is kept by rc until then.
            if (bal_on) {
                if (bal_job) {
                    bal_job->join();
                    deferred_bal_row = std::move(bal_job->row);
                    out.us.bal = bal_job->us;
                    bal_job.reset();
                }
                bal_recorder_.reset();  // lets go of the state and the block
            }
        } else {
            ws = collect_write_set(state, sink_, rc.computed_storage_roots(), block.header, rev);
            out.nodes_put = ws.nodes_put.size();
            out.nodes_unlinked = ws.nodes_unlink.size();
            out.us.writeset = us_since(t_ws);
            // Z6M_DEBUG_FOLD (anything but empty or "0"): one line per block
            // with the fold's shape -- the nodes hashed (each write-set node is
            // one keccak >= 32B in the fold), the bytes the fold encoded, and
            // the refs it replaced. Off by default; nothing on the VALID line
            // changes. Its loop and print sit between the two time takes that
            // surround it, so us.writeset and us.undo do not charge for it. The
            // commit thread's --root-writes-only collection prints the same
            // shape of its own write set.
            if (fold_debug_) {
                size_t encoded_bytes = 0;
                for (const auto& n : ws.nodes_put) encoded_bytes += n.rlp.size();
                sys_println(std::string{"{\"fold_stat\":{\"block\":"} + std::to_string(block.header.number) +
                            ",\"nodes_put\":" + std::to_string(out.nodes_put) +
                            ",\"nodes_unlinked\":" + std::to_string(out.nodes_unlinked) +
                            ",\"encoded_bytes\":" + std::to_string(encoded_bytes) + "}}");
            }
            const auto t_undo = clock::now();
            ws.undo = project_undo(recorder_, ws);
            out.us.undo = us_since(t_undo);
            if (bal_on) {
                // The row the helper built beside the fold, stored with the block (HostDb `bal`).
                if (bal_job) {
                    bal_job->join();
                    ws.bal = std::move(bal_job->row);
                    out.us.bal = bal_job->us;
                    bal_job.reset();
                }
                bal_recorder_.reset();  // lets go of the state and the block
            }
            const auto t_body = clock::now();
            silkworm::rlp::encode(ws.body_rlp, static_cast<const silkworm::BlockBody&>(block));
            out.us.body = us_since(t_body);
        }
        const uint64_t mf_wit = faults.sample();
        const auto t_wit = clock::now();

        Bytes wit;  // staged once the block is valid; without a store it rides ws
        auto t_asm = t_wit;  // the assembler starts once the genesis and the block are encoded
        // --witness-defer: the commit thread assembles it after the reply, from the block's RLP made here. With
        // --root-writes-only the same thread runs the after-reply check first and collects the write set, so it takes
        // the block itself and encodes both RLPs there; none of that is on the reply's path.
        const bool defer_witness = root_writes_only || (plan.defer_witness && !recorder_.over_budget());
        Bytes deferred_block_rlp;
        if (defer_witness) {
            if (!root_writes_only) silkworm::rlp::encode(deferred_block_rlp, block);
            out.us.wit_defer = 1;
        } else if (cfg_.emit_witness && !recorder_.over_budget()) {
            Bytes genesis_rlp;
            Bytes block_rlp;
            silkworm::rlp::encode(genesis_rlp, cfg_.genesis);
            silkworm::rlp::encode(block_rlp, block);
            t_asm = clock::now();
            auto built = assemble_from_recorder(recorder_, ByteView{block_rlp},
                                                ByteView{genesis_rlp}, ancestors, cfg_.network);
            // A test-only fault takes the path a real code-identity mismatch takes, so the
            // fallback is exercised end to end (the corrupted witness itself is what
            // bundle_assembler_test.cpp drives into the check).
            const bool code_fault = witness_code_fault_for_test.exchange(false);
            if (built && !code_fault) {
                out.witness_bytes = built->size();
                // With a WitnessStore, the MFBD stays out of the commit
                // transaction -- it goes to memory once the block is valid, so
                // 127 of every 128 blocks write no witness to disk at all.
                // Without one, it rides the write set into the db's table.
                if (witness_store_) {
                    wit = std::move(*built);
                } else {
                    ws.witness = std::move(*built);
                }
            } else {
                // The assembler checks the parent it was given against the block's parent hash: a
                // parent header out of the cache that is not the stored one fails here.
                const bool code_mismatch = code_fault || (!built && built.error() == Error::kWitnessCodeMismatch);
                if (anc_how == AncestorCache::How::kHit && !no_reuse_once_ && !code_mismatch) {
                    out = rerun_without_reuse("witness (ancestors read again)");
                    return out;
                }
                // A code entry that does not hash to its key is our bug, never the block's: the
                // prover would reject the witness (the guest's sanitize begins with exactly this
                // check). The block runs again without reuse and without re-speculation, and that
                // run's witness -- checked the same way -- is the one that is served.
                if (code_mismatch) {
                    out.witness_code_fallbacks = 1;
                    std::string detail;
                    if (const auto m = last_code_mismatch()) {
                        detail = std::string{"{\"witness_code_mismatch\":{\"block\":"} +
                                 std::to_string(block.header.number) +
                                 ",\"key\":\"" + silkworm::to_hex(ByteView{m->key.bytes, 32}) +
                                 "\",\"keccak_of_bytes\":\"" + silkworm::to_hex(ByteView{m->keccak_of_bytes.bytes, 32}) +
                                 "\",\"len\":" + std::to_string(m->len);
                        detail += ",\"addresses\":[";
                        for (size_t i = 0; i < m->addresses.size(); ++i) {
                            detail += (i ? ",\"" : "\"") +
                                      silkworm::to_hex(ByteView{m->addresses[i].bytes, 20}) + "\"";
                        }
                        detail += "]}}";
                    } else {
                        detail = std::string{"{\"witness_code_mismatch\":{\"block\":"} +
                                 std::to_string(block.header.number) + "}}";
                    }
                    sys_println(detail);
                    if (!no_reuse_once_) {
                        out = rerun_without_reuse("witness code identity");
                        return out;
                    }
                }
                // A witness we cannot assemble is our bug, never a bad block.
                out.status = Outcome::Status::kInternalError;
                out.internal = code_fault ? Error::kWitnessCodeMismatch : built.error();
                return out;
            }
        }

        {
            const auto t_wit_end = clock::now();
            out.us.witness = us_between(t_wit, t_wit_end);
            out.us.wit_encode = us_between(t_wit, t_asm);
            out.us.wit_assemble = us_between(t_asm, t_wit_end);
        }
        out.majflt.witness = faults_between(mf_wit, faults.sample());
        if (!defer_witness) {  // deferred: the commit thread's assembly is reported on the next block's line
            const auto& at = last_assembly_timing();
            // The assembler's phases in microseconds (bundle_assembler.hpp
            // AssemblyTiming): the node store, the
            // helper's side (code store, pre-state, ancestors), the wait on it,
            // and the envelope. Log-only: four integer copies.
            out.us.wit_nodes_us = at.nodes_us;
            out.us.wit_chain_us = at.chain_us;
            out.us.wit_wait_us = at.wait_us;
            out.us.wit_tail_us = at.tail_us;
        }
        const auto t_tail = clock::now();
        // The same way: sync() joined the last commit, so this is the report of the block it landed.
        if (cfg_.coalesce_meter) out.coalesce = coalesce_.report();
        // And its phases, which is how the witness write that follows the commit's own figures --
        // the time the figures stop short of -- reaches the line at all.
        read_commit_phases(out.us);
        w->abort();  // the snapshot is no longer needed; free the reader slot
        const auto t_released = clock::now();

        const uint64_t number = block.header.number;
        if (out.pcache_arm) {
            const auto pc = silkworm::precompile_cache::stats();
            out.us.pcache_hits = static_cast<uint32_t>(std::min<uint64_t>(pc.hits - pcache0.hits, UINT32_MAX));
            out.us.pcache_hit_gas = static_cast<uint32_t>(std::min<uint64_t>(pc.hit_gas - pcache0.hit_gas, UINT32_MAX));
            out.us.pcache_stores = static_cast<uint32_t>(std::min<uint64_t>(pc.stores - pcache0.stores, UINT32_MAX));
        }
        if (flat_cache_.enabled()) {
            // One line per block beside the VALID line (same block number), so the cache's
            // answers can be read against the reads the block still made (the "db" figures
            // of the VALID line now count only the ones that reached mdbx). Taken before the
            // commit thread starts, whose apply() would be in the way of the shard locks it
            // takes, and so of the answer.
            const auto fs = flat_cache_.stats();
            out.flat_acc_hits = static_cast<size_t>(fs.accounts.hits - flat0.accounts.hits);
            out.flat_acc_misses = static_cast<size_t>(fs.accounts.misses - flat0.accounts.misses);
            out.flat_slot_hits = static_cast<size_t>(fs.slots.hits - flat0.slots.hits);
            out.flat_slot_misses = static_cast<size_t>(fs.slots.misses - flat0.slots.misses);
            out.flat_code_hits = static_cast<size_t>(fs.codes.hits - flat0.codes.hits);
            out.flat_code_misses = static_cast<size_t>(fs.codes.misses - flat0.codes.misses);
            out.flat_entries = flat_cache_.entries();
            out.flat_bytes = flat_cache_.bytes();
            out.flat_evictions = static_cast<size_t>(fs.evictions - flat0.evictions);
            out.flat_owner_evictions = static_cast<size_t>(fs.owner_evictions - flat0.owner_evictions);
            out.flat_wipes = fs.wipes;
            out.flat_clears = fs.clears;
            out.flat_targeted = fs.targeted;
            out.flat_wt = fs.write_throughs;
            if (cfg_.log_detail) {
                // Pool rounds run between blocks: the interval since the previous line is theirs and the next block's.
                using FC = FlatCache;
                out.poolfill.valid = true;
                for (size_t k = 0; k < 3; ++k) {
                    auto d = [&](FC::FillOut o) {
                        const auto kind = static_cast<FC::Kind>(k);
                        return fs.fill(FC::Src::kPool, kind, o) - poolfill_prev_.fill(FC::Src::kPool, kind, o);
                    };
                    auto& p = out.poolfill.k[k];
                    p.land = d(FC::FillOut::kLanded);
                    p.drop = d(FC::FillOut::kDropped);
                    p.kept = d(FC::FillOut::kKept);
                    p.rej = d(FC::FillOut::kRejected);
                    p.held = d(FC::FillOut::kHeld);
                    p.hit = fs.pool_hits[k] - poolfill_prev_.pool_hits[k];
                }
                poolfill_prev_ = fs;
            }
            if (sys_debug_wanted()) {  // ~45 to_string per block: build the meter only where it lands (stdout or --debug-log)
                sys_println(std::string{"{\"flat_cache\":{\"block\":"} + std::to_string(number) +
                            ",\"acc\":{\"hit\":" + std::to_string(out.flat_acc_hits) +
                            ",\"miss\":" + std::to_string(out.flat_acc_misses) +
                            "},\"slot\":{\"hit\":" + std::to_string(out.flat_slot_hits) +
                            ",\"miss\":" + std::to_string(out.flat_slot_misses) +
                            "},\"code\":{\"hit\":" + std::to_string(out.flat_code_hits) +
                            ",\"miss\":" + std::to_string(out.flat_code_misses) +
                            "},\"serial\":{\"acc\":" + std::to_string(out.flat_main_acc_hits) +
                            ",\"slot\":" + std::to_string(out.flat_main_slot_hits) +
                            ",\"code\":" + std::to_string(out.flat_main_code_hits) +
                            "},\"entries\":" + std::to_string(out.flat_entries) +
                            ",\"bytes\":" + std::to_string(out.flat_bytes) +
                            ",\"evict\":" + std::to_string(out.flat_evictions) +
                            ",\"owner_evict\":" + std::to_string(out.flat_owner_evictions) +
                            ",\"wt\":" + std::to_string(out.flat_wt) +
                            ",\"targeted\":" + std::to_string(out.flat_targeted) +
                            ",\"wipes\":" + std::to_string(out.flat_wipes) +
                            ",\"clears\":" + std::to_string(out.flat_clears) + "}}");
            }
        }
        head_base_fee_lo_.store(static_cast<uint64_t>(block.header.base_fee_per_gas.value_or(0)));
        head_gas_limit_.store(block.header.gas_limit);
        set_head_(number, block.header.hash(), res.computed_root);
        // The write-through at VALID: the block's written rows and nodes go
        // into the caches now, while the answer is already decided and the
        // commit has not begun, so the next block reads them hot. The tags
        // move to this block's head; the commit-time apply() finds them there.
        caches_write_through(ws);

        // Servable from VALID on, not from the commit: the RPC wants the witness
        // as soon as the block is valid. The commit path takes it back out if
        // the block does not land.
        const bool staged = witness_store_ && !wit.empty();
        const bool dump_due = staged && witness_store_->stage(number, std::move(wit));
        const auto t_staged = clock::now();
        dbtrace::mark(dbtrace::kMarkReply);
        dbtrace::set_role_now(dbtrace::kRoleEngineOther);
        // The commit starts next, on a thread of its own, and the page reads it begins with are
        // not this block's: the fault totals close here rather than in the guard, which runs
        // after the thread has started.
        out.majflt.total = faults_between(mf_start, faults.sample());
        out.majflt.engine = faults_between(mf_thread_start, major_faults(false));
        FaultProbe::close_io(out.io, rb_start, faults.rbytes());
        faults_closed = true;
        // Until a commit has settled it, the staged witness is one of a block
        // that has not landed: an exit in between (no thread to commit on, or a
        // throw from the commit itself) takes it back out of the store, as a
        // failed commit does, instead of serving it for a block the database
        // does not have.
        struct StagedWitness {
            BlockPipeline& p;
            uint64_t number;
            bool armed;
            ~StagedWitness() {
                if (!armed) return;
                try {
                    p.settle_witness(number, true, false, false);
                } catch (...) {
                }
            }
        } staged_guard{*this, number, staged};

        // --root-writes-only's after-reply work, on whichever thread commits the block, before the deferred witness: the
        // full fold (for the witness's node notes; a root disagreement is logged and counted on the next line), then the
        // write set, undo journal and body RLP. `h` is the block's state, node cache and sink; the caller keeps it alive.
        auto late_work = [this, plan, io_w](BlockHeld& h, Block& blk, evmc_revision rev2, Bytes bal_row) -> BlockWriteSet {
            const dbtrace::RoleScope late_role{dbtrace::kRoleLateWork};
            // --warm-reads late: the read-only keys' paths, 32 wide on the pool, before the check below reads them; now: the
            // ones the join's stop left (the prefetch warms written keys only). No other thread uses the pool here: the
            // next block's execute() joins this commit in sync() first.
            {
                uint32_t late_keys = 0, late_us = 0;
                const bool late_left = h.spec_pass && !h.spec_pass->late_class && h.warm_late_queue &&
                                       h.warm_late_queue->queued() > 0;
                if (late_left) h.warm_late_queue->reopen();
                if (h.spec_pass && (h.spec_pass->late_class || late_left) && h.warm_late_queue) {
                    const auto t_late0 = std::chrono::steady_clock::now();
                    std::atomic<uint32_t> warmed{0};
                    // --io-width-choices: the block's cap, as for the warming before the reply.
                    unsigned nt = std::min<unsigned>(pool_threads_->size(), kWarmLateWidth);
                    if (io_w != 0) nt = std::min(nt, io_w);
                    pool_threads_->parallel_for(nt, [this, plan, &h, &warmed](unsigned) {
                        const dbtrace::RoleScope warm_role{dbtrace::kRoleWarmQueue};
                        auto rt = plan.on_overlay() ? db_.begin_read_overlay() : db_.begin_read();
                        if (!rt) return;
                        prefetch::WarmTimes t{};
                        try {
                            (void)h.warm_late_queue->drain(
                                [this, &h, snap = &*rt](const prefetch::PathJob& j) -> size_t {
                                    if (cfg_.test_hooks && cfg_.test_hooks->warm_class_probe_for_test)
                                        cfg_.test_hooks->warm_class_probe_for_test(j, 2);
                                    return prefetch::warm_path(db_, *snap, j.first, j.second, nullptr, &h.node_cache,
                                                              shared_nodes_.enabled() ? &shared_nodes_ : nullptr);
                                },
                                &t);
                        } catch (...) {
                            // Speculation only: the check reads what was not warmed.
                        }
                        warmed.fetch_add(t.jobs, std::memory_order_relaxed);
                    });
                    late_keys = warmed.load(std::memory_order_relaxed);
                    late_us = static_cast<uint32_t>(std::min<uint64_t>(
                        static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                            std::chrono::steady_clock::now() - t_late0).count()), UINT32_MAX));
                }
                last_rwo_.warm_late_keys.store(late_keys, std::memory_order_relaxed);
                last_rwo_.warm_late_us.store(late_us, std::memory_order_relaxed);
            }
            auto& state2 = *h.state;
            auto& rc2 = *h.rc;
            const auto t_fold = std::chrono::steady_clock::now();
            uint32_t nodes_after = 0, wit_nodes = 0;
            {
                std::atomic<size_t> late_hits{0}, late_misses{0};
                // The engine's snapshot is gone: the fold reads the parent's trie through its own, and no other block lands meanwhile.
                auto fb = PoolFoldBackend::open(db_, h.node_cache, late_hits, late_misses, plan.on_overlay());
                if (fb) {
                    const auto ns0 = state2.node_source_stats();
                    state2.note_nodes(true);
                    state2.attach_host(*fb, recorder_);
                    rc2.set_node_sink(nullptr);       // the write set's rows are the pre-reply fold's
                    rc2.set_parallel_folds(nullptr);  // serial: nothing on this thread waits for a worker
                    rc2.set_stamp(Stamp::none_last);
                    const auto res2 = rc2.check(blk.header, rev2);
                    state2.note_nodes(false);  // nothing reads through the state after this; keep the switch as it was
                    state2.attach_host(*h.backend, recorder_);  // the fresh backend's transaction ends with it below
                    const auto& ns = state2.node_source_stats();
                    nodes_after = static_cast<uint32_t>(std::min<uint64_t>(ns.path_hits - ns0.path_hits, UINT32_MAX));
                    wit_nodes = static_cast<uint32_t>(std::min<size_t>(recorder_.node_count(), UINT32_MAX));
                    if (!res2.ok) {
                        sys_println(std::string{"{\"root_writes_only_late\":{\"block\":"} +
                                    std::to_string(blk.header.number) +
                                    ",\"why\":\"state root\",\"missing_nodes\":" + std::to_string(res2.missing_nodes) +
                                    ",\"computed\":\"0x" + silkworm::to_hex(ByteView{res2.computed_root.bytes, 32}) +
                                    "\",\"expected\":\"0x" +
                                    silkworm::to_hex(ByteView{blk.header.state_root.bytes, 32}) + "\"}}");
                        last_rwo_.root_bad.store(1, std::memory_order_relaxed);
                    }
                } else {
                    // No reader slot for the fold: the witness would carry no node notes and cannot be assembled.
                    // The deferred assembly says so on its own line (wit_deferred_failed); the write set below is
                    // still the pre-reply fold's.
                    sys_println(std::string{"{\"root_writes_only_late\":{\"block\":"} +
                                std::to_string(blk.header.number) + ",\"why\":\"no_backend\"}}");
                    last_rwo_.root_bad.store(1, std::memory_order_relaxed);
                }
            }
            auto us_of = [](std::chrono::steady_clock::time_point a, std::chrono::steady_clock::time_point b) {
                return static_cast<uint32_t>(std::min<uint64_t>(
                    static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(b - a).count()),
                    UINT32_MAX));
            };
            last_rwo_.late_us.store(us_of(t_fold, std::chrono::steady_clock::now()), std::memory_order_relaxed);
            last_rwo_.nodes_after.store(nodes_after, std::memory_order_relaxed);
            last_rwo_.wit_nodes.store(wit_nodes, std::memory_order_relaxed);
            const auto t_ws2 = std::chrono::steady_clock::now();
            BlockWriteSet ws2 = collect_write_set(state2, sink_, rc2.computed_storage_roots(), blk.header, rev2);
            const uint32_t ws_us = us_of(t_ws2, std::chrono::steady_clock::now());
            // The fold-stat line of this collection (Z6M_DEBUG_FOLD): its loop
            // and print sit between the two time takes that surround it, so
            // ws_us and undo_us do not charge for it.
            if (fold_debug_) {
                size_t encoded_bytes = 0;
                for (const auto& n : ws2.nodes_put) encoded_bytes += n.rlp.size();
                sys_println(std::string{"{\"fold_stat\":{\"block\":"} + std::to_string(blk.header.number) +
                            ",\"nodes_put\":" + std::to_string(ws2.nodes_put.size()) +
                            ",\"nodes_unlinked\":" + std::to_string(ws2.nodes_unlink.size()) +
                            ",\"encoded_bytes\":" + std::to_string(encoded_bytes) + "}}");
            }
            const auto t_undo2 = std::chrono::steady_clock::now();
            ws2.undo = project_undo(recorder_, ws2);
            const uint32_t undo_us = us_of(t_undo2, std::chrono::steady_clock::now());
            ws2.bal = std::move(bal_row);  // empty when not recorded: put_bal skips it
            const auto t_body2 = std::chrono::steady_clock::now();
            silkworm::rlp::encode(ws2.body_rlp, static_cast<const silkworm::BlockBody&>(blk));
            last_rwo_.ws_us.store(ws_us, std::memory_order_relaxed);
            last_rwo_.undo_us.store(undo_us, std::memory_order_relaxed);
            last_rwo_.body_us.store(us_of(t_body2, std::chrono::steady_clock::now()), std::memory_order_relaxed);
            last_rwo_.ws_put.store(
                static_cast<uint32_t>(std::min<size_t>(ws2.nodes_put.size(), UINT32_MAX)), std::memory_order_relaxed);
            last_rwo_.ws_unlink.store(
                static_cast<uint32_t>(std::min<size_t>(ws2.nodes_unlink.size(), UINT32_MAX)), std::memory_order_relaxed);
            return ws2;
        };

        if (plan.commit == BlockPlan::Commit::batch) {
            assert(!defer_witness);
            // The batch owns the commit: the caches follow now (to the same values), the write set joins the overlay.
            apply_caches(ws);
            clear_deferred_witness();   // nothing was deferred on this path
            clear_root_writes_only();
            try {
                if (take_commit_fault()) throw std::bad_alloc{};
                batch_.append(std::move(ws), staged);
            } catch (...) {
                // No memory: the maps may hold rows of this block, so the whole batch goes; staged_guard still owns the witness.
                fail_block(out, true, Error::kDbIo);
                return out;
            }
            staged_guard.armed = false;  // the batch owns the witness from here
        } else if (cfg_.async_commit) {
            // VALID goes back now; the write set lands in the background (a crash in between loses this block, as SAFE_NOSYNC allows).
            try {
                if (root_writes_only) {
                    // The commit thread owns what the block held until the after-reply work is done, then hands it to the reaper.
                    commit_.run([this, plan, heldb = held.hand_off(), blk = std::move(block), rev, number,
                                           bal_row = std::move(deferred_bal_row), staged_w = staged, due_w = dump_due,
                                           anc = anc_set, late_work]() mutable {
                        leave_engine_cpu(cfg_.engine_cpu);  // not the engine's pin
                        BlockWriteSet ws2{};
                        try {
                            ws2 = late_work(*heldb, blk, rev, std::move(bal_row));
                        } catch (...) {
                            // Out of memory: the block is not in the database; sync() reports it as a failed commit.
                            sys_println(std::string{"{\"root_writes_only_late\":{\"block\":"} +
                                        std::to_string(number) + ",\"why\":\"exception\"}}");
                            last_rwo_.root_bad.store(1, std::memory_order_relaxed);
                            commit_err_ = Error::kDbIo;
                            return;
                        }
                        Bytes block_rlp;
                        silkworm::rlp::encode(block_rlp, blk);
                        build_deferred_witness(ws2, number, block_rlp, anc->headers, staged_w, due_w);
                        lower_io_priority();
                        const auto r = commit_or_append(ws2, number, plan.commit);
                        const auto settled = settle_witness(number, staged_w, due_w, r.has_value());
                        if (r) {
                            publish_witness_settle(settled);  // the write the next block's sync() waits for
                        } else {
                            commit_err_ = r.error();
                            sys_println(std::string{"{\"commit_failed\":{\"block\":"} +
                                        std::to_string(number) + ",\"error\":\"" +
                                        to_string(r.error()) + "\"}}");
                        }
                        // The read transaction was released before the reply: any thread may destroy it.
                        if (reaper_ != nullptr && heldb->deferrable()) {
                            (void)reaper_->submit(std::move(heldb));
                        }
                    }, fixed_off);
                } else {
                    commit_.run([this, plan, ws = std::move(ws), number, staged_w = staged, due_w = dump_due, defer_witness,
                                           block_rlp = std::move(deferred_block_rlp), anc = anc_set]() mutable {
                        leave_engine_cpu(cfg_.engine_cpu);  // not the engine's pin
                        if (defer_witness) {
                            build_deferred_witness(ws, number, block_rlp, anc->headers, staged_w, due_w);
                        } else {
                            clear_deferred_witness();
                        }
                        clear_root_writes_only();  // this block ran none; the next line must not repeat an older one's
                        lower_io_priority();
                        const auto r = commit_or_append(ws, number, plan.commit);
                        const auto settled = settle_witness(number, staged_w, due_w, r.has_value());
                        if (r) {
                            publish_witness_settle(settled);  // the write the next block's sync() waits for
                        } else {
                            commit_err_ = r.error();
                            sys_println(std::string{"{\"commit_failed\":{\"block\":"} +
                                        std::to_string(number) + ",\"error\":\"" +
                                        to_string(r.error()) + "\"}}");
                        }
                    }, fixed_off);
                }
            } catch (...) {
                // No thread, so no commit: head_ must say the block is not in the database; the CL sends it again.
                fail_block(out, plan.on_overlay(), Error::kDbIo);
                return out;
            }
            staged_guard.armed = false;  // the commit thread settles it
        } else {
            bool staged_now = staged, dump_now = dump_due;
            if (defer_witness) {
                if (root_writes_only) {
                    // No commit thread: the after-reply work runs here, still before the reply.
                    try {
                        ws = late_work(*held.operator->(), block, rev, std::move(deferred_bal_row));
                    } catch (...) {
                        fail_block(out, plan.on_overlay(), Error::kDbIo);
                        return out;
                    }
                    silkworm::rlp::encode(deferred_block_rlp, block);
                } else {
                    clear_root_writes_only();
                }
                build_deferred_witness(ws, number, deferred_block_rlp, ancestors, staged_now, dump_now);
                staged_guard.armed = staged_now;  // a throw from the commit takes it back out
            } else {
                clear_deferred_witness();
                clear_root_writes_only();
            }
            const auto r = commit_or_append(ws, number, plan.commit);
            staged_guard.armed = false;
            const auto settled = settle_witness(number, staged_now, dump_now, r.has_value());
            if (!r) {
                fail_block(out, plan.on_overlay(), r.error());
                return out;
            }
            publish_witness_settle(settled);
            read_commit_phases(out.us);  // this block's own (they landed with its commit)
            if (cfg_.coalesce_meter) out.coalesce = coalesce_.report();  // this block's: it has landed
        }

        out.status = Outcome::Status::kValid;
        out.latest_valid_hash = head_.hash;
        // Every reader of the block is joined by here: the code advises it issued are the block's final count.
        out.us.code_ra_n = static_cast<uint32_t>(std::min<uint64_t>(db_.code_ra_n(), UINT32_MAX));
        out.us.code_ra_pages = static_cast<uint32_t>(std::min<uint64_t>(db_.code_ra_pages(), UINT32_MAX));
        out.us.ext_lookups = static_cast<uint32_t>(std::min<uint64_t>(db_.extent_lookups(), UINT32_MAX));
        out.us.ext_willneed_kib =
            static_cast<uint32_t>(std::min<uint64_t>(db_.extent_willneed_bytes() >> 10, UINT32_MAX));
        // The tail ends here; what runs next is the teardown, timed by TotalUs, which reads this point
        // (Micros::teardown): the locals below `held` go out of scope, and then `held` itself -- which is handed
        // to the reaper rather than freed. Every thread of this block has been joined by now (the launcher
        // before the fold, in its guard otherwise; the commit thread holds the write set, which is
        // self-contained), and the snapshot is aborted, so nothing ties the block's objects to this thread.
        t_leave = clock::now();
        out.us.tail = us_between(t_tail, t_leave);
        out.us.release = us_between(t_tail, t_released);
        out.us.stage = us_between(t_released, t_staged);
        out.us.commit = us_between(t_staged, t_leave);
        // Handed off to the commit thread with --root-writes-only (the after-reply work owns
        // what the block held); a no-op there, as it is on every other exit.
        held.defer();
        return out;
    } catch (...) {
        // The one place catching (...) is right: Blockchain, evmone and RLP
        // decoding can all throw, and a throw here must abort a transaction,
        // not the process.
        out.status = Outcome::Status::kInternalError;
        out.internal = Error::kDbIo;
        return out;
    }
}

}  // namespace zilkworm::host
