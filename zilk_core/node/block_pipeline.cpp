// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "block_pipeline.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <iterator>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <magic_enum/magic_enum.hpp>

#ifdef __linux__
#include <sched.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <zilk_core/core/common/util.hpp>

#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/execution/respec.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/protocol/blockchain.hpp>
#include <zilk_core/core/protocol/param.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/dev/root_checker.hpp>
#include <zilk_core/node/bundle_assembler.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/pool_fold.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/root_mismatch.hpp>
#include <zilk_core/node/spec_chains.hpp>
#include <zilk_core/node/warm_queue.hpp>
#include <zilk_core/node/write_set.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

using ::silkworm::cmd::state_transition::RootChecker;

namespace {

#ifdef __linux__
//! "a-b,c,d-e" into `set`; false when it names no CPU.
bool parse_cpu_list(const std::string& l, cpu_set_t& set) {
    CPU_ZERO(&set);
    size_t pos = 0;
    while (pos < l.size()) {
        size_t end = l.find(',', pos);
        if (end == std::string::npos) end = l.size();
        const std::string part = l.substr(pos, end - pos);
        const size_t dash = part.find('-');
        try {
            const int a = std::stoi(part.substr(0, dash));
            const int b = dash == std::string::npos ? a : std::stoi(part.substr(dash + 1));
            for (int c = a; c <= b && c < CPU_SETSIZE; ++c) CPU_SET(static_cast<size_t>(c), &set);
        } catch (...) {
        }
        pos = end + 1;
    }
    return CPU_COUNT(&set) > 0;
}

//! The CPUs for a thread that must not share the engine thread's core: the
//! pool's when `pool_cpus` names any, else the ones the process was started
//! with, less the engine's (every online CPU would step outside a taskset).
cpu_set_t helper_cpus(const std::string& pool_cpus, int engine_cpu) {
    cpu_set_t set;
    if (pool_cpus.empty() || !parse_cpu_list(pool_cpus, set)) {
        set = cpus::startup();
        if (CPU_COUNT(&set) == 0) {  // the kernel would not say: every online CPU
            const long n = sysconf(_SC_NPROCESSORS_ONLN);
            for (long c = 0; c < n && c < CPU_SETSIZE; ++c) CPU_SET(static_cast<size_t>(c), &set);
        }
        if (engine_cpu >= 0 && CPU_COUNT(&set) > 1) CPU_CLR(static_cast<size_t>(engine_cpu), &set);
    }
    return set;
}

//! A thread the engine thread started has the engine's one-CPU mask (see
//! thread_pool.hpp): the commit and the speculation launcher move off it.
void leave_engine_cpu(int engine_cpu, const std::string& pool_cpus) noexcept {
    if (engine_cpu < 0) return;
    try {
        const cpu_set_t set = helper_cpus(pool_cpus, engine_cpu);
        (void)sched_setaffinity(0, sizeof(set), &set);
    } catch (...) {
    }
}
#else
void leave_engine_cpu(int, const std::string&) noexcept {}
#endif

//! Major page faults (ru_majflt) taken so far by the whole process, or by the
//! calling thread alone. The database is read through mmap, so a read that
//! misses the page cache is one of these: it is what a cold read costs a block
//! (~0.3 ms, ~3 ms while the QLC drive is in a slow state). RUSAGE_SELF adds up
//! every thread (~1 us with the node's 75, 3.5 us with 160), so a block takes a
//! handful of samples and never one per transaction. 0 where it is not counted.
uint64_t major_faults(bool whole_process) noexcept {
#ifdef __linux__
    struct rusage ru;
    if (getrusage(whole_process ? RUSAGE_SELF : RUSAGE_THREAD, &ru) == 0 && ru.ru_majflt > 0) {
        return static_cast<uint64_t>(ru.ru_majflt);
    }
#else
    (void)whole_process;
#endif
    return 0;
}

//! The faults between two samples. The counter only grows (a thread's count joins the
//! process's when it exits), but a figure on the VALID line must never wrap.
uint32_t faults_between(uint64_t from, uint64_t to) noexcept {
    return static_cast<uint32_t>(std::min<uint64_t>(to >= from ? to - from : 0, UINT32_MAX));
}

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
    uint32_t spent_us() const noexcept {
        return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(spent_).count());
    }

  private:
    std::chrono::steady_clock::duration spent_{};
};

//! What the serial pass's meter reads of the serial state's backend (SerialStats::probe): the reads that reached it,
//! and how long they took. DbHostBackend counts them already, and times each (the "db_*" figures), on the one thread
//! that executes the serial pass; the meter takes the difference between two samples.
silkworm::BackendReads serial_backend_reads(const void* backend) noexcept {
    return static_cast<const DbHostBackend*>(backend)->backend_reads();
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
    for (unsigned i = 0; i < Id::kLaps; ++i) f.marks += st.phase[i].n;
    return f;
}

//! Threads the helper pool holds beyond the speculative workers: the helpers that only warm from the shared queue
//! (Config::warm_io_threads). None without a speculative pass.
unsigned warm_helpers(const BlockPipeline::Config& c) noexcept {
    return c.warm_shared && c.prewarm_threads > 1 ? c.warm_io_threads : 0u;
}

//! Whether the pipeline keeps threads for the re-speculation (Config::respec_mode): it needs the speculative pass and its
//! captures.
bool respec_enabled(const BlockPipeline::Config& c) noexcept {
    return c.respec_mode != 0 && c.respec_threads > 0 && c.reuse_mode != 0 && c.prewarm_threads > 1;
}

//! Whether block `number` is run with it: always when it is on, on the blocks whose bit 2 is set when it alternates (bit 0 is
//! the warming's, so that the two A/B runs cross).
bool respec_this_block(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return respec_enabled(c) && (c.respec_mode == 1 || (number & 4u) != 0);
}

//! One read of the early key prefetch. Flat reads (accounts, code, slots) run
//! before any trie walk, each queue in `order`: the transaction that needs the
//! key first (block-wide keys first), so the earliest reads the speculative
//! workers will make are the first in flight.
struct KeyRead {
    enum class Kind : uint8_t { kAccount, kAccountCode, kSlot, kTrieAccount, kTrieSlot };
    Kind kind{Kind::kAccount};
    evmc::address addr{};
    evmc::bytes32 slot{};
    uint32_t order{0};
};

evmc::bytes32 hash_address(const evmc::address& a) noexcept {
    return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{a.bytes, 20}));
}

evmc::bytes32 hash_slot(const evmc::bytes32& s) noexcept {
    return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{s.bytes, 32}));
}

//! Touches one byte per page of a value the database returned (a view into the
//! mapped file), so every page it spans is in memory afterwards.
void touch_pages(ByteView v) noexcept {
    const volatile uint8_t* p = v.data();
    for (size_t i = 0; i < v.size(); i += 4096) (void)p[i];
    if (!v.empty()) (void)p[v.size() - 1];
}

evmc::address address_from_hex(std::string_view hex) noexcept {
    evmc::address a{};
    if (const auto b = silkworm::from_hex(hex); b && b->size() == sizeof(a.bytes)) {
        std::memcpy(a.bytes, b->data(), sizeof(a.bytes));
    }
    return a;
}

//! A slot index as the EVM keys it: a big-endian 32-byte word.
evmc::bytes32 slot_key(uint64_t i) noexcept {
    evmc::bytes32 k{};
    for (size_t b = 0; b < 8; ++b) k.bytes[31 - b] = static_cast<uint8_t>(i >> (8 * b));
    return k;
}

//! The flat-state keys a block touches whatever its transactions do, known from
//! the decoded block alone (no sender recovery): the block-start system contracts
//! (EIP-4788 and EIP-2935; the serial pass runs them, the speculative workers
//! never do), the coinbase (credited with every fee), withdrawal recipients
//! (credited last), and each transaction's recipient, whose code a call runs,
//! and its access-list entries.
std::vector<KeyRead> early_flat_keys(const Block& block, evmc_revision rev) {
    constexpr uint32_t kLast = 0xFFFFFFFFu;
    std::vector<KeyRead> out;
    auto acc = [&out](const evmc::address& a, bool code, uint32_t order) {
        out.push_back(KeyRead{code ? KeyRead::Kind::kAccountCode : KeyRead::Kind::kAccount, a, {}, order});
    };
    auto sl = [&out](const evmc::address& a, const evmc::bytes32& s, uint32_t order) {
        out.push_back(KeyRead{KeyRead::Kind::kSlot, a, s, order});
    };
    // EIP-4788 keeps the beacon root at timestamp % 8191 and the timestamp 8191
    // later; EIP-2935 keeps the parent hash at (number - 1) % 8191.
    if (rev >= EVMC_CANCUN) {
        const evmc::address beacon = address_from_hex("000F3df6D732807Ef1319fB7B8bB8522d0Beac02");
        const uint64_t i = block.header.timestamp % 8191;
        acc(beacon, true, 0);
        sl(beacon, slot_key(i), 0);
        sl(beacon, slot_key(i + 8191), 0);
    }
    if (rev >= EVMC_PRAGUE) {
        const evmc::address history = address_from_hex("0000F90827F1C53A10CB7A02335B175320002935");
        acc(history, true, 0);
        sl(history, slot_key((block.header.number - 1) % 8191), 0);
    }
    acc(block.header.beneficiary, false, 0);
    if (block.withdrawals) {
        for (const auto& w : *block.withdrawals) acc(w.address, false, kLast);
    }
    for (size_t i = 0; i < block.transactions.size(); ++i) {
        const auto& tx = block.transactions[i];
        const auto order = static_cast<uint32_t>(2 * i + 1);
        if (tx.to) acc(*tx.to, true, order);
        for (const auto& e : tx.access_list) {
            acc(e.account, false, order);
            for (const auto& k : e.storage_keys) sl(e.account, k, order);
        }
    }
    return out;
}

//! The senders, once recovered: each transaction's first read in the workers.
std::vector<KeyRead> sender_keys(const Block& block) {
    std::vector<KeyRead> out;
    out.reserve(block.transactions.size());
    for (size_t i = 0; i < block.transactions.size(); ++i) {
        if (const auto s = block.transactions[i].sender()) {
            out.push_back(KeyRead{KeyRead::Kind::kAccount, *s, {}, static_cast<uint32_t>(2 * i)});
        }
    }
    return out;
}

//! Sorts by `order` and drops repeats, keeping the first (the earliest need). An
//! account that any repeat reads with code is read with code.
void normalize(std::vector<KeyRead>& v) {
    std::stable_sort(v.begin(), v.end(),
                     [](const KeyRead& a, const KeyRead& b) { return a.order < b.order; });
    using Key = std::array<uint8_t, 53>;
    auto key_of = [](const KeyRead& r) {
        Key k{};
        k[0] = static_cast<uint8_t>(r.kind == KeyRead::Kind::kSlot ? 1 : 0);
        std::memcpy(k.data() + 1, r.addr.bytes, 20);
        std::memcpy(k.data() + 21, r.slot.bytes, 32);
        return k;
    };
    std::set<Key> with_code;
    for (const auto& r : v) {
        if (r.kind == KeyRead::Kind::kAccountCode) with_code.insert(key_of(r));
    }
    std::set<Key> seen;
    std::vector<KeyRead> out;
    out.reserve(v.size());
    for (auto r : v) {
        const Key k = key_of(r);
        if (!seen.insert(k).second) continue;
        if (r.kind == KeyRead::Kind::kAccount && with_code.count(k) != 0) r.kind = KeyRead::Kind::kAccountCode;
        out.push_back(r);
    }
    v.swap(out);
}

//! The trie walks for the same keys, in the same order.
std::vector<KeyRead> trie_of(const std::vector<KeyRead>& flat) {
    std::vector<KeyRead> out;
    out.reserve(flat.size());
    for (const auto& r : flat) {
        KeyRead t = r;
        t.kind = r.kind == KeyRead::Kind::kSlot ? KeyRead::Kind::kTrieSlot : KeyRead::Kind::kTrieAccount;
        out.push_back(t);
    }
    return out;
}

//! What the speculative pass may assume about a transaction before its payload
//! has been validated. The workers execute with nothing between them and the
//! EVM, but evmone only asserts its preconditions (compiled out of a release
//! build): a transaction whose gas limit is below its intrinsic gas starts with
//! an allowance that wrapped around, and one that declares 2^62 gas runs until
//! it has burnt it, with memory that grows as the gas allows and no way to stop
//! it from outside. Any proposer can send such a payload, and a pool
//! transaction needs only a balance. So a transaction is speculated only if it
//! passes what the serial pass applies to every transaction before it executes
//! one (pre_validate_transaction, via pre_validate_block_body) and declares no
//! more gas than a valid block of this height could allow.
struct SpecLimits {
    evmc_revision rev{EVMC_FRONTIER};
    uint64_t chain_id{0};
    std::optional<intx::uint256> base_fee;
    std::optional<intx::uint256> blob_gas_price;
    //! The most gas one transaction may declare, and the most that the
    //! transactions one worker is given may declare together.
    uint64_t gas_cap{0};

    bool admits(const silkworm::Transaction& tx) const {
        return tx.gas_limit <= gas_cap &&
               silkworm::protocol::pre_validate_transaction(tx, rev, chain_id, base_fee, blob_gas_price) ==
                   silkworm::ValidationResult::kOk;
    }
};

//! The limits for a block on top of a parent of `parent_gas_limit`. The cap is
//! the header's gas limit, held to what a valid header could carry (within 1/1024
//! of its parent's, twice the parent's at the London fork). `h` must be a header
//! that has passed validate_block_header, or one read from the database: the blob
//! price below is a series whose length the excess blob gas sets, and a crafted
//! one does not end in any useful time.
SpecLimits spec_limits(const BlockHeader& h, uint64_t parent_gas_limit, const ChainConfig& chain) {
    SpecLimits l;
    l.rev = chain.revision(h.number, h.timestamp);
    l.chain_id = chain.chain_id;
    l.base_fee = h.base_fee_per_gas;
    l.blob_gas_price = h.blob_gas_price(chain);
    uint64_t base = parent_gas_limit;
    if (chain.london_block && h.number == *chain.london_block) base *= silkworm::protocol::kElasticityMultiplier;
    const uint64_t step = base / 1024;
    const uint64_t legal = base > UINT64_MAX - step ? UINT64_MAX : base + step;
    l.gas_cap = std::min({h.gas_limit, legal, silkworm::protocol::kMaxGasLimit});
    return l;
}

//! Gives the speculative workers their transactions: all of a sender's go to
//! one bucket, in order (so their nonces chain and a later one is not rejected
//! before it has read anything), chosen by its address. A bucket takes at most
//! `cap` of gas limits in total: that bounds what one worker can burn at
//! `cap` gas however the payload is built (a valid block's transactions fit
//! the block's gas together, and a bucket holds only some of them). A
//! transaction left out has no capture, and with it every later one of its
//! sender, which could not execute without it; the serial pass executes them
//! or rejects the block.
class SpecBuckets {
  public:
    SpecBuckets(unsigned buckets, uint64_t cap) : of_(buckets), used_(buckets, 0), cap_{cap} {}

    //! Whether transaction i, which carries `tx`, was given to a worker.
    bool place(size_t i, const silkworm::Transaction& tx) {
        const auto& snd = tx.sender();
        if (!snd || left_out_.count(*snd) != 0) return false;
        uint32_t h = 0;
        std::memcpy(&h, snd->bytes + 16, 4);
        const size_t b = h % of_.size();
        if (tx.gas_limit > cap_ - used_[b]) {
            left_out_.insert(*snd);
            return false;
        }
        used_[b] += tx.gas_limit;
        of_[b].push_back(i);
        return true;
    }
    //! A transaction speculation refuses to run at all (SpecLimits::admits).
    void leave_out(const silkworm::Transaction& tx) {
        if (const auto& snd = tx.sender()) left_out_.insert(*snd);
    }
    std::vector<std::vector<size_t>> take() { return std::move(of_); }
    //! The senders left out so far (for the VALID line: Micros::spec_left_out).
    size_t left_out() const noexcept { return left_out_.size(); }

  private:
    std::vector<std::vector<size_t>> of_;
    std::vector<uint64_t> used_;  //!< gas limits given to each bucket; never above cap_
    const uint64_t cap_;
    std::unordered_set<evmc::address> left_out_;
};

//! What the speculative pass's workers run on when a test or a harness has set Config::spec_read_probe_for_test: the
//! database backend, behind a call to the probe before every read that reaches it (so one that a cache would have answered
//! pays too: the test runs without one). Never made otherwise, so the node's reads are the backend's own.
class ProbedBackend final : public ::zilkworm::HostBackend {
  public:
    using Probe = std::function<void(unsigned, const evmc::address&, const evmc::bytes32&)>;
    ProbedBackend(const ::zilkworm::HostBackend& inner, const Probe& probe) noexcept : inner_{inner}, probe_{probe} {}

    bool get_account(const evmc::address& a, ::zilkworm::Account& out) const noexcept override {
        probe_(0, a, evmc::bytes32{});
        return inner_.get_account(a, out);
    }
    bool get_storage(const evmc::address& a, const evmc::bytes32& key, evmc::bytes32& out) const noexcept override {
        probe_(1, a, key);
        return inner_.get_storage(a, key, out);
    }
    ByteView get_code(const evmc::bytes32& code_hash) const noexcept override {
        probe_(2, evmc::address{}, code_hash);
        return inner_.get_code(code_hash);
    }
    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override { return inner_.get_node(h); }
    std::optional<std::pair<evmc::bytes32, ByteView>> get_node_at(const evmc::bytes32& owner,
                                                                  std::span<const uint8_t> path) const noexcept override {
        return inner_.get_node_at(owner, path);
    }

  private:
    const ::zilkworm::HostBackend& inner_;
    const Probe& probe_;
};

//! What one speculative worker did with the transactions it ran, for the VALID line (Micros::spec_*): a cache line of its own,
//! written by that thread alone and read after the workers have been joined.
struct alignas(64) SpecSlot {
    std::chrono::steady_clock::time_point end{};  //!< when it finished its last run; unset for a thread that ran no transaction
    std::chrono::nanoseconds busy{};              //!< the time inside the runs it was given (a run: a chain, or the bucket)
    uint32_t txs{0};                              //!< transactions it ran
    uint64_t max_tx_gas{0};                       //!< the heaviest gas limit among them
};

//! Early reads of the flat state a block is certain to touch, on dedicated
//! reader threads, one read transaction each. The engine thread queues reads
//! twice -- the block-wide keys at decode, the senders once recovered -- and
//! seals the queue; a launcher thread creates the readers, so the engine thread
//! pays for one thread creation. prefetch::Prefetcher is not used: it takes its
//! jobs at construction, its readers wait for a first advance(), and its
//! finish() runs every job to the end, where this one stops at once on cancel().
class KeyPrefetch {
  public:
    //! `flat`: the flat cache's reader, noted before the readers' transactions are
    //! begun. A row it holds is not read again; one it lacks is read and offered to it,
    //! so that the speculative workers find it there.
    KeyPrefetch(const HostDb& db, unsigned threads, int nice, std::string pool_cpus, int engine_cpu,
                FlatCache::Reader flat = {})
        : db_{db}, nice_{nice}, pool_cpus_{std::move(pool_cpus)}, engine_cpu_{engine_cpu}, flat_{flat} {
        try {
            launcher_ = std::thread([this, threads] {
                tune_thread();  // before any clone: the engine thread's pin is inherited
                std::vector<std::thread> readers;
                try {
                    for (unsigned t = 0; t < std::max(1u, threads); ++t) readers.emplace_back([this] { run(); });
                } catch (...) {
                    // Fewer readers than asked for; those that started still read.
                }
                for (auto& r : readers) r.join();
            });
        } catch (...) {
            // No thread, no prefetch: speculation only, the block is unaffected.
        }
    }
    ~KeyPrefetch() {
        cancel();
        join();
    }
    KeyPrefetch(const KeyPrefetch&) = delete;
    KeyPrefetch& operator=(const KeyPrefetch&) = delete;

    //! Queue reads, each list sorted by `order`; merged in after what is queued.
    void add(std::vector<KeyRead> flat, std::vector<KeyRead> trie) {
        {
            std::lock_guard lk{mu_};
            merge_into(flat_q_, std::move(flat));
            merge_into(trie_q_, std::move(trie));
        }
        cv_.notify_all();
    }
    //! No more reads will be queued: the readers finish the queue and exit.
    void seal() {
        {
            std::lock_guard lk{mu_};
            sealed_ = true;
        }
        cv_.notify_all();
    }
    //! The readers stop after the read each has in hand; what is queued is dropped.
    void cancel() {
        {
            std::lock_guard lk{mu_};
            stop_ = true;
        }
        cv_.notify_all();
    }
    //! Waits for every reader: after cancel(), or after seal() once the queue drains.
    void join() {
        if (launcher_.joinable()) launcher_.join();
    }
    size_t keys() const noexcept { return keys_.load(); }
    size_t positions() const noexcept { return positions_.load(); }

  private:
    static void merge_into(std::deque<KeyRead>& q, std::vector<KeyRead> more) {
        auto by_order = [](const KeyRead& a, const KeyRead& b) { return a.order < b.order; };
        std::deque<KeyRead> out;
        std::merge(q.begin(), q.end(), more.begin(), more.end(), std::back_inserter(out), by_order);
        q.swap(out);
    }

    void run() {
        tune_thread();
        auto rt = db_.begin_read();
        if (!rt) return;
        for (;;) {
            KeyRead r;
            {
                std::unique_lock lk{mu_};
                cv_.wait(lk, [&] { return stop_ || sealed_ || !flat_q_.empty() || !trie_q_.empty(); });
                if (stop_ || (flat_q_.empty() && trie_q_.empty())) break;
                auto& q = flat_q_.empty() ? trie_q_ : flat_q_;
                r = q.front();
                q.pop_front();
            }
            try {
                read_one(*rt, r);
            } catch (...) {
                // Speculation only: a read that fails is one the workers make themselves.
            }
        }
    }

    void read_one(const HostDb::Txn& rt, const KeyRead& r) {
        switch (r.kind) {
            case KeyRead::Kind::kSlot: {
                evmc::bytes32 held{};
                if (flat_.storage(r.addr, r.slot, held) == FlatCache::Hit::kMiss) {
                    flat_.fill_storage(r.addr, r.slot, db_.get_storage(rt, r.addr, r.slot));
                }
                keys_.fetch_add(1, std::memory_order_relaxed);
                break;
            }
            case KeyRead::Kind::kAccount:
            case KeyRead::Kind::kAccountCode: {
                const auto acc = read_account(rt, r.addr);
                if (acc && r.kind == KeyRead::Kind::kAccountCode && !acc->is_eoa()) read_code(rt, acc->code_hash);
                keys_.fetch_add(1, std::memory_order_relaxed);
                break;
            }
            case KeyRead::Kind::kTrieAccount:
                positions_.fetch_add(prefetch::warm_path(db_, rt, evmc::bytes32{}, hash_address(r.addr)),
                                     std::memory_order_relaxed);
                break;
            case KeyRead::Kind::kTrieSlot:
                positions_.fetch_add(prefetch::warm_path(db_, rt, hash_address(r.addr), hash_slot(r.slot)),
                                     std::memory_order_relaxed);
                break;
        }
    }

    //! The account as the flat cache holds it, else from mdbx (and offered to it).
    std::optional<AccountRow> read_account(const HostDb::Txn& rt, const evmc::address& a) {
        AccountRow held;
        switch (flat_.account(a, held)) {
            case FlatCache::Hit::kPresent: return held;
            case FlatCache::Hit::kAbsent: return std::nullopt;
            case FlatCache::Hit::kMiss: break;
        }
        auto row = db_.get_account(rt, a);
        flat_.fill_account(a, row);
        return row;
    }

    //! Reads the code of `code_hash` into the page cache and the flat cache, and
    //! hands back what it read (empty if there is none), owned by `keep`.
    ByteView read_code_body(const HostDb::Txn& rt, const evmc::bytes32& code_hash,
                            std::shared_ptr<const Bytes>& keep) {
        keep = flat_.code(code_hash);
        if (keep) return ByteView{keep->data(), keep->size()};
        const auto code = db_.get_code(rt, code_hash);
        if (!code) return {};
        touch_pages(*code);
        flat_.fill_code(code_hash, *code);
        return *code;
    }

    void read_code(const HostDb::Txn& rt, const evmc::bytes32& code_hash) {
        std::shared_ptr<const Bytes> keep;
        const ByteView c = read_code_body(rt, code_hash, keep);
        // An EIP-7702 delegation (0xef0100 || target) runs the target's code.
        if (c.size() == 23 && c[0] == 0xef && c[1] == 0x01 && c[2] == 0x00) {
            evmc::address target{};
            std::memcpy(target.bytes, c.data() + 3, sizeof(target.bytes));
            const auto t = read_account(rt, target);
            if (t && !t->is_eoa()) {
                std::shared_ptr<const Bytes> keep_target;
                (void)read_code_body(rt, t->code_hash, keep_target);
            }
        }
    }

    //! A thread inherits its creator's CPU mask, and the engine thread is pinned
    //! when engine_cpu is set: the readers take the pool's CPUs (the CPUs the
    //! process was given, less the engine's, when none are named) instead, so
    //! they never share the engine's core.
    void tune_thread() const {
#ifdef __linux__
        const cpu_set_t set = helper_cpus(pool_cpus_, engine_cpu_);
        (void)sched_setaffinity(0, sizeof(set), &set);
        if (nice_ > 0) (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), nice_);
#endif
    }

    const HostDb& db_;
    const int nice_;
    const std::string pool_cpus_;
    const int engine_cpu_;
    const FlatCache::Reader flat_;
    std::thread launcher_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<KeyRead> flat_q_, trie_q_;
    bool sealed_{false}, stop_{false};
    std::atomic<size_t> keys_{0}, positions_{0};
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
    explicit BlockHeld(const HostDb& db) : w{db.begin_read()} {}

    //! The block's read snapshot. It belongs to the thread that began it, which must end it: an open one
    //! is never handed on (deferrable()).
    Result<HostDb::Txn> w;
    std::optional<KeyPrefetch> key_pf;
    std::optional<DbHostBackend> backend;
    std::vector<uint8_t> empty_blob;  //!< what `state` is over
    std::optional<::zilkworm::DirectState> state;
    std::shared_ptr<const AncestorSet> anc_set;
    // What the speculative workers fill and read, joined before any of this is destroyed (see LauncherGuard).
    std::vector<prefetch::PathJob> spec_jobs;
    std::vector<std::vector<size_t>> assign;  // static buckets
    std::optional<SpecChains> spec_chains;     // the sender chains (also built, for the count, when the buckets are used)
    prefetch::NodeCache node_cache;
    std::optional<silkworm::ReuseTable> reuse_table;
    // The re-speculation's plan and version map (respec.hpp): its threads read the table, the block and this map, and are
    // joined before any of it is destroyed (RespecGuard in execute()). After the table, which it refers to.
    std::optional<silkworm::RespecRun> respec;
    // The speculative workers' trie-path warming (warm_queue.hpp): each holds a set with a node per path, some 3 thousand
    // on a mainnet block. Joined before any of this is destroyed, like the rest.
    std::optional<prefetch::WarmQueue> warm_queue;  // engaged when the warming is shared
    prefetch::JobSet warm_seen_off;                 // not shared: the distinct paths of the lists, only counted
    std::optional<silkworm::protocol::Blockchain> chain;
    std::optional<RootChecker> rc;

    //! Whether it may be destroyed on another thread: no read transaction is open.
    bool deferrable() const noexcept { return !w.has_value() || !*w; }
    //! Whatever thread of the block's still runs against it stops and is joined (they have been: the early
    //! key prefetch is joined before the fold). Idempotent.
    void quiesce() noexcept {
        try {
            if (key_pf) {
                key_pf->cancel();
                key_pf->join();
            }
        } catch (...) {
        }
    }
};

//! The owner of execute()'s BlockHeld. It is declared before every local that refers to what it holds -- the
//! launcher's guard, which joins the workers, among them -- so it goes out of scope after them all, which is
//! where the members of BlockHeld used to be destroyed. If defer() was called (the block is answered VALID) and
//! nothing of the block is still tied to this thread, it hands the objects to the reaper there; otherwise, and
//! when the reaper would not take them, they are destroyed there and then, in the same order as before.
class HeldBlock {
  public:
    //! `reaper` may be null (nothing is deferred). `inlined` is set to 1 when the reaper was there but would
    //! not take the objects, so a slow teardown can be told from a slow reaper.
    HeldBlock(const HostDb& db, Reaper* reaper, uint32_t& inlined)
        : held_{std::make_unique<BlockHeld>(db)}, reaper_{reaper}, inlined_{inlined} {}
    HeldBlock(const HeldBlock&) = delete;
    HeldBlock& operator=(const HeldBlock&) = delete;
    ~HeldBlock() {
        if (!deferred_ || reaper_ == nullptr || !held_ || !held_->deferrable()) return;  // freed below, here
        held_->quiesce();
        if (reaper_->submit(std::move(held_)) == Reaper::Took::kFull) inlined_ = 1;
    }

    BlockHeld* operator->() const noexcept { return held_.get(); }
    //! The block was answered VALID and everything it held has been joined: free it on the reaper's thread.
    void defer() noexcept { deferred_ = true; }

  private:
    std::unique_ptr<BlockHeld> held_;
    Reaper* const reaper_;
    uint32_t& inlined_;
    bool deferred_{false};
};

//! Every thread that begins a read transaction keeps a slot in libmdbx's reader
//! table until it exits (the environment is opened without MDBX_NOTLS). The
//! pool's threads each take one on their first read and keep it for life, and
//! the readers of the early key prefetch and of the pool's rounds are alive
//! beside them. When the table is full begin_read() fails in whichever thread
//! comes last: a worker skips its work without a word, and an engine thread
//! answers SYNCING. So thread counts the table cannot hold are cut to ones it
//! can, and the cut is logged, instead of failing block after block.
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
    const unsigned room = slots > kOthers ? slots - kOthers : 0;
    const unsigned asked_io = warm_helpers(cfg);
    const unsigned pool = std::max({cfg.prewarm_threads + asked_io, cfg.prefetch_threads, 2u});
    // The re-speculation's threads are kept for life too.
    const unsigned asked_respec = respec_enabled(cfg) ? cfg.respec_threads : 0u;
    if (pool + cfg.key_prefetch_threads + cfg.pool_prewarm_threads + asked_respec <= room) return;
    const unsigned asked_pool = pool, asked_key = cfg.key_prefetch_threads, asked_rounds = cfg.pool_prewarm_threads;
    cfg.key_prefetch_threads = std::min(cfg.key_prefetch_threads, room / 4);
    cfg.pool_prewarm_threads = std::min(cfg.pool_prewarm_threads, room / 4);
    if (asked_respec != 0) cfg.respec_threads = std::min(cfg.respec_threads, room / 8);
    const unsigned using_respec = respec_enabled(cfg) ? cfg.respec_threads : 0u;
    const unsigned pool_room = std::max(room - cfg.key_prefetch_threads - cfg.pool_prewarm_threads - using_respec, 2u);
    cfg.prewarm_threads = std::min(cfg.prewarm_threads, pool_room);
    cfg.prefetch_threads = std::min(cfg.prefetch_threads, pool_room);
    // The workers come first; what is left of the pool's room goes to the helpers.
    cfg.warm_io_threads =
        std::min(cfg.warm_io_threads, pool_room > cfg.prewarm_threads ? pool_room - cfg.prewarm_threads : 0u);
    sys_println(std::string{"{\"reader_budget\":{\"slots\":"} + std::to_string(slots) +
                ",\"others\":" + std::to_string(kOthers) + ",\"asked\":{\"pool\":" + std::to_string(asked_pool) +
                ",\"key_prefetch\":" + std::to_string(asked_key) + ",\"pool_rounds\":" + std::to_string(asked_rounds) +
                ",\"warm_io\":" + std::to_string(asked_io) +
                ",\"respec\":" + std::to_string(asked_respec) +
                "},\"using\":{\"prewarm\":" + std::to_string(cfg.prewarm_threads) +
                ",\"prefetch\":" + std::to_string(cfg.prefetch_threads) +
                ",\"key_prefetch\":" + std::to_string(cfg.key_prefetch_threads) +
                ",\"pool_rounds\":" + std::to_string(cfg.pool_prewarm_threads) +
                ",\"warm_io\":" + std::to_string(warm_helpers(cfg)) +
                ",\"respec\":" + std::to_string(using_respec) + "}}}");
}

}  // namespace


BlockPipeline::BlockPipeline(HostDb& db, Config cfg)
    : db_{db},
      cfg_{std::move(cfg)},
      shared_nodes_{cfg_.shared_node_cache_bytes},
      flat_cache_{cfg_.flat_cache_bytes} {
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
                                              [engine_cpu = cfg_.engine_cpu, pool_cpus = cfg_.pool_cpus] {
                                                  leave_engine_cpu(engine_cpu, pool_cpus);
                                              },
                                              kReaperStartDelay);
            if (r->live()) reaper_ = std::move(r);
        } catch (...) {
            // No reaper: every block frees what it held on the spot.
        }
    }
    if (cfg_.serial_meter) serial_mark_ns_ = measure_mark_ns();
    if (cfg_.keep_witness > 0 && cfg_.emit_witness) {
        witness_store_ = std::make_unique<WitnessStore>(cfg_.keep_witness, cfg_.witness_dir,
                                                        /*incremental=*/true);
    }
    // The speculative workers, and beside them the helpers that only warm from the shared queue (none unless asked for).
    const unsigned n = std::max({cfg_.prewarm_threads + warm_helpers(cfg_), cfg_.prefetch_threads, 2u});
    pool_threads_ = std::make_unique<ThreadPool>(n);
#ifdef __linux__
    if (!cfg_.pool_cpus.empty()) {
        cpu_set_t set;
        if (parse_cpu_list(cfg_.pool_cpus, set)) {
            std::atomic<unsigned> done{0};
            pool_threads_->parallel_for(n, [&](unsigned) {
                (void)sched_setaffinity(0, sizeof(set), &set);
                done.fetch_add(1);
                while (done.load() < n) std::this_thread::yield();
            });
        }
    }
    if (cfg_.pool_nice > 0) {
        // Every pool thread lowers its own priority once (a thread's nice is
        // its own on Linux). Raising it back would need privileges: these
        // threads only ever help the engine thread, so they stay lowered.
        std::atomic<unsigned> done{0};
        const int nice = cfg_.pool_nice;
        pool_threads_->parallel_for(n, [&](unsigned) {
            (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), nice);
            done.fetch_add(1);
            // Hold until every thread has taken one task, so each sets its own.
            while (done.load() < n) std::this_thread::yield();
        });
    }
#endif
    if (respec_enabled(cfg_)) {
        // The re-speculation's own threads (respec.hpp): the speculative pool runs one batch at a time and its threads are
        // warming trie paths when the serial pass starts. Tuned like the pool's.
        const unsigned t = cfg_.respec_threads;
        respec_pool_ = std::make_unique<ThreadPool>(t);
#ifdef __linux__
        cpu_set_t set;
        CPU_ZERO(&set);
        const bool pin = !cfg_.pool_cpus.empty() && parse_cpu_list(cfg_.pool_cpus, set);
        if (pin || cfg_.pool_nice > 0) {
            std::atomic<unsigned> done{0};
            const int nice = cfg_.pool_nice;
            respec_pool_->parallel_for(t, [&](unsigned) {
                if (pin) (void)sched_setaffinity(0, sizeof(set), &set);
                if (nice > 0) (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), nice);
                done.fetch_add(1);
                while (done.load() < t) std::this_thread::yield();
            });
        }
#endif
    }
}

BlockPipeline::~BlockPipeline() {
    stop_.store(true);
    {
        std::lock_guard lk{pool_mu_};
        pool_kick_ = true;
    }
    pool_cv_.notify_all();
    if (pool_thread_.joinable()) pool_thread_.join();
    if (commit_.joinable()) commit_.join();
    if (respec_launcher_.joinable()) respec_launcher_.join();  // execute() joins it; this is for a throw it did not expect
    reaper_.reset();  // frees whatever blocks still wait there, before anything they refer to goes
}

void BlockPipeline::set_txpool(TxPool* pool) {
    pool_ = pool;
    if (pool_ != nullptr && !pool_thread_.joinable()) {
        pool_thread_ = std::thread([this] { pool_loop_(); });
    }
}

void BlockPipeline::pool_loop_() {
    using clock = std::chrono::steady_clock;
    auto window_open = [this] {
        const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            clock::now().time_since_epoch()).count();
        return now_ms - last_commit_at_ms_.load() <= static_cast<int64_t>(cfg_.pool_prewarm_window_ms);
    };
    bool budget_set = false;
    uint64_t budget_head = 0;
    size_t budget_left = 0;
    bool again = false;  // the last round filled its batch: run the next one without waiting
    while (!stop_.load()) {
        if (!again) {
            // Open window: poll every pool_prewarm_idle_ms, so a transaction accepted
            // mid-window is warmed within a poll (a fixed 2 s timer left most of the
            // window idle). Closed: the long timer.
            std::unique_lock lk{pool_mu_};
            const auto wait = window_open() ? std::chrono::milliseconds(cfg_.pool_prewarm_idle_ms)
                                            : std::chrono::milliseconds(2000);
            pool_cv_.wait_for(lk, wait, [&] { return pool_kick_ || stop_.load(); });
            pool_kick_ = false;
        }
        again = false;
        if (stop_.load()) break;
        if (executing_.load() || pool_ == nullptr || cfg_.chain == nullptr) continue;
        if (!window_open()) continue;
        const HeadInfo head = this->head();
        if (!budget_set || budget_head != head.number) {
            budget_set = true;
            budget_head = head.number;
            budget_left = cfg_.pool_prewarm_budget;  // entries per head: bounds the reads it adds
        }
        if (budget_left == 0) continue;
        // Small rounds: one must end before the next payload arrives, or its
        // reads compete with the critical path (measured: 2,048-transaction
        // rounds on a backlog were interrupted 29 times in 50).
        const size_t round_cap = std::min<size_t>(256, budget_left);
        auto entries = pool_->to_warm(head.number, round_cap, intx::uint256{head_base_fee_lo_.load()});
        if (entries.empty()) continue;
        const auto t0 = clock::now();
        try {
            // A template for the next block: the head's header carried
            // forward. Base fee and gas limit are the head's; a transaction
            // the next block would reject on them is one it would not include.
            // One reader for the round, noted before any transaction of it is begun: a round
            // that spans a commit is simply no longer served (FlatCache).
            const FlatCache::Reader round_flat = flat_cache_.reader();
            Block tmpl;
            // What BLOCKHASH answers in the workers' states, hashed once for all of them.
            std::vector<::zilkworm::BlockHashEntry> window;
            const auto kept = ancestor_cache_.get();
            if (kept && kept->head_number == head.number && kept->head_hash == head.hash && !kept->headers.empty()) {
                // The cache moves to a head only once its block has landed in the database, so a
                // match is also what the read of the head's row proves in the other branch: the
                // round runs on the head's state, not on its parent's while the commit is going.
                tmpl.header = kept->headers.back();
                window = kept->hashes;
            } else {
                auto rt0 = db_.begin_read();
                if (!rt0) continue;
                auto hrlp = db_.get_header_rlp(*rt0, head.number);
                if (!hrlp) continue;
                {
                    ByteView v{*hrlp};
                    if (!silkworm::rlp::decode(v, tmpl.header)) continue;
                }
                const uint64_t first = head.number > cfg_.ancestors ? head.number - cfg_.ancestors : 1;
                for (uint64_t n = first; n <= head.number; ++n) {
                    auto rlp = db_.get_header_rlp(*rt0, n);
                    if (!rlp) continue;
                    BlockHeader h;
                    ByteView v{*rlp};
                    if (silkworm::rlp::decode(v, h)) window.push_back(block_hash_entry(h.number, h.hash()));
                }
                rt0->abort();
            }
            tmpl.header.parent_hash = head.hash;
            tmpl.header.number = head.number + 1;
            tmpl.header.timestamp += 12;
            tmpl.header.gas_used = 0;
            tmpl.transactions.reserve(entries.size());
            for (const auto& e : entries) tmpl.transactions.push_back(e->tx);

            const unsigned W = std::max(2u, std::min<unsigned>(cfg_.pool_prewarm_threads,
                                                               static_cast<unsigned>(tmpl.transactions.size())));
            // The pool admits a transaction for what its sender can pay, not for
            // what a block can hold, and a round cannot be interrupted inside a
            // transaction: one that declares more gas than the head's limit is
            // not run (the next block could not include it), and no worker is
            // given more than that in all.
            const SpecLimits lim = spec_limits(tmpl.header, tmpl.header.gas_limit, *cfg_.chain);
            SpecBuckets buckets{W, lim.gas_cap};
            for (size_t i = 0; i < tmpl.transactions.size(); ++i) {
                const auto& tx = tmpl.transactions[i];
                if (lim.admits(tx)) {
                    buckets.place(i, tx);
                } else {
                    buckets.leave_out(tx);
                }
            }
            const std::vector<std::vector<size_t>> assign = buckets.take();
            std::atomic<size_t> positions{0};
            std::vector<std::thread> workers;
            // The workers reference this frame's locals, so whatever started is
            // joined on every way out of here -- a failed thread creation
            // included, which would otherwise destroy joinable threads.
            struct Joiner {
                std::vector<std::thread>& v;
                ~Joiner() {
                    for (auto& w : v) {
                        if (w.joinable()) w.join();
                    }
                }
            } joiner{workers};
            workers.reserve(W);
            for (unsigned t = 0; t < W; ++t) {
                if (assign[t].empty()) continue;
                workers.emplace_back([&, t] {
                    try {
                        auto rt = db_.begin_read();
                        if (!rt) return;
                        auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
                        ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
                        if (!st.sanitize()) return;
                        DbHostBackend be{db_, *rt};
                        be.set_flat_cache(round_flat);
                        WitnessRecorder rec;
                        st.attach_host(be, rec);
                        st.insert_block_hashes(window);
                        auto rs = silkworm::protocol::rule_set_factory(*cfg_.chain);
                        if (!rs) return;
                        silkworm::ExecutionProcessor proc{tmpl, *rs, st, *cfg_.chain};
                        for (const size_t i : assign[t]) {
                            if (executing_.load() || stop_.load()) break;  // a payload arrived
                            silkworm::Receipt r;
                            proc.execute_transaction(tmpl.transactions[i], r);
                        }
                        size_t n = 0;
                        for (const auto& [addr, ar] : rec.accounts()) {
                            if (executing_.load() || stop_.load()) break;
                            const auto owner = std::bit_cast<evmc::bytes32>(
                                ::silkworm::keccak256(ByteView{addr.bytes, 20}));
                            n += prefetch::warm_path(db_, *rt, evmc::bytes32{}, owner);
                            for (const auto& [slot, pre] : ar.slots) {
                                n += prefetch::warm_path(db_, *rt, owner, std::bit_cast<evmc::bytes32>(
                                                                              ::silkworm::keccak256(ByteView{slot.bytes, 32})));
                            }
                        }
                        positions.fetch_add(n);
                    } catch (...) {
                    }
                });
            }
            for (auto& w : workers) w.join();
            // Only a round that ran to the end has warmed what it was given;
            // an interrupted one leaves the entries for the next round.
            if (executing_.load() || stop_.load()) {
                pool_stats_.interrupted.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            pool_->mark_warmed(entries, head.number);
            budget_left -= std::min(budget_left, entries.size());
            again = entries.size() == round_cap;
            pool_stats_.rounds.fetch_add(1, std::memory_order_relaxed);
            pool_stats_.txs.fetch_add(entries.size(), std::memory_order_relaxed);
            pool_stats_.positions.fetch_add(positions.load(), std::memory_order_relaxed);
            pool_stats_.ms.fetch_add(static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t0).count()),
                std::memory_order_relaxed);
        } catch (...) {
        }
    }
}

std::optional<Bytes> BlockPipeline::witness(uint64_t block) const {
    return witness_store_ ? witness_store_->get(block) : std::nullopt;
}

Result<void> BlockPipeline::sync() {
    if (commit_.joinable()) commit_.join();
    if (commit_err_) {
        const Error e = *commit_err_;
        commit_err_.reset();
        refresh_head();  // the database is the truth; the failed block is not in it
        return std::unexpected(e);
    }
    return {};
}

namespace {
//! Put the calling thread's IO in the idle class, so the kernel serves the
//! critical path's reads (speculation, prefetch) before the commit's page
//! writes. Every window showed prefetch outliers of 1-2 s coinciding with
//! the previous block's commit. Best effort: ignored where unsupported.
void lower_io_priority() noexcept {
#ifdef __linux__
    constexpr int kIoprioWhoProcess = 1;
    constexpr int kIoprioClassIdle = 3;
    constexpr int kIoprioClassShift = 13;
    (void)syscall(SYS_ioprio_set, kIoprioWhoProcess, 0, kIoprioClassIdle << kIoprioClassShift);
#endif
}

//! Microseconds between two readings of the commit thread's clock, for the phase figures
//! (Outcome::Micros::commit_*), which are cut the way execute() cuts its own.
uint32_t phase_us(const std::chrono::steady_clock::time_point& a, const std::chrono::steady_clock::time_point& b) {
    return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(b - a).count());
}
}  // namespace

Result<void> BlockPipeline::commit_now(const BlockWriteSet& ws, uint64_t number) {
    using clock = std::chrono::steady_clock;
    const auto t0 = clock::now();
    auto w = db_.begin_write();
    if (!w) return std::unexpected(w.error());
    const auto t_begin_write = clock::now();
    if (auto r = db_.commit_block(*w, ws); !r) return r;
    const auto t_block = clock::now();
    // What the block dirtied, for the write-coalescing meter. mdbx counts the pages as they are touched, so this is two
    // loads, not a walk; taken before the commit, which is what hands the pages to the disk.
    uint64_t dirty_bytes = 0, retired_bytes = 0;
    if (cfg_.coalesce_meter) {
        MDBX_txn_info info{};
        if (mdbx_txn_info(w->raw(), &info, /*scan_rlt=*/false) == MDBX_SUCCESS) {
            dirty_bytes = info.txn_space_dirty;
            retired_bytes = info.txn_space_retired;
        }
    }
    if (auto r = w->commit(); !r) return std::unexpected(r.error());
    const auto t_txn = clock::now();
    // The database holds this block now, and only now may the shared node cache and
    // the flat cache follow it. A failed commit returned above and leaves them tagged
    // with the parent head, which is still what the database holds.
    shared_nodes_.apply(ws);
    const auto t_shared = clock::now();
    // Likewise the ancestors: the next block's window is this one's plus this block.
    ancestor_cache_.advance(ws.header);
    flat_cache_.apply(ws);
    const auto t_flat = clock::now();
    if (cfg_.after_commit) {
        try { cfg_.after_commit(number); } catch (...) {}
    }
    const auto t_after = clock::now();
    last_commit_at_ms_.store(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
    {
        std::lock_guard lk{pool_mu_};
        pool_kick_ = true;
    }
    pool_cv_.notify_one();
    last_commit_ms_.store(static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count()));
    // Below the commit's own figure, which is what the loop guards on: six relaxed stores is nothing,
    // but they are not the commit's time either, and a reader cannot see a half-filled set anyway --
    // it reads them once this thread has been joined.
    last_commit_phases_.begin_write.store(phase_us(t0, t_begin_write), std::memory_order_relaxed);
    last_commit_phases_.block.store(phase_us(t_begin_write, t_block), std::memory_order_relaxed);
    last_commit_phases_.txn.store(phase_us(t_block, t_txn), std::memory_order_relaxed);
    last_commit_phases_.shared.store(phase_us(t_txn, t_shared), std::memory_order_relaxed);
    last_commit_phases_.flat.store(phase_us(t_shared, t_flat), std::memory_order_relaxed);
    last_commit_phases_.after.store(phase_us(t_flat, t_after), std::memory_order_relaxed);
    // After the commit's own figure is taken: the meter's time is not the commit's. Only blocks that landed are
    // metered.
    if (cfg_.coalesce_meter) coalesce_.observe(ws, dirty_bytes, retired_bytes);
    return {};
}

void BlockPipeline::read_commit_phases(Outcome::Micros& us) const noexcept {
    us.commit_begin_write = last_commit_phases_.begin_write.load(std::memory_order_relaxed);
    us.commit_block = last_commit_phases_.block.load(std::memory_order_relaxed);
    us.commit_txn = last_commit_phases_.txn.load(std::memory_order_relaxed);
    us.commit_shared = last_commit_phases_.shared.load(std::memory_order_relaxed);
    us.commit_flat = last_commit_phases_.flat.load(std::memory_order_relaxed);
    us.commit_after = last_commit_phases_.after.load(std::memory_order_relaxed);
    us.commit_persist = last_commit_phases_.persist.load(std::memory_order_relaxed);
    us.commit_flush = last_commit_phases_.flush.load(std::memory_order_relaxed);
    us.wit_defer_mode = last_wit_defer_.mode.load(std::memory_order_relaxed);
    us.wit_defer_us = last_wit_defer_.us.load(std::memory_order_relaxed);
    us.wit_defer_bytes = last_wit_defer_.bytes.load(std::memory_order_relaxed);
}

void BlockPipeline::build_deferred_witness(BlockWriteSet& ws, uint64_t number, const Bytes& block_rlp,
                                           const std::vector<BlockHeader>& ancestors, bool& staged, bool& dump_due) {
    const auto t0 = std::chrono::steady_clock::now();
    Bytes genesis_rlp;
    silkworm::rlp::encode(genesis_rlp, cfg_.genesis);
    auto built = assemble_from_recorder(recorder_, ByteView{block_rlp}, ByteView{genesis_rlp}, ancestors, cfg_.network);
    uint32_t mode = 1, bytes = 0;
    if (built) {
        bytes = static_cast<uint32_t>(built->size());
        if (witness_store_) {
            staged = true;
            dump_due = witness_store_->stage(number, std::move(*built));
        } else {
            ws.witness = std::move(*built);
        }
    } else {
        // Before the reply this would re-run the block without reuse; after it, the block is VALID (its root and receipts
        // were checked) and only its witness is missing. Loud, because it is our bug.
        mode = 3;
        std::string detail = std::string{"{\"witness_deferred_failed\":{\"block\":"} + std::to_string(number) +
                             ",\"error\":\"" + to_string(built.error()) + "\"";
        if (built.error() == Error::kWitnessCodeMismatch) {
            if (const auto m = last_code_mismatch()) {
                detail += ",\"key\":\"" + silkworm::to_hex(ByteView{m->key.bytes, 32}) + "\",\"keccak_of_bytes\":\"" +
                          silkworm::to_hex(ByteView{m->keccak_of_bytes.bytes, 32}) + "\",\"len\":" + std::to_string(m->len);
            }
        }
        sys_println(detail + "}}");
    }
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count();
    last_wit_defer_.mode.store(mode, std::memory_order_relaxed);
    last_wit_defer_.us.store(static_cast<uint32_t>(us), std::memory_order_relaxed);
    last_wit_defer_.bytes.store(bytes, std::memory_order_relaxed);
}

//! Runs on whichever thread committed the block, once its commit has been
//! tried. A witness of a block that did not land goes before any dump, so a
//! dump written after this cannot hold it.
BlockPipeline::WitnessSettle BlockPipeline::settle_witness(uint64_t number, bool staged, bool dump_due, bool landed) {
    WitnessSettle st;
    if (!staged) return st;
    if (!landed) {
        witness_store_->erase(number);
        return st;
    }
    using clock = std::chrono::steady_clock;
    const auto t_persist = clock::now();
    witness_store_->persist(number);  // incremental: this block's witness only
    const auto t_flush = clock::now();
    if (dump_due) witness_store_->flush();
    const auto t_end = clock::now();
    // The write that last_commit_ms_ never saw: it is timed here because the commit thread spends it
    // after that figure is taken, and the next block waits for it in its sync().
    st.persist_us = phase_us(t_persist, t_flush);
    st.flush_us = phase_us(t_flush, t_end);
    return st;
}

void BlockPipeline::refresh_head() {
    auto r = db_.begin_read();
    if (!r) return;
    const Meta m = db_.get_meta(*r);
    set_head_(m.head, m.head_hash, m.state_root);
    // Every caller reaches here with no write in flight (sync() has joined the
    // commit thread, and the engine holds its mutex across unwind and apply), so
    // the head read here is the head this block will execute on. The caches keep
    // what they hold only if they were built for exactly that head.
    shared_nodes_.bind(m.head, m.head_hash);
    flat_cache_.bind(m.head, m.head_hash);
}

BlockPipeline::SharedNodesIo BlockPipeline::load_shared_nodes(const std::filesystem::path& dir) {
    SharedNodesIo rep;
    rep.attempted = true;
    if (!shared_nodes_.enabled()) {
        rep.why = "the shared node cache is off";
        return rep;
    }
    const auto h = head();
    // The load itself leaves the cache as a cold start left it when its file
    // fails half-way (cache_persist.hpp); the report says which it was.
    auto r = cache_persist::load(shared_nodes_, dir, h.number, h.hash, h.state_root);
    shared_nodes_load_ = r;
    return r;
}

BlockPipeline::SharedNodesIo BlockPipeline::dump_shared_nodes(const std::filesystem::path& dir) {
    SharedNodesIo rep;
    rep.attempted = true;
    if (!shared_nodes_.enabled()) {
        rep.why = "the shared node cache is off";
        return rep;
    }
    // The caller has stopped everything that serves or executes; a background
    // commit can still be landing, and its apply() moves the tag while the
    // dump walks the shards. Join it, so the file carries the head its entries
    // are valid at and nothing moves while they are read.
    if (auto r = sync(); !r) {
        rep.why = to_string(r.error());
        return rep;
    }
    const auto tag = shared_nodes_.tag();
    if (!tag.valid) {
        rep.why = "the cache holds nothing";
        return rep;
    }
    // The state root is the tag's third part. The head has it when the two
    // agree on the block -- number and hash, or the root could be one a load
    // would pair with entries of another state; if they do not (nothing does,
    // once sync() has run), a zero root is written, which no load can mistake
    // for a match.
    evmc::bytes32 state_root{};
    const auto h = head();
    if (h.number == tag.number && h.hash == tag.hash) state_root = h.state_root;
    return cache_persist::dump(shared_nodes_, dir, tag.number, tag.hash, state_root);
}

BlockPipeline::Outcome BlockPipeline::execute(Block&& block) {
    Outcome out{};
    if (reaper_) out.us.reap = reaper_->last_us();
#ifdef __linux__
    // Whichever thread runs the block is pinned for the call, and has its own
    // mask back after it. The pin used to stay for the thread's life, on the
    // assumption that it does engine work only; the catch-up thread also applies
    // diffs, and the reader threads that starts inherited the single CPU.
    struct EnginePin {
        cpu_set_t before;
        bool active{false};
        ~EnginePin() {
            if (active) (void)sched_setaffinity(0, sizeof(before), &before);
        }
    } engine_pin;
    if (cfg_.engine_cpu >= 0 && sched_getaffinity(0, sizeof(engine_pin.before), &engine_pin.before) == 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(static_cast<size_t>(cfg_.engine_cpu), &set);
        engine_pin.active = sched_setaffinity(0, sizeof(set), &set) == 0;
    }
#endif
    executing_.store(true);
    struct Executing {
        std::atomic<bool>& f;
        ~Executing() { f.store(false); }
    } executing_guard{executing_};
    if (cfg_.chain == nullptr) {
        out.status = Outcome::Status::kInternalError;
        out.internal = Error::kBadPayload;
        return out;
    }
    // The previous block's commit may still be running. It must land before
    // this block's snapshot is taken (the snapshot has to include it) and
    // before any write transaction can begin (mdbx has one writer).
    using clock = std::chrono::steady_clock;
    // Microseconds, for Outcome::Micros: the *_ms fields below are cut to whole
    // milliseconds, and the stretches between them were not timed at all.
    auto us_between = [](clock::time_point a, clock::time_point b) {
        return static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::microseconds>(b - a).count());
    };
    auto us_since = [us_between](clock::time_point t) { return us_between(t, clock::now()); };
    // Major faults are counted from before the pipeline's own clock starts, so the
    // sample is not inside any stretch; the phases below are deltas of later samples.
    FaultProbe faults;
    const uint64_t mf_start = faults.sample();
    const uint64_t mf_thread_start = major_faults(false);
    // Set just before the success return: what runs after it is the destructors of
    // everything this block held, and TotalMs times them (Micros::teardown).
    clock::time_point t_leave{};
    bool faults_closed = false;
    const auto t_sync = clock::now();
    if (auto r = sync(); !r) {
        out.status = Outcome::Status::kInternalError;
        out.internal = r.error();
        return out;
    }
    const auto t_refresh = clock::now();
    refresh_head();
    out.sync_ms = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t_sync).count());
    const auto t_setup = clock::now();
    out.us.commit_wait = us_between(t_sync, t_refresh);
    out.us.refresh_head = us_between(t_refresh, t_setup);
    out.us.sync = us_between(t_sync, t_setup);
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
        }
    } shared_stats{out, shared_nodes_, shared_nodes_.stats()};
    // What the flat cache has answered so far: the block's share is the difference.
    const FlatCache::Stats flat0 = flat_cache_.enabled() ? flat_cache_.stats() : FlatCache::Stats{};
    struct TotalMs {
        Outcome& o;
        clock::time_point t0;
        const clock::time_point& leaving;  //!< see t_leave
        FaultProbe& faults;
        uint64_t faults0, thread_faults0;
        const bool& faults_closed;  //!< the success path has written the fault totals already
        ~TotalMs() {
            const auto t1 = clock::now();
            o.pipeline_ms = static_cast<uint32_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count());
            o.us.pipeline = static_cast<uint32_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
            // Only a block that reached its success return has a teardown to report. One
            // that fell back keeps the re-run's (it was assigned into `out`), and the
            // totals here cover both runs, as pipeline_ms always has.
            if (leaving != clock::time_point{}) {
                o.us.teardown = static_cast<uint32_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(t1 - leaving).count());
            }
            if (!faults_closed) {
                o.majflt.total = faults_between(faults0, faults.sample());
                o.majflt.engine = faults_between(thread_faults0, major_faults(false));
            }
            o.us.probe = faults.spent_us();
        }
    } total_ms{out, t_sync, t_leave, faults, mf_start, mf_thread_start, faults_closed};
    auto ms_since = [](clock::time_point t) {
        return static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t).count());
    };

    // Step 1. The Engine API contract, not an optimisation: a payload whose
    // parent we do not have is SYNCING, which is exactly what a consensus
    // client expects from an execution layer that is behind.
    if (block.header.number != head_.number + 1 || block.header.parent_hash != head_.hash) {
        out.status = Outcome::Status::kSyncing;
        return out;
    }

    try {
        // The flat cache's reader for everything this block reads, noted BEFORE the
        // snapshot is opened (see FlatCache): refresh_head() has tagged the cache with
        // the head this block executes on, and no commit can land until the block is done.
        const FlatCache::Reader flat_reader = flat_cache_.reader();
        // What this block builds that is costly to free -- the snapshot, the state, the node cache, the reuse
        // table, ... -- is in `held`, a heap object that goes out of scope after every local below. On the
        // success path (held.defer(), at the end) it is handed to the reaper and freed after VALID has been
        // answered; on every other exit it is destroyed right there, as the locals were. The names below are
        // references into it.
        HeldBlock held{db_, reaper_.get(), out.us.reap_inline};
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

        // Early key prefetch. The keys the block touches whatever its transactions
        // do go out now, before sender recovery; the senders follow once recovered
        // (below). Speculation only: nothing is recorded or written. Off unless
        // configured, and not for tiny blocks.
        auto& key_pf = held->key_pf;
        if (cfg_.key_prefetch_threads > 0 && block.transactions.size() >= 4) {
            key_pf.emplace(db_, cfg_.key_prefetch_threads, cfg_.pool_nice, cfg_.pool_cpus, cfg_.engine_cpu,
                           flat_reader);
            auto flat = early_flat_keys(block, cfg_.chain->revision(block.header.number, block.header.timestamp));
            normalize(flat);
            auto trie = cfg_.key_prefetch_trie ? trie_of(flat) : std::vector<KeyRead>{};
            key_pf->add(std::move(flat), std::move(trie));
        }
        const auto t_kp = clock::now();

        recorder_.reset();
        bal_recorder_.reset();
        sink_.reset();
        const auto t_rs = clock::now();

        // Every value the recorder sees is as of the parent block.
        auto& backend = held->backend.emplace(db_, *w, cfg_.verify_account_trie);
        backend.set_flat_cache(flat_reader);

        auto& empty_blob = held->empty_blob;
        empty_blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
        auto& state = held->state.emplace(std::span<uint8_t>{empty_blob.data(), empty_blob.size()});
        if (!state.sanitize()) {
            out.status = Outcome::Status::kInternalError;
            out.internal = Error::kWitnessIncomplete;
            return out;
        }
        state.attach_host(backend, recorder_);

        out.setup_ms = ms_since(t_setup);
        // Ancestors, for BLOCKHASH and for check_root's prev-root lookup. The cache has them from the
        // previous block when its head is this block's parent (ancestor_cache.hpp); otherwise they
        // are read, decoded and hashed here, as they always were.
        const auto t_anc = clock::now();
        out.us.begin_read = us_between(t_setup, t_rd);
        out.us.key_pf = us_between(t_rd, t_kp);
        out.us.reset = us_between(t_kp, t_rs);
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
        out.ancestors_ms = ms_since(t_anc);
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
        // Always, not only for large blocks: the serial execution can now
        // start while speculative workers still run, and Transaction::sender()
        // caches its result without a lock -- every sender must be cached
        // before two threads can reach the same transaction.
        if (block.transactions.size() >= 2) {
            const unsigned nthreads = std::min<unsigned>(
                pool_threads_->size(), std::min<unsigned>(24u, static_cast<unsigned>(block.transactions.size())));
            std::atomic<size_t> next{0};
            pool_threads_->parallel_for(nthreads, [&](unsigned) {
                for (;;) {
                    const size_t i = next.fetch_add(1);
                    if (i >= block.transactions.size()) break;
                    (void)block.transactions[i].sender();
                }
            });
        }
        out.senders_ms = ms_since(t_snd);
        const auto t_note = clock::now();
        out.us.senders = us_between(t_snd, t_note);
        // The pool takes its mutex here and the early key prefetch queues its second
        // batch: no *_ms field covered either (Micros::pool_note).
        if (pool_ != nullptr) pool_->note_senders(block);
        if (key_pf) {
            // Phase two: each sender is its transaction's first read in the workers.
            auto senders = sender_keys(block);
            normalize(senders);
            auto trie = cfg_.key_prefetch_trie ? trie_of(senders) : std::vector<KeyRead>{};
            key_pf->add(std::move(senders), std::move(trie));
            key_pf->seal();
        }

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
        out.us.pool_note = us_between(t_note, t_pre);
        clock::time_point t_launch0{}, t_launch1{};  // around the launcher thread's creation
        // These outlive the block below: the workers reference them and are
        // joined only before the fold. (The two vectors and the node cache are in `held`.)
        auto& spec_jobs = held->spec_jobs;
        auto& assign = held->assign;
        std::mutex jobs_mu;
        std::atomic<unsigned> exec_done{0};
        std::atomic<size_t> spec_tx_done{0};
        size_t spec_total = 0;
        // When half and nine tenths of the speculated transactions had published their capture (steady_clock ns; 0 never).
        std::atomic<int64_t> spec_t50_ns{0}, spec_t90_ns{0};
        // The index of the last transaction any worker published, for the tail's place in the block (Micros::spec_last_index).
        std::atomic<size_t> spec_last_index{0};
        std::atomic<size_t> spec_warmed{0};
        // Set when the block is answered without the rest of the speculation:
        // the workers stop at their next transaction.
        std::atomic<bool> spec_cancel{false};
        unsigned spawned = 0;
        // Nodes the warming threads read go straight into the per-block
        // cache (sharded; no merge).
        auto& node_cache = held->node_cache;
        node_cache.reserve(16384);
        // The cross-block cache, for the warming threads below. refresh_head()
        // tagged it with the head this block executes on, and every reader here
        // opens its snapshot after that, so what they read and fill is that head.
        prefetch::SharedNodeCache* const shared = shared_nodes_.enabled() ? &shared_nodes_ : nullptr;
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
        bool speculate = cfg_.prewarm_threads > 1 && block.transactions.size() >= 4 &&
                         ancestors.back().number + 1 == block.header.number;
        if (speculate) {
            const auto header_rules = silkworm::protocol::rule_set_factory(*cfg_.chain);
            speculate = header_rules != nullptr &&
                        header_rules->validate_block_header(block.header, state, /*with_future_timestamp_check=*/false) ==
                            silkworm::ValidationResult::kOk;
        }
        std::optional<SpecLimits> spec_lim;
        if (speculate) {
            spec_lim = spec_limits(block.header, ancestors.back().gas_limit, *cfg_.chain);
            for (size_t i = 0; speculate && i < block.transactions.size(); ++i) {
                speculate = spec_lim->admits(block.transactions[i]);
            }
        }
        // Per-transaction captures of the speculative pass, for the serial
        // pass to validate (shadow) or apply.
        auto& reuse_table = held->reuse_table;
        if (cfg_.reuse_mode != 0 && !no_reuse_once_ && speculate) {
            reuse_table.emplace(block.transactions.size(), cfg_.reuse_mode == 2 ? silkworm::ReuseTable::Mode::kApply
                                                                                : silkworm::ReuseTable::Mode::kShadow);
        }
        // --spec-race: the barrier releases at the cap and the serial pass runs beside the workers still going,
        // taking each capture as it is published, waiting (within bounds) for one that is being made, and executing
        // what no worker has begun. It needs the table; --pipeline-walk already starts the pass at once and waits
        // for every capture, so with it the race is nothing.
        const bool spec_race = reuse_table && cfg_.spec_race && !cfg_.pipeline_walk;
        // The speculative workers' trie-path warming (warm_queue.hpp). Before the guard below, so that the workers that
        // reference these are joined before they go.
        bool shared_warm = false;                    // Config::warm_shared, and every worker can run at once
        unsigned warm_barrier_limit = 0;             // the threads the drain was held to through the barrier; 0: no queue
        auto& warm_queue = held->warm_queue;         // engaged when shared_warm
        auto& warm_seen_off = held->warm_seen_off;   // not shared: the distinct paths of the lists, only counted
        std::vector<prefetch::WarmSlot> warm_slots;  // each worker's and helper's own times, read after the join
        // How the transactions are given to the workers (Config::spec_schedule; spec_chains.hpp). By chains, the tasks 0 to
        // `claimers` - 1 each claim the next chain they can take until none is left, and `claimers_left` of them have not
        // yet stopped claiming; else each worker has a bucket (`assign`). `spec_chains` holds the block's chains either
        // way, for their number on the VALID line. Before the guard below, like the rest the workers read.
        const bool by_chains = spec_uses_chains(cfg_.spec_schedule, block.header.number);
        auto& spec_chains = held->spec_chains;
        unsigned claimers = 0;
        std::atomic<unsigned> claimers_left{0};
        size_t spec_left_out = 0;              // buckets: the senders the cap left out (chains: counted after the join)
        std::vector<SpecSlot> spec_slots;      // each worker's own figures, read after the join
        // How many paths are being warmed at this moment, and the most there were (Micros::warm_peak): each is a read on
        // the drive at most, so this is the queue depth the warming added.
        std::atomic<unsigned> warm_inflight{0}, warm_peak{0};
        // One path warmed, on the calling thread's own snapshot: what every worker and helper does with a path.
        auto warm_on = [&](const HostDb::Txn& txn) {
            const HostDb::Txn* const snap = &txn;
            return [&, snap](const prefetch::PathJob& j) -> size_t {
                const unsigned level = warm_inflight.fetch_add(1, std::memory_order_relaxed) + 1;
                struct InFlight {
                    std::atomic<unsigned>& n;
                    ~InFlight() { n.fetch_sub(1, std::memory_order_relaxed); }
                } in_flight{warm_inflight};
                for (unsigned peak = warm_peak.load(std::memory_order_relaxed);
                     peak < level && !warm_peak.compare_exchange_weak(peak, level, std::memory_order_relaxed);) {
                }
                if (cfg_.warm_probe_for_test) cfg_.warm_probe_for_test(j);
                return prefetch::warm_path(db_, *snap, j.first, j.second, nullptr, &node_cache, shared);
            };
        };
        // Declared after every local the workers touch (`held`, which owns most of them, included),
        // so that on any early exit it is destroyed -- joining them -- before those locals are. An
        // exit that finds them still running has no use for the rest of what
        // they do: they are told to stop, rather than waited out.
        struct LauncherGuard {
            std::thread* t{nullptr};
            std::atomic<bool>* cancel{nullptr};
            std::optional<prefetch::WarmQueue>* queue{nullptr};
            ~LauncherGuard() {
                if (t == nullptr || !t->joinable()) return;
                if (cancel != nullptr) cancel->store(true);
                if (queue != nullptr && queue->has_value()) (*queue)->wake();  // threads waiting for paths stop too
                t->join();
            }
        } launcher_guard;
        // The re-speculation's threads (respec.hpp) read the reuse table, the version map, the block and the ancestors, all of
        // which outlive this guard (it is declared after them). execute() stops and joins them as soon as the serial pass is
        // over; this does the same on every other way out, and before a re-run moves the block (rerun_without_reuse).
        std::atomic<bool> respec_cancel{false};
        struct RespecGuard {
            std::thread* t;
            std::atomic<bool>* cancel;
            ~RespecGuard() {
                if (t == nullptr || !t->joinable()) return;
                cancel->store(true);
                t->join();
            }
        } respec_guard{&respec_launcher_, &respec_cancel};
        auto stop_respec = [&] {
            respec_cancel.store(true);
            if (respec_launcher_.joinable()) respec_launcher_.join();
        };
        if (speculate) {
            const unsigned W = static_cast<unsigned>(
                std::min<size_t>(cfg_.prewarm_threads, block.transactions.size()));
            SpecBuckets buckets{W, spec_lim->gas_cap};
            std::vector<evmc::bytes32> skip = std::move(skip_prewarm_);
            skip_prewarm_.clear();
            std::sort(skip.begin(), skip.end());
            // The block's sender chains: what the workers claim by chains, and with the buckets only counted (spec_chains).
            auto& plan = spec_chains.emplace(spec_lim->gas_cap, cfg_.spec_chain_weighted);
            for (size_t i = 0; i < block.transactions.size(); ++i) {
                if (!reuse_table && !skip.empty() &&
                    std::binary_search(skip.begin(), skip.end(), block.transactions[i].hash())) {
                    continue;  // the pool already ran it on this head (and nothing is to be reused)
                }
                if (!by_chains) buckets.place(i, block.transactions[i]);
                if (const auto& snd = block.transactions[i].sender()) plan.add(i, *snd, block.transactions[i].gas_limit);
            }
            plan.seal();
            if (by_chains) {
                // The first `claimers` tasks claim chains (the pool starts the tasks in order, so these are the threads awake
                // first; one that wakes late finds fewer left and is not waited for beyond that). No more of them than there
                // are chains to take. A chain over the cap is left out as a whole: it is not queued, so no capture is awaited.
                claimers = static_cast<unsigned>(std::min<size_t>(W, plan.claimable_chains()));
                claimers_left.store(claimers);
                spawned = claimers;
                spec_total = plan.claimable_txs();
                spec_left_out = plan.over_cap_chains();
                if (reuse_table) {
                    for (const auto& c : plan.in_claim_order()) {
                        for (const size_t i : plan.indices(c)) reuse_table->queue(i);
                    }
                }
            } else {
                assign = buckets.take();
                spec_left_out = buckets.left_out();
            }
            // Iteration 1 of the speed loop: a worker signals when its
            // transactions have run, then goes on to warm the trie paths of
            // what it touched. The real execution starts as soon as every
            // worker has run (its rows are in memory by then) and overlaps
            // the path warming; the workers are joined only before the fold.
            for (unsigned t = 0; t < assign.size(); ++t) {  // (the buckets; none by chains)
                if (!assign[t].empty()) ++spawned;
                spec_total += assign[t].size();
                if (reuse_table) {
                    for (const size_t i : assign[t]) reuse_table->queue(i);
                }
            }
            if (reuse_table) {
                reuse_table->pipelined = cfg_.pipeline_walk;
                reuse_table->race = spec_race;
                reuse_table->race_limit_us = cfg_.spec_race_wait_us;
                reuse_table->race_budget_us = cfg_.spec_race_budget_us;
                reuse_table->race_reexec_max_gas = spec_race ? cfg_.spec_race_reexec_max_gas : 0;
                reuse_table->race_run_cap_us = cfg_.spec_race_run_cap_us;
                reuse_table->general_deltas = cfg_.reuse_general_deltas;
            }
            // Shared warming has a worker wait for the others to finish publishing, so every worker must be able to
            // run at once: none may wait for a pool thread that a waiting one holds. The pool holds at least
            // prewarm_threads. With no worker to publish there is nothing to share. Config::warm_alternate: odd
            // blocks only.
            shared_warm = cfg_.warm_shared && (!cfg_.warm_alternate || (block.header.number & 1u) != 0) &&
                          spawned > 0 && W <= pool_threads_->size();
            const unsigned helpers = shared_warm ? std::min(warm_helpers(cfg_), pool_threads_->size() - W) : 0u;
            warm_slots.resize(W + helpers);
            spec_slots.resize(W + helpers);
            // The barrier below sits until the last transaction this block speculated has published what it read, and the
            // warmers are the whole width deep through that wait: a thread that has taken a chunk of paths spends a
            // median 15 ms (p90 90 ms) of the wait on the drive, against the few workers still executing. Narrowing them
            // to warm_barrier_width for the length of the barrier is Config::warm_barrier, A/B-ed by block parity because
            // narrowing the drain is the direction the loop has been hurt by before (speed-loop.md rows 46-48). Decided
            // here, with the queue, so that the drain never starts this block at the full width.
            const bool warm_barrier = cfg_.warm_barrier_width != 0 && shared_warm &&
                                      ab_mode_on(cfg_.warm_barrier, block.header.number, kWarmBarrierBit);
            if (shared_warm) {
                warm_queue.emplace(spawned, W + helpers, &spec_cancel, cfg_.warm_width);
                // Only the arm that narrows touches the cap at all. A set_cap(0) on the other would be a lock and a
                // notify_all of every drainer that the treatment does not pay, and the arm that is supposed to be the
                // control would be the only one to pay it.
                if (warm_barrier) warm_queue->set_cap(cfg_.warm_barrier_width);
                // Not the cap that was asked for but the limit the queue runs at, so that the line can tell a drain that
                // was narrowed from one that was asked to be and was not (a cap at or above --warm-width narrows
                // nothing), and so that the chunk a take() cuts the queue into -- remaining / (2 * limit) -- can be
                // worked out from the log rather than guessed at from the flags.
                warm_barrier_limit = warm_queue->limit();
            }
            // One launcher thread drives the pool, so the caller can go on to
            // the real execution while the workers are still warming paths.
            //
            // Config::warm_shared (warm_queue.hpp): after each transaction a worker publishes the paths of what it
            // first touched there, a path two workers touched is queued once, and a thread that is done -- a worker
            // that has run its transactions or was given none, or one of the `helpers` (tasks W and up) -- warms from
            // the queue until it is empty and every worker has finished publishing, at most Config::warm_width of them
            // at a time (the others wait for a place). Off: each worker warms its own list, alone, after its last
            // transaction.
            auto worker = [&](unsigned t) {
                prefetch::WarmSlot& wslot = warm_slots[t];
                SpecSlot& sslot = spec_slots[t];
                // Whether this task runs transactions: by chains, the first `claimers` do; else the workers with a bucket.
                const bool runs = by_chains ? t < claimers : t < assign.size() && !assign[t].empty();
                if (!runs) {
                    // Nothing to run (a helper, task W or more, or a worker given no transaction). Shared, it warms
                    // like any worker that is done; otherwise it has nothing to do.
                    if (!shared_warm) return;
                    try {
                        auto rt = db_.begin_read();
                        if (!rt) return;
                        spec_warmed.fetch_add(warm_queue->drain(warm_on(*rt), &wslot.warm));
                    } catch (...) {
                        // Speculation only; nothing to recover.
                    }
                    return;
                }
                {
                    struct Done {
                        std::atomic<unsigned>& c;
                        bool fired{false};
                        void fire() { if (!fired) { fired = true; c.fetch_add(1); } }
                        ~Done() { fire(); }
                    } done{exec_done};
                    // Whatever this worker leaves unrun (an early return, a throw) must not keep the serial pass waiting for
                    // it: its bucket (given from the start), or the chain it holds (from the moment it takes one; the earlier
                    // ones have run, and a transaction that has published is not touched).
                    struct Unqueue {
                        silkworm::ReuseTable* t;
                        std::span<const size_t> mine;
                        ~Unqueue() {
                            if (t != nullptr) for (const size_t i : mine) t->unqueue(i);
                        }
                    } unqueue{reuse_table ? &*reuse_table : nullptr,
                              by_chains ? std::span<const size_t>{} : std::span<const size_t>{assign[t]}};
                    // By chains, whatever way this worker stops claiming, once: the last to stop gives back the chains that no
                    // worker took (none will run them), so that the serial pass is not released with them still awaited.
                    struct ClaimEnd {
                        std::atomic<unsigned>* left;  // null: buckets
                        const SpecChains* plan;
                        silkworm::ReuseTable* table;
                        bool fired{false};
                        void fire() noexcept {
                            if (fired) return;
                            fired = true;
                            if (left == nullptr) return;
                            if (left->fetch_sub(1, std::memory_order_acq_rel) != 1 || table == nullptr) return;
                            plan->for_each_unclaimed([this](const SpecChains::Chain& c) {
                                for (const size_t i : plan->indices(c)) table->unqueue(i);
                            });
                        }
                        ~ClaimEnd() { fire(); }
                    } claim_end{by_chains ? &claimers_left : nullptr, &*spec_chains, reuse_table ? &*reuse_table : nullptr};
                    // Whatever way this worker leaves, the queue is told, once, that it publishes no more: a thread that
                    // is done waits for every worker, and one that never said so would be waited for for ever.
                    struct Publishing {
                        prefetch::WarmQueue* q;
                        bool fired{false};
                        void fire() {
                            if (q != nullptr && !fired) {
                                fired = true;
                                q->producer_done();
                            }
                        }
                        ~Publishing() { fire(); }
                    } publishing{shared_warm ? &*warm_queue : nullptr};
                    try {
                        auto rt = db_.begin_read();
                        if (!rt) return;
                        auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
                        ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
                        if (!st.sanitize()) return;
                        DbHostBackend be{db_, *rt};
                        be.set_flat_cache(flat_reader);
                        // A test's or a harness's probe before every read that reaches the database, if there is one.
                        std::optional<ProbedBackend> probed;
                        if (cfg_.spec_read_probe_for_test) probed.emplace(be, cfg_.spec_read_probe_for_test);
                        WitnessRecorder rec;
                        if (probed) st.attach_host(*probed, rec); else st.attach_host(be, rec);
                        // BLOCKHASH only: a worker executes transactions and never asks for a header.
                        st.insert_block_hashes(anc_set->hashes);
                        auto rs = silkworm::protocol::rule_set_factory(*cfg_.chain);
                        if (!rs) return;
                        silkworm::ExecutionProcessor proc{block, *rs, st, *cfg_.chain};
                        // Shared: for each account this worker has published, its hash and how many of its slots (the
                        // recorder only ever appends to those), so that a transaction publishes what it added, no more.
                        struct Published {
                            evmc::bytes32 owner{};
                            size_t slots{0};
                        };
                        std::unordered_map<evmc::address, Published> published;
                        std::vector<prefetch::PathJob> fresh;
                        auto publish_new = [&] {
                            fresh.clear();
                            for (const auto& [addr, ar] : rec.accounts()) {
                                const auto [it, first] = published.try_emplace(addr);
                                Published& p = it->second;
                                if (first) {
                                    p.owner = hash_address(addr);
                                    fresh.emplace_back(evmc::bytes32{}, p.owner);
                                }
                                for (; p.slots < ar.slots.size(); ++p.slots) {
                                    fresh.emplace_back(p.owner, hash_slot(ar.slots[p.slots].first));
                                }
                            }
                            if (fresh.empty()) return;
                            {
                                std::lock_guard lk{jobs_mu};
                                spec_jobs.insert(spec_jobs.end(), fresh.begin(), fresh.end());
                            }
                            warm_queue->publish(fresh);
                        };
                        // What it runs, a run at a time: the bucket, once; or, by chains, the chains it takes one after
                        // another, each the first that is free and fits what is left of its cap, until none is (or a stop).
                        SpecChains::Claimer me;
                        bool bucket_given = false;
                        auto next_run = [&]() -> std::span<const size_t> {
                            if (spec_cancel.load(std::memory_order_relaxed)) return {};
                            if (by_chains) {
                                const SpecChains::Chain* c = spec_chains->claim(me);
                                return c != nullptr ? spec_chains->indices(*c) : std::span<const size_t>{};
                            }
                            if (std::exchange(bucket_given, true)) return {};
                            return assign[t];
                        };
                        bool unpublished = false;  // the paths of the last transaction run are not on the queue yet
                        bool stopped = false;
                        for (std::span<const size_t> run = next_run(); !run.empty() && !stopped; run = next_run()) {
                            if (by_chains) unqueue.mine = run;
                            const auto t_run = clock::now();
                            for (const size_t i : run) {
                                if (spec_cancel.load(std::memory_order_relaxed)) {
                                    stopped = true;
                                    break;
                                }
                                // All but the last transaction publish here, before the next one begins; the last one's
                                // paths go after the serial pass has been released (done.fire(), below), as the whole
                                // list always did.
                                if (unpublished) {
                                    publish_new();
                                    unpublished = false;
                                }
                                // With the race, the transaction is in flight before anything of it is done -- before
                                // the probe that stands in for its cost, so that a test's slow transaction is one the
                                // serial pass waits for, and one a test throws away is one it stops waiting for
                                // (unqueue clears the mark).
                                if (reuse_table) reuse_table->start(i);
                                if (cfg_.spec_run_probe_for_test) cfg_.spec_run_probe_for_test(i);
                                silkworm::Receipt r;
                                if (reuse_table) proc.set_capture(&reuse_table->slot(i));
                                proc.execute_transaction(block.transactions[i], r);
                                if (reuse_table) reuse_table->publish(i);
                                {
                                    const size_t d = spec_tx_done.fetch_add(1, std::memory_order_relaxed) + 1;
                                    const size_t n50 = (spec_total + 1) / 2, n90 = (spec_total * 9 + 9) / 10;
                                    if (d == n50 || d == n90) {
                                        const int64_t now_ns = clock::now().time_since_epoch().count();
                                        if (d == n50) spec_t50_ns.store(now_ns, std::memory_order_relaxed);
                                        if (d == n90) spec_t90_ns.store(now_ns, std::memory_order_relaxed);
                                    }
                                }
                                ++sslot.txs;
                                if (block.transactions[i].gas_limit > sslot.max_tx_gas) sslot.max_tx_gas = block.transactions[i].gas_limit;
                                // The last transaction any worker published: an atomic max, the workers racing (the idiom
                                // of warm_peak below is the same).
                                for (size_t cur = spec_last_index.load(std::memory_order_relaxed);
                                     i > cur && !spec_last_index.compare_exchange_weak(cur, i, std::memory_order_relaxed);) {
                                }
                                unpublished = shared_warm;
                            }
                            sslot.end = clock::now();
                            sslot.busy += sslot.end - t_run;
                        }
                        if (sslot.txs > 0) wslot.exec_end = sslot.end;
                        claim_end.fire();
                        done.fire();
                        if (spec_cancel.load(std::memory_order_relaxed)) return;
                        if (shared_warm) {
                            publish_new();
                            publishing.fire();
                            spec_warmed.fetch_add(warm_queue->drain(warm_on(*rt), &wslot.warm));
                            return;
                        }
                        std::vector<prefetch::PathJob> mine;
                        mine.reserve(rec.accounts().size() * 2);
                        for (const auto& [addr, ar] : rec.accounts()) {
                            const auto owner = std::bit_cast<evmc::bytes32>(
                                ::silkworm::keccak256(ByteView{addr.bytes, 20}));
                            mine.emplace_back(evmc::bytes32{}, owner);
                            for (const auto& [slot, pre] : ar.slots) {
                                mine.emplace_back(owner, std::bit_cast<evmc::bytes32>(
                                                             ::silkworm::keccak256(
                                                                 ByteView{slot.bytes, 32})));
                            }
                        }
                        {
                            std::lock_guard lk{jobs_mu};
                            spec_jobs.insert(spec_jobs.end(), mine.begin(), mine.end());
                        }
                        // Only to count the distinct paths (Micros::warm_distinct): what is warmed is the list as it was.
                        for (const auto& j : mine) (void)warm_seen_off.insert(j);
                        spec_warmed.fetch_add(prefetch::warm_each(mine, warm_on(*rt), spec_cancel, wslot.warm));
                    } catch (...) {
                        // Speculation only; nothing to recover.
                    }
                }
            };
            // Armed before the thread exists, not after: the workers reference this frame's locals, so every exit from
            // this function has to join the launcher -- including the one where the thread is created and then something
            // throws. Arming afterwards left that throw with a joinable member the guard never saw, which is a
            // std::terminate at the next block's assignment to it, with the workers already reading frame locals that
            // unwound. Armed first it costs nothing: `prewarm_launcher_` is not joinable until the line below makes it
            // so, and the guard's destructor returns early on exactly that.
            launcher_guard.t = &prewarm_launcher_;
            launcher_guard.cancel = &spec_cancel;
            launcher_guard.queue = &warm_queue;
            t_launch0 = clock::now();
            prewarm_launcher_ = std::thread([this, W, helpers, worker] {
                leave_engine_cpu(cfg_.engine_cpu, cfg_.pool_cpus);  // not the engine's pin
                pool_threads_->parallel_for(W + helpers, worker);
            });
            t_launch1 = clock::now();
            // Released when every worker has run (the old barrier), or when
            // enough of the speculated transactions have, or at the cap: the
            // slowest worker's chain no longer sets the start of the serial
            // pass, which goes on behind the stragglers. With the race the
            // cap alone bounds the wait (--exec-start-cap-ms, 4 ms when it is
            // unset -- the workers' first wave is worth a little of it, no
            // more): past it the serial pass takes what has published as it
            // goes and executes what no worker has begun.
            const uint32_t race_cap_ms = spec_race && cfg_.exec_start_cap_ms == 0 ? 4u : cfg_.exec_start_cap_ms;
            const size_t need = cfg_.exec_start_frac >= 1.0
                                    ? spec_total
                                    : static_cast<size_t>(cfg_.exec_start_frac * static_cast<double>(spec_total) + 0.999);
            while (!(reuse_table && (reuse_table->pipelined || (spec_race && ms_since(t_pre) >= race_cap_ms))) &&
                   exec_done.load() < spawned &&
                   spec_tx_done.load(std::memory_order_relaxed) < need &&
                   (cfg_.exec_start_cap_ms == 0 || ms_since(t_pre) < cfg_.exec_start_cap_ms)) {
                std::this_thread::sleep_for(std::chrono::microseconds(100));
            }
            // The barrier opened: the workers it was waiting for are done publishing, so the warming that was held back to
            // leave the drive to them goes back to the full width -- above the stamp, so that the wait this measures is
            // not charged with waking the warmers (set_cap() notifies them; none of this is what prewarm_ms is for). The
            // arm that never narrowed has nothing to hand back, and taking the queue's mutex to say so would be the
            // control's cost that the treatment does not pay.
            if (warm_barrier) warm_queue->set_cap(0);
            out.prewarm_ms = ms_since(t_pre);
            {
                const size_t done_now = spec_tx_done.load(std::memory_order_relaxed);
                out.spec_left = exec_done.load() < spawned && done_now < spec_total ? spec_total - done_now : 0;
            }
        }
        if (out.prewarm_ms == 0) out.prewarm_ms = ms_since(t_pre);
        // The speculative read set's trie paths are prefetched while the real
        // execution runs; the fold's own prefetch below then only has the
        // difference left to pull.
        const uint64_t mf_run = faults.sample();
        const auto t_run = clock::now();
        {
            const bool launched = t_launch1 != clock::time_point{};
            out.us.prewarm = us_between(t_pre, t_run);
            out.us.spec_setup = us_between(t_pre, launched ? t_launch0 : t_run);
            out.us.launch = launched ? us_between(t_launch0, t_launch1) : uint32_t{0};
            out.us.spec_wait = launched ? us_between(t_launch1, t_run) : uint32_t{0};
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
        if (cfg_.record_bal) {
            bal_recorder_.begin(state, block);
            chain.set_access_observer(&bal_recorder_);
        }
        if (reuse_table) {
            chain.set_reuse(&*reuse_table);
            reuse_table->serial_meter = cfg_.serial_meter;
            reuse_table->ser.probe = &serial_backend_reads;
            reuse_table->ser.probe_ctx = &backend;
        }
        // Re-speculation (respec.hpp): the transactions whose first capture the serial pass would find stale are run again,
        // on threads of their own, against the state the earlier ones are predicted to leave, while the serial pass goes on
        // through the ones before them. It needs every first capture (the workers have all run: exec_start_frac 1.0, no
        // pipelined walk; with the race it plans on the ones that have published -- the runs it starts for the rest are
        // wasted, never wrong) and general deltas. The sweep that predicts is on this thread, before the serial pass starts.
        silkworm::RespecRun* respec = nullptr;
        if (reuse_table && respec_this_block(cfg_, block.header.number)) {
            const bool all_run = spawned > 0 && (spec_race || exec_done.load() >= spawned);
            if (respec_pool_ && !reuse_table->pipelined && reuse_table->general_deltas && all_run) {
                auto& run = held->respec.emplace(*reuse_table, block, cfg_.respec_chain, cfg_.respec_rounds >= 3);
                reuse_table->round_two_limit = cfg_.respec_wait_limit_us;
                reuse_table->round_two_budget = cfg_.respec_wait_budget_us;
                run.plan();
                respec = &run;
                out.us.respec.mode = 1;
                out.us.respec.chain = cfg_.respec_chain ? 1 : 0;
                try {
                    respec_launcher_ = std::thread([this, &run, &respec_cancel, &block, &anc_set, flat_reader] {
                        leave_engine_cpu(cfg_.engine_cpu, cfg_.pool_cpus);  // not the engine's pin
                        respec_pool_->parallel_for(respec_pool_->size(), [&](unsigned) {
                            try {
                                auto rt = db_.begin_read();  // the block's snapshot: no commit can land before this joins
                                if (!rt) return;
                                DbHostBackend be{db_, *rt};
                                be.set_flat_cache(flat_reader);
                                silkworm::RespecWorker worker{block, *cfg_.chain, be, run.map(), anc_set->hashes};
                                run.work(worker, respec_cancel,
                                         cfg_.respec_probe_for_test ? &cfg_.respec_probe_for_test : nullptr);
                                // The third round (--respec-rounds 3) runs on these very threads, once the second has
                                // drained them: the transactions whose second capture the twice-updated map says will
                                // fail are run again against it, so that the serial pass can apply a third capture
                                // where it would have executed the transaction.
                                if (run.round3()) {
                                    silkworm::RespecWorker worker3{block, *cfg_.chain, be, run.map3(), anc_set->hashes};
                                    run.work3(worker3, respec_cancel);
                                }
                            } catch (...) {
                                // Only a help: a thread that cannot run (no reader slot, no memory) leaves its transactions
                                // to the others, and to the serial pass.
                            }
                        });
                        run.finish();
                    });
                } catch (...) {
                    run.finish();  // no thread: nothing will run what was queued, and the serial pass must not wait for it
                }
            } else {
                out.us.respec.mode = 2;
            }
        }
        const auto err = chain.insert_block(block, /*check_state_root=*/false);
        // The serial pass is over: what the re-speculation has not run is of no use, and its threads must be gone before
        // anything they read (the table, the block, which a re-run moves) is touched again.
        stop_respec();
        if (respec != nullptr) respec->finish();
        // The serial pass has read what it needed. Whatever the readers still
        // queue is duplicate IO now, running beside the launcher-join wait.
        if (key_pf) key_pf->cancel();
        if (reuse_table) {
            const auto& rs = reuse_table->stats;
            out.reuse_used = true;
            out.reuse_ready = rs.ready;
            out.reuse_valid = rs.valid;
            out.reuse_conflict = rs.conflict;
            out.reuse_mismatch = rs.mismatch;
            out.reuse_applied = rs.applied;
            out.reuse_wait_ms = static_cast<uint32_t>(reuse_table->waited_us / 1000);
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
            out.reuse_first_mismatch = rs.first_mismatch;
            out.us.ser = serial_figures(reuse_table->ser);
            out.us.ser.mark_ns = serial_mark_ns_;
            std::vector<std::pair<uint32_t, std::string>> top;
            for (const auto& [k, n] : rs.conflict_keys) top.emplace_back(n, k);
            std::sort(top.begin(), top.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
            for (size_t i = 0; i < top.size() && i < 4; ++i) {
                if (i) out.reuse_top_conflicts += ' ';
                out.reuse_top_conflicts += top[i].second + "x" + std::to_string(top[i].first);
            }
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
                r.map_us = us(respec->map_ns());
                r.wait_us = static_cast<uint32_t>(std::min<uint64_t>(reuse_table->round_two_waited_us, UINT32_MAX));  // kept without the meter
                r.check_us = us(reuse_table->ser[silkworm::SerialStats::kRespec].ns);                                // the meter's: 0 without it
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
        // --witness-overlap: the half of the witness that does not wait for the fold, started below once the serial pass is
        // done and running beside the root check (bundle_assembler.hpp). Declared before the re-run, which must have its
        // thread joined before the recorder is written again; every other exit joins it as the object goes.
        std::optional<PendingWitness> overlap;
        // The block access list's row (Config::record_bal): built from the bal recorder's events and the witness
        // recorder's accounts, encoded (SSZ, RLP) and hashed on a thread of its own, started with the overlap and for the
        // same reason -- once the serial pass is done both recorders' account sets are complete, and the fold writes only
        // the witness recorder's node map -- and joined where the overlap is, before the write set's reads can note into
        // the recorder. Declared before the re-run, which joins it before the recorders are reset.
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
            bal_job.reset();  // its thread reads both recorders, which the re-run resets
            overlap.reset();  // its thread reads the recorder and the block, which the re-run resets and moves
            stop_respec();  // before the block moves: its threads read it
            spec_cancel.store(true);  // this run's speculation is moot; the re-run speculates for itself
            if (warm_queue) warm_queue->wake();  // threads waiting for paths stop too
            if (prewarm_launcher_.joinable()) prewarm_launcher_.join();
            if (key_pf) {
                key_pf->cancel();
                key_pf->join();
            }
            w->abort();  // one read transaction per thread; the re-run opens its own
            ancestor_cache_.clear();  // ...and reads its ancestors from the database, whoever cached them
            // Whatever the flat cache holds may be what went wrong, and a re-run that
            // inherited it could go wrong the same way: it starts from the database.
            flat_cache_.invalidate();
            sys_println(std::string{"{\"reuse_fallback\":{\"block\":"} + std::to_string(block.header.number) +
                        ",\"why\":\"" + why + "\",\"applied\":" +
                        std::to_string(reuse_table ? reuse_table->stats.applied : 0) + "}}");
            no_reuse_once_ = true;
            Outcome again = execute(std::move(block));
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
            again.reuse_wait_ms = out.reuse_wait_ms;
            again.reuse_first_mismatch = out.reuse_first_mismatch;
            again.reuse_top_conflicts = out.reuse_top_conflicts;
            again.us.ser = out.us.ser;  // the serial pass that had the table, like the figures above
            again.us.respec = out.us.respec;
            return again;
        };
        // A stale flat row has no symptom of its own: it surfaces as a wrong nonce, a fee
        // the sender cannot pay or a root that differs, which is what a bad block looks like
        // too. So after the cache has answered anything for this block, any failed check is
        // taken for the cache's until a run from the database says otherwise.
        auto flat_served = [&] {
            return flat_cache_.enabled() && !no_reuse_once_ && flat_cache_.stats().hits() > flat0.hits();
        };
        // What the re-run line says besides the failure: that the cache was dropped for it.
        const std::string flat_note = flat_cache_.enabled() ? " (flat cache cleared)" : "";
        if (err != silkworm::ValidationResult::kOk) {
            if ((reuse_table && reuse_table->stats.applied > 0) || flat_served()) {
                // Assigned, not returned: every exit returns `out` itself, so the
                // guards that finish its timings on the way out write into the
                // object the caller gets (NRVO).
                out = rerun_without_reuse(std::string{magic_enum::enum_name(err)} + flat_note);
                return out;
            }
            if (anc_how == AncestorCache::How::kHit && !no_reuse_once_) {
                // BLOCKHASH and the parent's header came from the cache: no INVALID rests on them
                // until the database has said the same. (The re-run reads them from the database.)
                out = rerun_without_reuse(std::string{"ancestors: "} + std::string{magic_enum::enum_name(err)});
                return out;
            }
            out.status = Outcome::Status::kInvalid;
            out.latest_valid_hash = head_.hash;
            out.validation_error = std::string{magic_enum::enum_name(err)};
            return out;  // the write txn rolls back on destruction
        }

        out.exec_ms = ms_since(t_run);
        out.us.exec = us_since(t_run);
        {
            const auto& rs = backend.read_stats();
            out.db_accounts = rs.accounts;
            out.db_slots = rs.slots;
            out.db_codes = rs.codes;
            out.flat_main_acc_hits = rs.account_hits;
            out.flat_main_slot_hits = rs.slot_hits;
            out.flat_main_code_hits = rs.code_hits;
            out.db_account_ms = static_cast<uint32_t>(rs.account_ns / 1000000);
            out.db_slot_ms = static_cast<uint32_t>(rs.slot_ns / 1000000);
            out.db_code_ms = static_cast<uint32_t>(rs.code_ns / 1000000);
            out.us.db_account = static_cast<uint32_t>(rs.account_ns / 1000);
            out.us.db_slot = static_cast<uint32_t>(rs.slot_ns / 1000);
            out.us.db_code = static_cast<uint32_t>(rs.code_ns / 1000);
        }

        const evmc_revision rev =
            cfg_.chain->revision(block.header.number, block.header.timestamp);

        // The serial pass is done, so the recorder's accounts, slots and codes are complete: what the witness's first half
        // reads (the code store, the pre-state, the ancestors, the two RLPs). The prefetch and the fold that follow only
        // read the first of them and note trie nodes into a map of the recorder's of its own. So that half starts now, on a
        // thread of its own, and the fold has only the node store and the envelope left to wait for.
        const bool overlap_on = ab_mode_on(cfg_.witness_overlap, block.header.number, kWitnessOverlapBit) &&
                                cfg_.emit_witness && !recorder_.over_budget();
        if (overlap_on) {
            overlap.emplace(recorder_, ancestors, cfg_.network, [this, &block](Bytes& genesis_rlp, Bytes& block_rlp) {
                silkworm::rlp::encode(genesis_rlp, cfg_.genesis);
                silkworm::rlp::encode(block_rlp, block);
            });
        }
        if (cfg_.record_bal) {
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
                    leave_engine_cpu(cfg_.engine_cpu, cfg_.pool_cpus);  // not the engine's pin: beside the fold, not on its core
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
        out.majflt.serial = faults_between(mf_run, mf_pf);
        if (prewarm_launcher_.joinable()) prewarm_launcher_.join();
        if (key_pf) {
            // The serial pass has run, so the flat state it needed has been read:
            // stop the readers, and wait only for the read each has in hand.
            const auto t_kj = clock::now();
            key_pf->cancel();
            key_pf->join();
            out.key_prefetch_join_ms = ms_since(t_kj);
            out.key_prefetched = key_pf->keys();
            out.key_prefetch_positions = key_pf->positions();
        }
        out.prewarm_keys = spec_jobs.size();  // after the join: workers append under jobs_mu
        {
            // The speculative warming's figures. Each thread wrote its own slot and has been joined.
            const auto sm = prefetch::summarize(warm_slots, t_launch0);
            auto& u = out.us;
            u.warm_jobs = static_cast<uint32_t>(std::min<size_t>(spec_jobs.size(), UINT32_MAX));
            u.warm_distinct = static_cast<uint32_t>(
                std::min<size_t>(shared_warm ? warm_queue->distinct() : warm_seen_off.size(), UINT32_MAX));
            u.warm_done = sm.done;
            u.warm_threads = sm.threads;
            u.warm_max = sm.max_us;
            u.warm_mean = sm.mean_us;
            u.warm_span = sm.span_us;
            u.warm_tail = sm.tail_us;
            u.warm_mode = shared_warm ? 1u : 0u;
            u.warm_width = shared_warm ? cfg_.warm_width : 0u;
            u.warm_barrier = warm_barrier_limit;  // 0 unless a queue ran, and then what it held the drain to
            u.warm_peak = warm_peak.load();
        }
        if (t_launch1 != clock::time_point{}) {
            // The pass's schedule and how it went (Micros::spec_*). Each worker wrote its own slot and has been joined; the
            // chains' flags are read once the last of them has stopped claiming.
            std::chrono::nanoseconds busy{};
            std::chrono::nanoseconds straggler{};
            uint64_t max_tx_gas = 0;
            clock::time_point last{};
            for (const SpecSlot& sl : spec_slots) {
                busy += sl.busy;
                if (sl.busy > straggler) straggler = sl.busy;
                if (sl.txs > 0 && sl.end > last) last = sl.end;
                if (sl.max_tx_gas > max_tx_gas) max_tx_gas = sl.max_tx_gas;
            }
            auto saturate = [](uint64_t v) { return static_cast<uint32_t>(std::min<uint64_t>(v, UINT32_MAX)); };
            auto ms = [&](std::chrono::nanoseconds d) {  // rounded to the nearest millisecond
                const auto ns = std::max(d, std::chrono::nanoseconds{0}) + std::chrono::microseconds{500};
                return saturate(static_cast<uint64_t>(ns / std::chrono::milliseconds{1}));
            };
            auto& u = out.us;
            u.spec_sched = by_chains ? 1u : 0u;
            u.spec_chains = saturate(spec_chains->chains());
            u.spec_busy_ms = ms(busy);
            u.spec_last_ms = last == clock::time_point{} ? 0u : ms(last - t_launch1);
            u.spec_left_out = saturate(by_chains ? spec_chains->left_out_chains() : spec_left_out);
            u.spec_max_chain_txs = saturate(spec_chains->max_chain_txs());
            u.spec_max_chain_gas = saturate(spec_chains->max_chain_gas());
            u.spec_max_tx_gas = saturate(max_tx_gas);
            u.spec_straggler_ms = ms(straggler);
            u.spec_last_index = saturate(spec_last_index.load(std::memory_order_relaxed));
            auto since_launch = [&](const std::atomic<int64_t>& ns) -> uint32_t {
                const int64_t v = ns.load(std::memory_order_relaxed);
                const int64_t t1 = t_launch1.time_since_epoch().count();
                return v == 0 || v <= t1 ? 0u : saturate(static_cast<uint64_t>((v - t1) / 1000));
            };
            u.spec_t50_us = since_launch(spec_t50_ns);
            u.spec_t90_us = since_launch(spec_t90_ns);
        }
        out.prefetched += spec_warmed.load();
        const auto t_pfj = clock::now();  // the workers and the key readers are done
        auto t_pfw = t_pfj;               // the job list is built
        if (cfg_.prefetch_threads > 1) {
            std::vector<prefetch::PathJob> jobs;
            jobs.reserve(recorder_.accounts().size() * 2);
            // The paths the shared warming walked are in the node cache already; skip them only if it walked all it
            // was given (a cancelled or cut drain leaves some unwalked, and which ones is not recorded).
            const prefetch::WarmQueue* const warmed =
                cfg_.prefetch_skip_warmed && shared_warm && warm_queue && out.us.warm_done >= out.us.warm_distinct
                    ? &*warm_queue
                    : nullptr;
            uint32_t skipped = 0;
            auto add = [&](const evmc::bytes32& owner, const evmc::bytes32& key) {
                const prefetch::PathJob j{owner, key};
                if (warmed != nullptr && warmed->published(j)) {
                    ++skipped;
                    return;
                }
                jobs.push_back(j);
            };
            for (const auto& [addr, rec] : recorder_.accounts()) {
                const auto owner = std::bit_cast<evmc::bytes32>(
                    ::silkworm::keccak256(ByteView{addr.bytes, 20}));
                add(evmc::bytes32{}, owner);
                for (const auto& [slot, pre] : rec.slots) {
                    add(owner, std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{slot.bytes, 32})));
                }
            }
            out.us.pf_skip = skipped;
            t_pfw = clock::now();
            if (!jobs.empty()) {
                std::atomic<size_t> next{0}, positions{0};
                const unsigned nt = std::min<unsigned>(pool_threads_->size(), cfg_.prefetch_threads);
                pool_threads_->parallel_for(nt, [&](unsigned) {
                    auto rt = db_.begin_read();
                    if (!rt) return;
                    size_t mine = 0;
                    for (;;) {
                        const size_t i = next.fetch_add(64);
                        if (i >= jobs.size()) break;
                        for (size_t j = i; j < std::min(i + 64, jobs.size()); ++j) {
                            mine += prefetch::warm_path(db_, *rt, jobs[j].first, jobs[j].second, nullptr, &node_cache, shared);
                        }
                    }
                    positions.fetch_add(mine);
                });
                out.prefetched += positions.load();
            }
        }
        out.prefetch_ms = ms_since(t_pf);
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
        out.cache_merge_ms = ms_since(t_merge);
        out.us.cache_merge = us_since(t_merge);
        const auto t_root = clock::now();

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
        // from the per-block cache and, on a miss, from a snapshot of its own. The re-run
        // after a failed check folds one after another, whatever the flag says.
        std::atomic<size_t> fold_cache_hits{0}, fold_cache_misses{0};
        const unsigned fold_threads =
            no_reuse_once_ ? 0u : std::min(parallel_folds_setting().load(), pool_threads_->size());
        ::silkworm::cmd::state_transition::ParallelFolds folds_cfg;
        // --parallel-account-fold: the account trie's fold on the same workers (dev/parallel_folds.hpp).
        const bool acct_fold_on = ab_mode_on(cfg_.parallel_account_fold, block.header.number, kParallelAccountFoldBit);
        if (fold_threads > 0) {
            folds_cfg = make_parallel_folds(*pool_threads_, db_, node_cache, recorder_, fold_threads,
                                            fold_cache_hits, fold_cache_misses);
            folds_cfg.account_fold = acct_fold_on;
            folds_cfg.account_min_updates = cfg_.account_fold_min_updates;
        }

        auto& rc = held->rc.emplace(state);
        rc.set_node_sink(&sink_);
        if (fold_threads > 0) rc.set_parallel_folds(&folds_cfg);
        // collect_write_set reads the change journal and must run after the
        // check, which is what computes the storage roots (§8.3).
        rc.retain_journal(true);
        const auto res = rc.check(block.header, rev);
        // The check is the window the witness's first half was started for: from here the write set's reads (a key the block
        // never read is noted into the recorder the first time it is) must not meet a thread that reads the recorder, and a
        // block that is not valid never needs the half at all. Joined; what it built waits for finish().
        if (overlap) overlap->wait();
        if (bal_job) bal_job->join();
        out.missing_nodes = res.missing_nodes;
        out.missing_node_hashes = state.missing_node_hashes();
        out.state_root = res.computed_root;

        if (res.ok && cfg_.reuse_fallback_every > 0 && !no_reuse_once_ &&
            block.header.number % cfg_.reuse_fallback_every == 0 &&
            ((reuse_table && reuse_table->stats.applied > 0) || shared_nodes_.enabled() ||
             flat_cache_.enabled() || res.folds.parallel > 0 || res.folds.acct_parts > 0)) {
            if (shared_nodes_.enabled()) shared_nodes_.invalidate();
            out = rerun_without_reuse("forced by --reuse-fallback-every (test)");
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
            if (shared_nodes_.enabled() && !no_reuse_once_ &&
                (res.missing_nodes > 0 || state.node_source_stats().path_hash_bad > 0)) {
                // Drop the cache and run the block again from the database
                // before any verdict.
                shared_nodes_.invalidate();
                out = rerun_without_reuse(res.missing_nodes > 0 ? "missing nodes (node cache cleared)"
                                                                : "stale node (node cache cleared)");
                return out;
            }
            if ((reuse_table && reuse_table->stats.applied > 0) || flat_served()) {
                out = rerun_without_reuse(
                    std::string{res.missing_nodes > 0 ? "missing nodes" : "state root"} + flat_note);
                return out;
            }
            if (anc_how == AncestorCache::How::kHit && !no_reuse_once_) {
                // A parent's state root that is not the database's usually shows as missing nodes (the
                // fold starts from a root that is not there), not as a root that differs; when the fold
                // goes on regardless (a stale position, then the node found there), the witness check
                // below is what refuses the parent.
                out = rerun_without_reuse(res.missing_nodes > 0 ? "missing nodes (ancestors read again)"
                                                                : "state root (ancestors read again)");
                return out;
            }
            // Folds that ran on other threads are the new code here: before any verdict
            // the block is folded again one after another, which is what decides.
            if (res.folds.parallel > 0 && !no_reuse_once_) {
                out = rerun_without_reuse("state root (parallel folds)");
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
            if (res.missing_nodes > 0) {
                // Our database is missing data. NOT an invalid block: answering
                // INVALID would tell the consensus layer a good block is bad.
                out.status = Outcome::Status::kInternalError;
                out.internal = Error::kWitnessIncomplete;
            } else {
                out.status = Outcome::Status::kInvalid;
                out.latest_valid_hash = head_.hash;
                out.validation_error = "state root mismatch";
            }
            return out;
        }

        out.root_ms = ms_since(t_root);
        out.us.root = us_since(t_root);
        out.majflt.fold = faults_between(mf_prefetch_end, faults.sample());
        out.root_storage_ms = res.storage_ms;
        out.root_account_ms = res.account_ms;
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
        out.node_cache_hits = backend.node_cache_hits() + fold_cache_hits.load();
        out.node_cache_misses = backend.node_cache_misses() + fold_cache_misses.load();
        const auto t_ws = clock::now();
        auto ws = collect_write_set(state, sink_, rc.computed_storage_roots(), block.header, rev);
        out.nodes_put = ws.nodes_put.size();
        out.nodes_unlinked = ws.nodes_unlink.size();
        out.node_positions = sink_.distinct_positions();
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
        out.writeset_ms = ms_since(t_ws);
        out.us.writeset = us_since(t_ws);
        const auto t_undo = clock::now();
        ws.undo = project_undo(recorder_, ws);
        out.undo_ms = ms_since(t_undo);
        out.us.undo = us_since(t_undo);
        if (cfg_.record_bal) {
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
        out.body_ms = ms_since(t_body);
        out.us.body = us_since(t_body);
        const uint64_t mf_wit = faults.sample();
        const auto t_wit = clock::now();

        Bytes wit;  // staged once the block is valid; without a store it rides ws
        auto t_asm = t_wit;  // the assembler starts once the genesis and the block are encoded
        // --witness-defer: the commit thread assembles it after the reply, from the block's RLP made here.
        const bool defer_witness = cfg_.witness_defer && !overlap && cfg_.emit_witness && !recorder_.over_budget();
        Bytes deferred_block_rlp;
        if (defer_witness) {
            silkworm::rlp::encode(deferred_block_rlp, block);
            out.us.wit_defer = 1;
        } else if (cfg_.emit_witness && !recorder_.over_budget()) {
            Bytes genesis_rlp;
            Bytes block_rlp;
            if (!overlap) {  // with the overlap the helper has encoded them, beside the fold
                silkworm::rlp::encode(genesis_rlp, cfg_.genesis);
                silkworm::rlp::encode(block_rlp, block);
            }
            t_asm = clock::now();
            auto built = overlap ? overlap->finish()
                                 : assemble_from_recorder(recorder_, ByteView{block_rlp},
                                                          ByteView{genesis_rlp}, ancestors, cfg_.network);
            if (overlap) {
                // 0: off for this block; 1: the first half ran on a helper beside the fold and went into the witness; 2: on, and it
                // was built here (no thread could be made, or the recorder's read set had grown since the helper began).
                out.us.wit_overlap_mode = overlap->used() ? 1u : 2u;
                out.us.wit_overlap_us = overlap->overlap_us();
            }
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
        } else {
            overlap.reset();  // the nodes took the recorder over its budget: no witness, and its first half is not wanted
        }

        out.witness_ms = ms_since(t_wit);
        {
            const auto t_wit_end = clock::now();
            out.us.witness = us_between(t_wit, t_wit_end);
            out.us.wit_encode = us_between(t_wit, t_asm);
            out.us.wit_assemble = us_between(t_asm, t_wit_end);
        }
        out.majflt.witness = faults_between(mf_wit, faults.sample());
        if (!defer_witness) {  // deferred: the commit thread's assembly is reported on the next block's line
            const auto& at = last_assembly_timing();
            out.wit_codes_ms = at.codes_ms;
            out.wit_blob_ms = at.blob_ms;
            out.wit_nodes_ms = at.nodes_ms;
            out.wit_rest_ms = at.rest_ms;
            // The assembler's phases in microseconds, the same reading's finer
            // half (bundle_assembler.hpp AssemblyTiming): the node store, the
            // helper's side (code store, pre-state, ancestors), the wait on it,
            // and the envelope. Log-only: four integer copies.
            out.us.wit_nodes_us = at.nodes_us;
            out.us.wit_chain_us = at.chain_us;
            out.us.wit_wait_us = at.wait_us;
            out.us.wit_tail_us = at.tail_us;
        }
        const auto t_tail = clock::now();
        out.commit_ms = last_commit_ms_.load();
        // The same way: sync() joined the last commit, so this is the report of the block it landed.
        if (cfg_.coalesce_meter) out.coalesce = coalesce_.report();
        // And its phases, which is how the witness write that follows that report -- the one the
        // figure above stops short of -- reaches the line at all.
        read_commit_phases(out.us);
        w->abort();  // the snapshot is no longer needed; free the reader slot
        const auto t_released = clock::now();

        const uint64_t number = block.header.number;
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
            out.flat_wipes = fs.wipes;
            out.flat_clears = fs.clears;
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
                        ",\"wipes\":" + std::to_string(out.flat_wipes) +
                        ",\"clears\":" + std::to_string(out.flat_clears) + "}}");
        }
        head_base_fee_lo_.store(static_cast<uint64_t>(block.header.base_fee_per_gas.value_or(0)));
        set_head_(number, block.header.hash(), res.computed_root);

        // Servable from VALID on, not from the commit: the RPC wants the witness
        // as soon as the block is valid. The commit path takes it back out if
        // the block does not land.
        const bool staged = witness_store_ && !wit.empty();
        const bool dump_due = staged && witness_store_->stage(number, std::move(wit));
        const auto t_staged = clock::now();
        // The commit starts next, on a thread of its own, and the page reads it begins with are
        // not this block's: the fault totals close here rather than in the guard, which runs
        // after the thread has started.
        out.majflt.total = faults_between(mf_start, faults.sample());
        out.majflt.engine = faults_between(mf_thread_start, major_faults(false));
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

        if (cfg_.async_commit) {
            // VALID goes back now; the write set lands in the background. A
            // crash in between loses this block, which is what SAFE_NOSYNC
            // already allows: on restart the head is the parent and the CL
            // sends the block again.
            try {
                commit_ = std::thread([this, ws = std::move(ws), number, staged_w = staged, due_w = dump_due, defer_witness,
                                       block_rlp = std::move(deferred_block_rlp), anc = anc_set]() mutable {
                    leave_engine_cpu(cfg_.engine_cpu, cfg_.pool_cpus);  // not the engine's pin
                    if (defer_witness) {
                        build_deferred_witness(ws, number, block_rlp, anc->headers, staged_w, due_w);
                    } else {
                        clear_deferred_witness();
                    }
                    lower_io_priority();
                    const auto r = commit_now(ws, number);
                    const auto settled = settle_witness(number, staged_w, due_w, r.has_value());
                    if (r) {
                        publish_witness_settle(settled);  // the write the next block's sync() waits for
                    } else {
                        commit_err_ = r.error();
                        sys_println(std::string{"{\"commit_failed\":{\"block\":"} +
                                    std::to_string(number) + ",\"error\":\"" +
                                    to_string(r.error()) + "\"}}");
                    }
                });
            } catch (...) {
                // No thread, so no commit: the block is not in the database, and
                // head_ (moved on above) must say so. The CL sends it again.
                refresh_head();
                out.status = Outcome::Status::kInternalError;
                out.internal = Error::kDbIo;
                return out;
            }
            staged_guard.armed = false;  // the commit thread settles it
        } else {
            bool staged_now = staged, dump_now = dump_due;
            if (defer_witness) {
                build_deferred_witness(ws, number, deferred_block_rlp, ancestors, staged_now, dump_now);
                staged_guard.armed = staged_now;  // a throw from the commit takes it back out
            } else {
                clear_deferred_witness();
            }
            const auto r = commit_now(ws, number);
            staged_guard.armed = false;
            const auto settled = settle_witness(number, staged_now, dump_now, r.has_value());
            if (!r) {
                refresh_head();
                out.status = Outcome::Status::kInternalError;
                out.internal = r.error();
                return out;
            }
            publish_witness_settle(settled);
            out.commit_ms = last_commit_ms_.load();
            read_commit_phases(out.us);  // this block's own, as commit_ms above is
            if (cfg_.coalesce_meter) out.coalesce = coalesce_.report();  // this block's: it has landed
        }

        out.status = Outcome::Status::kValid;
        out.latest_valid_hash = head_.hash;
        out.tail_ms = ms_since(t_tail);
        // The tail ends here; what runs next is the teardown, timed by TotalMs, which reads this point
        // (Micros::teardown): the locals below `held` go out of scope, and then `held` itself -- which is handed
        // to the reaper rather than freed. Every thread of this block has been joined by now (the launcher
        // before the fold, in its guard otherwise; the commit thread holds the write set, which is
        // self-contained), and the snapshot is aborted, so nothing ties the block's objects to this thread.
        t_leave = clock::now();
        out.us.tail = us_between(t_tail, t_leave);
        out.us.release = us_between(t_tail, t_released);
        out.us.stage = us_between(t_released, t_staged);
        out.us.commit = us_between(t_staged, t_leave);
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
