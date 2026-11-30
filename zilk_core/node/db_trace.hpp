// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The DB access tracer (--db-trace <dir>): what the node asks its state store,
//! block by block, as a `.z6t` v1 trace (design/db-experiments-recipe.md §3.2)
//! for the offline replayer (M3a).
//!
//! Off -- the default -- every site costs one load of one global bool and one
//! predictable branch: no clock, no syscall, no lock, no allocation, and no call
//! out of the caller's translation unit -- every entry point below is an inline
//! `if (enabled())` around an out-of-line `detail::` body.
//! On, events go to a thread-local buffer and the commit thread drains every
//! buffer after the block's commit and writes one zstd frame per block
//! (db_trace.cpp), so nothing is written before the reply.
//!
//! The tracer observes only: no read site changes what it returns, and the
//! record path cannot make the node fail -- a write error disables tracing and
//! says so once.

#pragma once

#ifdef HOST_EXEC

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <evmc/evmc.hpp>

namespace zilkworm::host {

struct BlockWriteSet;

namespace dbtrace {

//! Event classes (§3.2 `cls`).
inline constexpr uint8_t kClsAccount = 1;
inline constexpr uint8_t kClsStorage = 2;
inline constexpr uint8_t kClsCode = 3;
inline constexpr uint8_t kClsNodeTable = 4;   //!< nodes_p
inline constexpr uint8_t kClsNodeExtent = 5;  //!< the extent region
inline constexpr uint8_t kClsOwner = 6;       //!< the owner index table
inline constexpr uint8_t kClsNodeHash = 7;    //!< hash-keyed node (dormant): key = u16 owner_ix of the node HASH, plen 0

//! Event flags (§3.2 `flags`).
inline constexpr uint8_t kFlagFound = 1u << 0;
inline constexpr uint8_t kFlagDerived = 1u << 1;  //!< inside synthesize_
inline constexpr uint8_t kFlagRaw = 1u << 2;      //!< journal/position touch
inline constexpr uint8_t kFlagWriteTxn = 1u << 3;
inline constexpr uint8_t kFlagMultiFault = 1u << 7;  //!< needs --db-trace-faults
inline constexpr uint8_t kFlagKindShift = 4;
inline constexpr uint8_t kFlagKindMask = 7u << kFlagKindShift;

//! Node kinds, flags bits 4-6 (§3.2).
inline constexpr uint8_t kKindNone = 0;
inline constexpr uint8_t kKindBranch = 1;
inline constexpr uint8_t kKindExtension = 2;
inline constexpr uint8_t kKindFullLeaf = 3;
inline constexpr uint8_t kKindAccountStub = 4;
inline constexpr uint8_t kKindStorageStub = 5;

//! Roles (§3.2): what the thread was doing. A thread changes role with the stage.
enum Role : uint8_t {
    kRoleOther = 0,
    kRoleEngineSerial = 1,
    kRoleEngineOther = 2,
    kRoleSpecWorker = 3,
    kRoleRespecWorker = 4,
    kRoleWarmQueue = 5,
    kRolePoolPrewarm = 6,
    kRolePrefetch = 7,
    kRoleFoldEngine = 8,
    kRoleFoldWorker = 9,
    kRoleWitness = 10,
    kRoleLateWork = 11,
    kRoleCommit = 12,
    kRoleTxPool = 13,
    kRoleRpc = 14,
};

//! Stage marks (§3.2 `mark_us[8]`), microseconds since the block's t0.
enum Mark : uint8_t {
    kMarkSpec = 0,
    kMarkSerial = 1,
    kMarkPrefetch = 2,
    kMarkFold = 3,
    kMarkWitness = 4,
    kMarkReply = 5,
    kMarkCommit0 = 6,
    kMarkCommit1 = 7,
    kMarkCount = 8,
};

//! The `.z6t` format version this build writes and its Reader reads.
inline constexpr uint16_t kFormatVersion = 1;

//! The owner id that means the account trie (§3.2: 0xFFFF = account trie).
inline constexpr uint16_t kOwnerAccountTrie = 0xFFFF;

//! The process-wide switch. Off, `enabled()` is one load of a bool
//! nobody writes after startup, so every site's branch predicts perfectly.
extern std::atomic<bool> g_on;

//! True while tracing is armed. Read by every instrumented site.
inline bool enabled() noexcept { return g_on.load(std::memory_order_acquire); }

//! Open `<dir>/z6t-<pid>-<first block>.z6t` and write the header. `json` goes
//! into the header verbatim (the flag line, the store path, what is not wired).
//! `full` selects level `full` (times) over level `light`; `faults` adds the
//! per-read `getrusage(RUSAGE_THREAD)` pair (§3.2 flag bit7, ~1 µs a read).
//! Returns false and says why if the file or zstd is unavailable: the node then
//! runs exactly as it does with the flag off.
bool start(const std::string& dir, const std::string& json, bool full, bool faults, uint64_t chain_id,
           uint8_t schema, uint8_t extent_k);

//! The §3.2 header fields the node can read for itself, as JSON members without
//! the braces (the caller appends them to its own): `node_sha8` (env
//! Z6M_NODE_SHA8 when the image sets it, else "unset") with `exe_fnv64` (a hash
//! of the running binary, so two captures can be told to be one build), the OS
//! page size and the store's, the role names, the resident pages of every file
//! in each of `store_dirs` at this instant (mincore over a read-only map: `fincore`), and
//! the cgroup memory limit when one applies. `store_page_bytes` is 0 when unknown.
std::string host_context_json(const std::vector<std::string>& store_dirs, uint32_t store_page_bytes);

//! `s` as the inside of a JSON string literal.
std::string json_escape(const std::string& s);

//! Flush and close. Idempotent.
void stop() noexcept;

//! Level/faults, for the sites that behave differently (dedup under `light`).
bool level_full() noexcept;
bool faults_on() noexcept;
//! Bytes written so far (the trace's own size, for the VALID line and reports).
uint64_t bytes_written() noexcept;
//! Events recorded so far, all threads (the engagement counter). This counts
//! every record call, including the ones that reached no frame: reads recorded
//! after the last block's frame was written belong to no block and are dropped.
//! `events_framed()` is the number the trace actually holds.
uint64_t events_recorded() noexcept;

//! Events that reached a frame: what a reader walking the file counts, and what
//! the close line prints as `events` so the counters equal the file.
uint64_t events_framed() noexcept;

//! ---- block scope -----------------------------------------------------------

namespace detail {
void begin_block(uint64_t number, const evmc::bytes32& hash, uint64_t gas_used);
void note_txs(uint32_t txs);
void mark(uint8_t m);
void record_writeset(const BlockWriteSet& ws);
void flush_block();
//! Swap this thread's role / raw / derived state; return the previous value.
uint8_t role_swap(uint8_t role) noexcept;
bool raw_swap(bool v) noexcept;
bool derived_swap(bool v) noexcept;
}  // namespace detail

//! Called on the engine thread at the block's start. Rotates the frame: events
//! recorded after this belong to `number`. A frame still open for the SAME
//! number (a block begun twice: a retry, or a same-height reorg's re-execution
//! after a failure) is discarded with its events, not written: a trace holds at
//! most one frame for a block that never landed.
//! `gas_used` is the frame's `gas` and is the header's **gas used** -- the same
//! number the VALID line prints as `gas` -- so a trace and the node's log join on
//! it (§3.2). It is not the header's gas limit.
//! The transaction count is NOT knowable here: with `--front-overlap` on (the
//! default) the payload's transactions are still being decoded when the frame
//! opens, so the pipeline calls `note_txs` once it has the count.
inline void begin_block(uint64_t number, const evmc::bytes32& hash, uint64_t gas_used) {
    if (enabled()) detail::begin_block(number, hash, gas_used);
}

//! The block's transaction count -- the value the VALID line prints -- for the
//! frame `begin_block` opened. A frame this was never called for keeps 0.
inline void note_txs(uint32_t txs) {
    if (enabled()) detail::note_txs(txs);
}

//! Stage mark `m`, microseconds since this block's t0.
inline void mark(uint8_t m) {
    if (enabled()) detail::mark(m);
}

//! Copy the block's write set for the frame. Called at commit_block's entry.
inline void record_writeset(const BlockWriteSet& ws) {
    if (enabled()) detail::record_writeset(ws);
}

//! Drain every thread buffer and write this block's frame. Called on the commit
//! thread after the block's commit landed.
inline void flush_block() {
    if (enabled()) detail::flush_block();
}

//! ---- roles ----------------------------------------------------------------

//! Sets this thread's role for the scope and puts the previous one back when it
//! ends, so a role never outlives the work it names. Off, both ends are one
//! inline branch. A thread whose stages follow one another inside one scope
//! (the engine thread in execute()) opens a RoleScope for the whole call and
//! moves between stages with `set_role_now`.
class RoleScope {
  public:
    explicit RoleScope(uint8_t role) noexcept {
        if (enabled()) {
            prev_ = detail::role_swap(role);
            active_ = true;
        }
    }
    RoleScope(const RoleScope&) = delete;
    RoleScope& operator=(const RoleScope&) = delete;
    ~RoleScope() noexcept {
        if (active_) detail::role_swap(prev_);
    }

  private:
    uint8_t prev_{0};
    bool active_{false};
};

//! This thread's current role (0 = other).
uint8_t role() noexcept;

//! Set this thread's role without a scope of its own: for the stages of one
//! thread inside an enclosing RoleScope, which puts the original role back.
inline void set_role_now(uint8_t role) noexcept {
    if (enabled()) detail::role_swap(role);
}

//! Marks every read recorded in the scope as raw (flag bit2): the journal's
//! pass over the rows it is about to overwrite.
class RawScope {
  public:
    explicit RawScope() noexcept {
        if (enabled()) {
            prev_ = detail::raw_swap(true);
            active_ = true;
        }
    }
    RawScope(const RawScope&) = delete;
    RawScope& operator=(const RawScope&) = delete;
    ~RawScope() noexcept {
        if (active_) detail::raw_swap(prev_);
    }

  private:
    bool prev_{false};
    bool active_{false};
};

//! Marks every read recorded in the scope as derived (flag bit1): the flat
//! reads synthesize_ makes to rebuild a stub leaf.
class DerivedScope {
  public:
    explicit DerivedScope() noexcept {
        if (enabled()) {
            prev_ = detail::derived_swap(true);
            active_ = true;
        }
    }
    DerivedScope(const DerivedScope&) = delete;
    DerivedScope& operator=(const DerivedScope&) = delete;
    ~DerivedScope() noexcept {
        if (active_) detail::derived_swap(prev_);
    }

  private:
    bool prev_{false};
    bool active_{false};
};

//! ---- events ---------------------------------------------------------------

//! Record one store access. `k0`/`k1` are the key parts the class needs:
//!   A: k0 = address(20)          S: k0 = address(20), k1 = slot(32)
//!   C: k0 = code hash(32)        N: k0 = owner hash(32), k1 = path nibbles (plen)
//!   O: k0 = owner hash(32)
//! `dt_ns` is the time inside the store call, `bytes` the row length read (the
//! frame's `vlen`, saturating at 65535). No-op when the tracer is off or the
//! probe was never armed.
void record(uint8_t cls, const void* k0, size_t n0, const void* k1, size_t n1, uint8_t flags, uint64_t dt_ns,
            size_t bytes);

//! The same for a trie row: packs the path and derives the node kind from the
//! row's payload (flags bits 4-6). `row` may be empty (a miss).
void record_node(uint8_t cls, const evmc::bytes32& owner, const uint8_t* path, size_t plen, uint8_t flags,
                 const uint8_t* row, size_t row_len, uint64_t dt_ns);

//! Times one store call. Construct it just before the call (after any overlay
//! or cache check: a hit never reached the store and is not an event), then
//! `record` once on each way out. Off, the constructor is one inline branch and
//! `record` is one inline test of `cls_`; nothing leaves the caller's TU. A call
//! site with arguments worth skipping off also tests `armed()` first.
class Probe {
  public:
    explicit Probe(uint8_t cls) noexcept {
        if (enabled()) arm_(cls);
    }
    Probe(const Probe&) = delete;
    Probe& operator=(const Probe&) = delete;

    void record(const void* k0, size_t n0, const void* k1, size_t n1, uint8_t flags, size_t bytes) noexcept {
        if (cls_ != 0) record_(k0, n0, k1, n1, flags, bytes);
    }
    void record_node(const evmc::bytes32& owner, const uint8_t* path, size_t plen, uint8_t flags,
                     const uint8_t* row, size_t row_len) noexcept {
        if (cls_ != 0) record_node_(owner, path, plen, flags, row, row_len);
    }
    //! This access happened; it is not an event (a path that bailed out, or one
    //! the store never saw: an answer from a transaction's own pending set).
    void cancel() noexcept { cls_ = 0; }
    bool armed() const noexcept { return cls_ != 0; }

  private:
    void arm_(uint8_t cls) noexcept;
    void record_(const void* k0, size_t n0, const void* k1, size_t n1, uint8_t flags, size_t bytes) noexcept;
    void record_node_(const evmc::bytes32& owner, const uint8_t* path, size_t plen, uint8_t flags,
                      const uint8_t* row, size_t row_len) noexcept;

    uint8_t cls_{0};
    uint64_t t0_ns_{0};
    uint64_t flt0_{0};
};

//! The kind bits a row's payload carries (§3.3 "kind from the payload"): stub
//! by its tag, else branch (empty path) / extension / full leaf by the hp.
//! Public so a reader or a test can check it; cheap enough to run on a read.
uint8_t node_kind(const uint8_t* row, size_t row_len) noexcept;

//! ---- reading a trace back --------------------------------------------------

//! One event as read from the frame, with the per-block dictionaries resolved.
struct ReadEvent {
    uint8_t cls{0}, flags{0}, role{0}, plen{0};
    uint16_t tx{0xFFFF}, vlen{0};
    uint32_t t_us{0}, dt_ns{0};
    std::vector<uint8_t> addr;    // A, S
    std::vector<uint8_t> slot;    // S
    std::vector<uint8_t> hash;    // C
    uint16_t owner_ix{kOwnerAccountTrie};  // N, O
    std::vector<uint8_t> owner;   // N, O: the resolved 32-byte owner hash, empty for the account trie
    std::vector<uint8_t> packed;  // N: the packed path
};

struct ReadStream {
    uint32_t tid{0};
    uint64_t majflt_delta{0};
    std::vector<ReadEvent> events;
};

struct ReadWriteSet {
    struct Account {
        std::vector<uint8_t> addr;  // 20
        std::vector<uint8_t> row;   // empty = delete
    };
    struct Slot {
        std::vector<uint8_t> addr;  // 20
        std::vector<uint8_t> slot;  // 32
        std::vector<uint8_t> value;  // empty = erase
    };
    struct Code {
        std::vector<uint8_t> hash;  // 32
        uint32_t len{0};
    };
    struct Node {
        uint16_t owner_ix{kOwnerAccountTrie};
        std::vector<uint8_t> owner;  // resolved, empty for the account trie
        uint8_t plen{0}, kind{0};
        std::vector<uint8_t> packed;
        std::vector<uint8_t> fp;  // 8
        std::vector<uint8_t> rlp;
    };
    std::vector<Account> accounts;
    std::vector<Slot> slots;
    std::vector<Code> code;
    std::vector<Node> nodes;
    uint32_t undo_bytes{0}, bal_bytes{0}, body_bytes{0}, header_bytes{0};
};

struct ReadHeader {
    uint16_t version{0}, level{0};
    uint64_t chain_id{0}, first_block{0};
    uint8_t schema{0}, extent_k{0};
    std::string json;
};

struct ReadBlock {
    uint64_t number{0}, gas{0}, t0_mono_ns{0};
    uint32_t txs{0};
    std::array<uint8_t, 32> hash{};
    std::array<uint32_t, kMarkCount> marks{};
    std::vector<std::vector<uint8_t>> addrs;   // 20 B each
    std::vector<std::vector<uint8_t>> owners;  // 32 B each
    std::vector<ReadStream> streams;
    ReadWriteSet ws;
};

//! Sequential reader: the header then the blocks in file order. M3a's replayer
//! can drive it the same way; the unit test does.
class Reader {
  public:
    bool open(const std::string& path, std::string& why);
    //! false at end of file or on a malformed frame (`why` says which).
    bool next(ReadBlock& out, std::string& why);
    const ReadHeader& header() const noexcept { return hdr_; }
    uint64_t frame_count() const noexcept { return frames_; }

  private:
    ReadHeader hdr_{};
    std::string buf_;       // the whole file
    size_t pos_{0};
    uint64_t frames_{0};
};

}  // namespace dbtrace
}  // namespace zilkworm::host

#endif  // HOST_EXEC
