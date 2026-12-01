// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The DB access tracer (--db-trace <dir>): a `.z6t` v1 trace of the store's reads (design/db-experiments-recipe.md §3.2).
//! Off, every entry point is an inline `enabled()` branch around an out-of-line `detail::` body.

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

//! The process-wide switch; written only at start/stop.
extern std::atomic<bool> g_on;

//! True while tracing is armed. Read by every instrumented site.
inline bool enabled() noexcept { return g_on.load(std::memory_order_acquire); }

//! Opens `<dir>/z6t-<pid>.z6t`; `json` goes into the header verbatim. False (tracing stays off) if the file or zstd is unavailable.
bool start(const std::string& dir, const std::string& json, bool full, bool faults, uint64_t chain_id,
           uint8_t schema, uint8_t extent_k);

//! §3.2 header members (no braces): build id, page sizes, role names, resident pages of each file in `store_dirs`, cgroup limit.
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
//! Every record call, framed or not; `events_framed()` is what the file holds.
uint64_t events_recorded() noexcept;

//! Blocks opened since start, and this thread's stream id in the frames (test hooks).
uint64_t blocks_begun() noexcept;
uint32_t thread_tid() noexcept;

//! Per-thread buffers the registry holds now (a test hook: threads that ended are freed at the next drain).
size_t registered_buffers() noexcept;

//! Events that reached a frame (the close line's `events`).
uint64_t events_framed() noexcept;

//! ---- block scope -----------------------------------------------------------

//! The tracer's monotonic clock in ns (for `begin_block`'s t0).
uint64_t now_ns() noexcept;

namespace detail {
void begin_block(uint64_t number, const evmc::bytes32& hash, uint64_t gas_used, uint64_t t0_ns);
void note_txs(uint32_t txs);
void mark(uint8_t m);
void record_writeset(const BlockWriteSet& ws);
void flush_block();
//! Swap this thread's role / raw / derived state; return the previous value.
uint8_t role_swap(uint8_t role) noexcept;
bool raw_swap(bool v) noexcept;
bool derived_swap(bool v) noexcept;
}  // namespace detail

//! Opens the frame (gas_used = the VALID line's `gas`) once the previous commit landed; `t0_ns` = `now_ns()` at entry, 0 = now.
inline void begin_block(uint64_t number, const evmc::bytes32& hash, uint64_t gas_used, uint64_t t0_ns = 0) {
    if (enabled()) detail::begin_block(number, hash, gas_used, t0_ns);
}

//! The VALID line's tx count for the open frame.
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

//! Writes the open frame; commit thread, after the commit landed.
inline void flush_block() {
    if (enabled()) detail::flush_block();
}

//! ---- roles ----------------------------------------------------------------

//! Sets this thread's role for the scope and restores the previous one; `set_role_now` moves between stages inside a scope.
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

//! Only inside an enclosing RoleScope, which restores the role.
inline void set_role_now(uint8_t role) noexcept {
    if (enabled()) detail::role_swap(role);
}

//! Marks reads in the scope raw (flag bit2): the journal pass.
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

//! Marks reads in the scope derived (flag bit1): flat reads inside synthesize_.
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

//! One store access. k0/k1 by class: A addr; S addr,slot; C hash; N owner,path nibbles; O owner. `bytes` saturates at 65535.
void record(uint8_t cls, const void* k0, size_t n0, const void* k1, size_t n1, uint8_t flags, uint64_t dt_ns,
            size_t bytes);

//! A trie row: packs the path, derives the kind (flags bits 4-6) from the payload; `row` empty = miss.
void record_node(uint8_t cls, const evmc::bytes32& owner, const uint8_t* path, size_t plen, uint8_t flags,
                 const uint8_t* row, size_t row_len, uint64_t dt_ns);

//! Times one store call: construct after any overlay/cache check, `record` once per exit. `armed()` lets a site skip argument work.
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
    //! Not an event (a bailed path, or an answer the store never saw).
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

//! Kind bits of a stored row's payload: stub by tag, else branch/extension/leaf.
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

//! Sequential reader: header, then blocks in file order.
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
