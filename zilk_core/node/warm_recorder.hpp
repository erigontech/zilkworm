// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --warm-record <dir>: records the keys execution reads (accounts, slots, code) with a decayed score, snapshots them
// ranked, and on the next start re-reads the hottest into the page cache before and between payloads.
//
//   score(h) = score(last) * 2^-((h - last) / halflife_blocks) + 1 per read
//   file <dir>/keys.wrec: header (head number + hash) + records sorted by score at the head, refused if head > store head
//   rewarm: read-only HostDb reads in own txns (no in-process cache filled), rank order, est bytes <= budget,
//           paused while a payload or a pool round runs
//   --warm-snap-io: the snapshot's write path -- buffered (the page cache holds it, default), direct (O_DIRECT,
//           the cache never holds it), or random (a per-snapshot draw).
//
// Values never come from the record: it holds keys only, and every rewarm read is of the store at its current head.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

//! One recorded key: kind + 52 key bytes (acct: addr; slot: addr || slot; code: hash).
struct WarmKey {
    enum Kind : uint8_t { kAccount = 0, kSlot = 1, kCode = 2, kKinds = 3 };
    uint8_t kind{0};
    uint8_t pad[3]{};
    uint8_t k[52]{};

    static WarmKey account(const evmc::address& a) noexcept {
        WarmKey w;
        w.kind = kAccount;
        std::memcpy(w.k, a.bytes, 20);
        return w;
    }
    static WarmKey slot(const evmc::address& a, const evmc::bytes32& s) noexcept {
        WarmKey w;
        w.kind = kSlot;
        std::memcpy(w.k, a.bytes, 20);
        std::memcpy(w.k + 20, s.bytes, 32);
        return w;
    }
    static WarmKey code(const evmc::bytes32& h) noexcept {
        WarmKey w;
        w.kind = kCode;
        std::memcpy(w.k, h.bytes, 32);
        return w;
    }
    evmc::address addr() const noexcept {
        evmc::address a;
        std::memcpy(a.bytes, k, 20);
        return a;
    }
    evmc::bytes32 word() const noexcept {  // slot: the slot; code: the hash
        evmc::bytes32 b;
        std::memcpy(b.bytes, kind == kSlot ? k + 20 : k, 32);
        return b;
    }
    uint64_t fp() const noexcept;  //!< 64-bit fingerprint, never 0
    friend bool operator==(const WarmKey& a, const WarmKey& b) noexcept {
        return a.kind == b.kind && std::memcmp(a.k, b.k, sizeof a.k) == 0;
    }
};
static_assert(sizeof(WarmKey) == 56);

struct WarmKeyHash {
    size_t operator()(const WarmKey& w) const noexcept { return static_cast<size_t>(w.fp()); }
};

//! A read as the hook sees it; size = code bytes (0 for acct/slot). w: the key was written (its trie
//! path is refilled too); as a pending note, a write mark that adds no read.
struct WarmNote {
    WarmKey key;
    uint32_t size{0};
    uint8_t w{0};
};

//! <dir>/keys.wrec as dump() wrote it: rows in rank order (score desc) with their scores; version 1
//! rows load with w = 0.
//! `ok` false with a `why` when the file is missing or malformed, or was taken more than
//! `max_ahead` blocks ahead of `store_head` (an unwound store; rows are keys + scores, never values).
//! `max_rows` bounds the read (the hottest prefix, `truncated` says so); the payload checksum is
//! verified only when the whole file is read.
struct WarmRecordFile {
    bool ok{false};
    uint64_t head{0};
    uint64_t ahead{0};  //!< head - store_head when the record is ahead, else 0
    std::vector<std::pair<WarmNote, float>> rows;
    bool truncated{false};
    std::string why;
};
//! --warm-record-ahead-max default: the undo-journal depth.
inline constexpr uint64_t kWarmRecordAheadMax = 1536;

//! --warm-snap-io: how a snapshot's bytes reach the disk. buffered = one ::write stream (the page cache holds
//! the file's pages, as before); direct = O_DIRECT chunks from an aligned buffer, so the file cache never holds
//! them; random = a per-snapshot draw between the two (arm_draw.hpp, kWarmSnapIoSalt).
enum class SnapIo : uint8_t { kBuffered = 0, kDirect = 1, kRandom = 2 };
inline const char* snap_io_name(SnapIo m) noexcept {
    switch (m) {
        case SnapIo::kDirect: return "direct";
        case SnapIo::kRandom: return "random";
        default: return "buffered";
    }
}
inline std::optional<SnapIo> snap_io_from_name(std::string_view s) noexcept {
    if (s == "buffered") return SnapIo::kBuffered;
    if (s == "direct") return SnapIo::kDirect;
    if (s == "random") return SnapIo::kRandom;
    return std::nullopt;
}
//! --warm-snap-io direct|random: the VALID field `wsn` covers this many blocks after a snapshot.
inline constexpr uint64_t kWarmSnapIoSpan = 10;
WarmRecordFile read_warm_record(const std::filesystem::path& file, uint64_t store_head,
                                   size_t max_rows = SIZE_MAX, uint64_t max_ahead = 0);

class WarmRecorder {
  public:
    struct Config {
        std::filesystem::path dir;           //!< --warm-record <dir>
        uint64_t budget_bytes{0};            //!< --warm-record-gib; 0 = memory total / kBudgetDiv
        unsigned threads{8};                 //!< --warm-record-threads: rewarm readers (queue depth)
        double halflife_blocks{300};         //!< --warm-record-halflife
        size_t max_keys{1u << 20};           //!< map cap: the coldest half goes at it
        uint64_t snapshot_s{600};            //!< periodic snapshot, idle only; 0 = only at stop
        std::string mem_root{"/"};           //!< read_mem_sample root (tests: a fake /sys + /proc)
        int engine_cpu{-1};                  //!< the CPU the threads leave to the engine
        bool page_rewarm{true};              //!< false with --warm-refill: the flat-cache refill replaces it
        bool track_writes{false};            //!< --warm-refill: keep the w bit and dump version 2 (off: version 1)
        uint64_t record_ahead_max{kWarmRecordAheadMax};  //!< --warm-record-ahead-max; 0 = refuse any
        SnapIo snap_io{SnapIo::kBuffered};   //!< --warm-snap-io: buffered | direct | random
        int64_t snap_direct_fail_at{-1};     //!< test only: the direct write at this byte offset fails (ENOSPC)
    };
    //! est bytes of one acct/slot key in the page cache (a leaf page; interiors are shared).
    static constexpr uint64_t kKeyBytes = 4096;
    static constexpr uint64_t kBudgetDiv = 4;
    static constexpr size_t kRecordBytes = 64;
    static constexpr size_t kHeaderBytes = 64;
    static constexpr size_t kChunk = 64;  //!< keys per rewarm read txn

    struct Load {
        bool ok{false};
        uint64_t head{0};          //!< the file's head
        uint64_t store_head{0};
        uint64_t keys{0};          //!< in the file
        uint64_t planned{0};       //!< within the budget
        uint64_t planned_bytes{0};
        uint64_t budget{0};
        uint32_t ms{0};
        std::string why;           //!< "" when ok
    };
    struct Dump {
        bool ok{false};
        uint64_t head{0};
        uint64_t keys{0};
        uint64_t bytes{0};
        uint32_t ms{0};
        SnapIo io{SnapIo::kBuffered};  //!< the write path this snapshot used
        uint64_t seq{0};               //!< the snapshot's ordinal (the random draw's input)
        std::string why;
    };

    //! `busy` / `yield`: a payload in flight / a pool round (null: never). Nothing starts until start().
    WarmRecorder(HostDb& db, Config cfg, const std::atomic<bool>* busy = nullptr,
                 const std::atomic<bool>* yield = nullptr);
    ~WarmRecorder();
    WarmRecorder(const WarmRecorder&) = delete;
    WarmRecorder& operator=(const WarmRecorder&) = delete;

    //! Loads the record, installs the read hook, starts the rewarm and recorder threads.
    //! `threads` false: a test drives drain()/rewarm_some() itself.
    Load start(bool threads = true);
    //! Joins the threads, drains, dumps, removes the hook. Idempotent.
    Dump stop() noexcept;

    //! The block being executed: decay counts in blocks of this height.
    void set_height(uint64_t h) noexcept { height_.store(h, std::memory_order_relaxed); }

    //! The VALID line's object with its leading comma; per-block counters reset.
    std::string json();

    // The hook's side (warm_note / warm_miss below).
    void take(std::vector<WarmNote>&& v);
    void miss(const WarmKey& k) noexcept;
    //! The block's written accounts and slots: their entries get the w bit (track_writes only).
    void note_written(const BlockWriteSet& ws);
    //! The map ranked as dump() writes it (score desc), at most max_rows: the refill's source after a wipe.
    std::vector<std::pair<WarmNote, float>> ranked(size_t max_rows = SIZE_MAX);
    uint64_t gen() const noexcept { return gen_; }

    // Driven by the threads; public for tests.
    void drain();                     //!< pending notes into the map
    Dump dump() noexcept;             //!< ranked map into <dir>/keys.wrec, tagged with the store's meta head
    Load load() noexcept;             //!< file -> plan_ (budgeted) + seeds the map + the hit table
    size_t rewarm_some(size_t max_keys);  //!< claims and reads up to max_keys planned keys; returns keys read
    std::filesystem::path file() const { return cfg_.dir / "keys.wrec"; }
    uint64_t budget() const;
    //! The plan's code keys, rank order (empty before load()).
    std::vector<evmc::bytes32> code_keys() const;

    struct Stats {
        uint64_t planned{0}, done{0}, done_bytes{0}, majflt{0}, keys{0}, dropped{0}, yields{0};
        uint64_t rewarm_ms{0};  //!< start to the last planned key, 0 until done
    };
    Stats stats() const;
    double score_of(const WarmKey& k);  //!< test: decayed to the current height, 0 = absent
    bool written_for_test(const WarmKey& k);
    size_t size() const;
    //! test: reads this thread's buffered notes into the recorder now.
    static void flush_this_thread();

  private:
    struct Ent {
        float score{0};
        uint32_t size{0};
        uint64_t last{0};
        bool w{false};
    };
    void rec_loop_() noexcept;
    void warm_loop_() noexcept;
    bool busy_now_() const noexcept {
        return (busy_ != nullptr && busy_->load(std::memory_order_relaxed)) ||
               (yield_ != nullptr && yield_->load(std::memory_order_relaxed));
    }
    double decayed_(const Ent& e, uint64_t h) const noexcept;
    std::vector<std::pair<WarmNote, float>> ranked_(uint64_t h, size_t max_rows);
    void prune_(uint64_t h);
    bool warm_one_(const HostDb::Txn& t, const WarmKey& k) const noexcept;
    int64_t rank_of_(uint64_t fp) const noexcept;
    std::optional<uint64_t> store_head_() const;
    //! O_DIRECT pwrites of `buf` through an aligned chunk buffer; short writes' and the tail's unaligned
    //! remainders go through a plain descriptor at their offsets.
    bool write_direct_(int fd, const char* path, const uint8_t* buf, size_t n, std::string& why);

    HostDb& db_;
    const Config cfg_;
    const std::atomic<bool>* const busy_;
    const std::atomic<bool>* const yield_;
    const uint64_t gen_;

    std::atomic<uint64_t> height_{0};
    // The last good snapshot, for `wsn`: (height it started at << 2) | its actual write mode; kSnapIoNone = none yet.
    // One word, so a mode and its window are never read apart.
    static constexpr uint64_t kSnapIoNone = UINT64_MAX;
    std::atomic<uint64_t> snap_state_{kSnapIoNone};
    std::atomic<uint64_t> snap_io_fallbacks_{0};  //!< direct snapshots that had to be retried buffered
    uint64_t snap_seq_{0};  //!< dump only: the rec thread and stop()'s join serialize it
    std::mutex pend_mu_;
    std::vector<std::vector<WarmNote>> pending_;
    size_t pending_notes_{0};
    std::atomic<uint64_t> dropped_{0};

    mutable std::mutex map_mu_;  //!< map_ (the recorder thread, dump, tests)
    std::unordered_map<WarmKey, Ent, WarmKeyHash> map_;
    std::atomic<size_t> keys_{0};  //!< map_.size() for the VALID line (no lock on the engine thread)

    // Rewarm plan, fixed after load(): rank order; hit table = fp -> rank.
    std::vector<WarmNote> plan_;
    std::vector<std::pair<uint64_t, uint32_t>> hit_;  //!< open addressing, size pow2, fp 0 = empty
    std::atomic<size_t> claim_{0};
    std::atomic<size_t> done_{0};    //!< keys read; ranks below claim_ are read or being read
    std::atomic<uint64_t> done_bytes_{0}, majflt_{0}, yields_{0}, rewarm_ms_{0};
    std::chrono::steady_clock::time_point t_start_{};

    // Per-block meter (since the last json()).
    std::atomic<uint64_t> m_rd_{0}, m_rec_{0}, m_warm_{0};

    std::mutex cv_mu_;
    std::condition_variable cv_;
    std::atomic<bool> stop_{false};
    bool started_{false}, stopped_{false};
    std::vector<std::thread> warmers_;
    std::thread rec_;
};

//! Process-wide hook (null: --warm-record off, one relaxed load per read).
inline std::atomic<WarmRecorder*> g_warm_rec{nullptr};
//! gen of the installed recorder, so a thread's buffer drops another recorder's notes without reading the pointer.
inline std::atomic<uint64_t> g_warm_epoch{0};
//! Held by install/stop and by the batched flush's take()/miss(): the recorder outlives every hook call that reads it.
inline std::mutex g_warm_mu;
void warm_note_(const WarmKey& k, uint32_t size) noexcept;
void warm_miss_(const WarmKey& k) noexcept;
inline bool warm_on() noexcept { return g_warm_rec.load(std::memory_order_relaxed) != nullptr; }
//! A read (flat-cache hits included).
inline void warm_note_account(const evmc::address& a) noexcept {
    if (warm_on()) warm_note_(WarmKey::account(a), 0);
}
inline void warm_note_slot(const evmc::address& a, const evmc::bytes32& s) noexcept {
    if (warm_on()) warm_note_(WarmKey::slot(a, s), 0);
}
inline void warm_note_code(const evmc::bytes32& h, size_t size) noexcept {
    if (warm_on()) warm_note_(WarmKey::code(h), static_cast<uint32_t>(size));
}
//! A read the store answered (a flat-cache miss): batched with the thread's notes, metered at the flush.
inline void warm_miss(const WarmKey& k) noexcept {
    if (warm_on()) warm_miss_(k);
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
