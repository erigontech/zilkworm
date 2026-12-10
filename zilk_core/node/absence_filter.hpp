// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The absence filter (plan2-19ms-16gb-fable.md item 3): a blocked bloom over every
// flat key in the store, so a flat-cache miss on a key that is not there costs no
// mdbx read -- 0 SSD reads instead of the 1-2 the B-tree pays to prove absence.
// 58-60% of cold slot reads find no row (dbexp/serial-cold M5).

#pragma once

#include <atomic>
#include <bit>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <vector>

#include <zilk_core/core/common/util.hpp>  // keccak256 (the read path's memoised one)
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

class HostDb;

//! The build scan's pace from the cgroup's reclaim counters (pgsteal, workingset_refault_file).
//! At the cap, benign steal is 3.5-8k pages/blk (~300-700/s), the scan's thrash 96-215k/blk: above
//! `pressure` pages/s pause; past kMaxPauseMs of pause, one chunk per kSlowStepMs.
class AbsentPacer {
  public:
    enum class Act : uint8_t { kRun, kPause, kSlow };
    static constexpr uint64_t kPressurePerSec = 2500;  // ~30k pages per 12 s block
    static constexpr uint64_t kSampleMs = 1000;
    static constexpr uint64_t kMaxPauseMs = 300000;
    static constexpr uint64_t kSlowStepMs = 1000;
    explicit AbsentPacer(uint64_t pressure = kPressurePerSec) noexcept : pressure_(pressure) {}
    //! One reading at `now_ms` (running counters). !ok (no cgroup v2) or pressure 0: always kRun.
    Act update(bool ok, uint64_t pgsteal, uint64_t refault, uint64_t now_ms) noexcept {
        if (!ok || pressure_ == 0) {
            have_ = false;
            return act_ = Act::kRun;
        }
        if (!have_ || now_ms < last_ms_) {
            have_ = true;
        } else {
            const uint64_t dt = now_ms - last_ms_;
            if (dt < kSampleMs) return act_;
            const uint64_t ds = pgsteal > steal_ ? pgsteal - steal_ : 0;
            const uint64_t dr = refault > refault_ ? refault - refault_ : 0;
            if ((ds > dr ? ds : dr) * 1000 > pressure_ * dt) {
                if (act_ == Act::kRun) pause_since_ = now_ms;
                act_ = now_ms - pause_since_ >= kMaxPauseMs ? Act::kSlow : Act::kPause;
            } else {
                act_ = Act::kRun;
            }
        }
        last_ms_ = now_ms;
        steal_ = pgsteal;
        refault_ = refault;
        return act_;
    }
    Act act() const noexcept { return act_; }

  private:
    uint64_t pressure_;
    Act act_{Act::kRun};
    bool have_{false};
    uint64_t last_ms_{0}, steal_{0}, refault_{0}, pause_since_{0};
};

class AbsenceFilter {
  public:
    enum class Mode : uint8_t { kOff, kOn, kVerify };
    //! kBuilding: inserts are armed, the scan runs, probes answer "maybe".
    //! kReady: the scan (or a load + replay) finished; "absent" answers.
    enum class State : uint8_t { kOff, kBuilding, kReady };

    struct Counters {
        uint64_t probes{0}, absent{0}, bad{0}, chk{0};
    };
    Counters counters() const noexcept {
        return {probes_.load(std::memory_order_relaxed), absent_.load(std::memory_order_relaxed),
                bad_.load(std::memory_order_relaxed), chk_.load(std::memory_order_relaxed)};
    }
    enum class Kind : uint8_t { kAccount, kSlot, kCode };
    //! on mode: 1 in kCheckEvery "absent" answers is queued for run_checks.
    static constexpr uint64_t kCheckEvery = 1024;
    static constexpr size_t kCheckQueueMax = 256;

    explicit AbsenceFilter(Mode mode) noexcept : mode_(mode) {}
    ~AbsenceFilter();
    AbsenceFilter(const AbsenceFilter&) = delete;
    AbsenceFilter& operator=(const AbsenceFilter&) = delete;

    Mode mode() const noexcept { return mode_; }
    State state() const noexcept { return state_.load(std::memory_order_acquire); }
    //! A re-run that must see the database: probes answer "maybe", inserts stay armed.
    void set_bypass(bool on) noexcept { bypass_.store(on, std::memory_order_relaxed); }
    bool bypass() const noexcept { return bypass_.load(std::memory_order_relaxed); }
    //! The bits' size, GiB, rounded up (0 before the build sized it).
    size_t gib() const noexcept {
        return words_ ? ((n_words_ * 8) + (1ull << 29)) >> 30 : 0;
    }
    unsigned scan_pct() const noexcept {
        const uint64_t total = rows_total_.load(std::memory_order_relaxed);
        const uint64_t done = rows_done_.load(std::memory_order_relaxed);
        return total == 0 ? 0 : static_cast<unsigned>((done * 100) / total);
    }
    //! The keys the build counted (the store's accounts + slots + code rows).
    uint64_t keys() const noexcept { return rows_total_.load(std::memory_order_relaxed); }

    // ---- probes (read path; "absent" only once kReady) ----------------------
    //! false = absent: no bit of the key's block is set, so the key is in no row
    //! of the store -- the caller skips mdbx. true = maybe: read as before.
    bool probe_account(const evmc::address& a) const noexcept {
        if (state_.load(std::memory_order_acquire) != State::kReady ||
            bypass_.load(std::memory_order_relaxed)) {
            return true;
        }
        probes_.fetch_add(1, std::memory_order_relaxed);
        if (probe_(key_account(a))) return true;
        absent_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    bool probe_slot(const evmc::address& a, const evmc::bytes32& slot) const noexcept {
        if (state_.load(std::memory_order_acquire) != State::kReady ||
            bypass_.load(std::memory_order_relaxed)) {
            return true;
        }
        probes_.fetch_add(1, std::memory_order_relaxed);
        if (probe_(key_slot(a, slot))) return true;
        absent_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    bool probe_code(const evmc::bytes32& h) const noexcept {
        if (state_.load(std::memory_order_acquire) != State::kReady ||
            bypass_.load(std::memory_order_relaxed)) {
            return true;
        }
        probes_.fetch_add(1, std::memory_order_relaxed);
        if (probe_(key_code(h))) return true;
        absent_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    //! --absent-filter verify: the mdbx read that followed an "absent" found a
    //! row. One loud line, counted; the read's result stands (never a wrong answer).
    void note_false_negative(const char* kind, const evmc::address& a, const evmc::bytes32& slot) const noexcept;
    //! on mode, after an "absent" answer: `w` = the slot (kSlot) or the code hash (kCode).
    void sample_absent(Kind k, const evmc::address& a, const evmc::bytes32& w) const noexcept {
        if ((on_absent_.fetch_add(1, std::memory_order_relaxed) & (kCheckEvery - 1)) == 0) enqueue_check_(k, a, w);
    }
    //! Reads the queued samples from mdbx (one read txn, the caller's thread). A row
    //! found whose key still probes absent = a false negative: one loud line, state
    //! -> kOff for the process. Returns the samples checked.
    size_t run_checks(const HostDb& db) noexcept;

    // ---- inserts (commit path; before the row is visible; never removed) ----
    void insert_account(const evmc::address& a) const noexcept { insert_(key_account(a)); }
    void insert_slot(const evmc::address& a, const evmc::bytes32& slot) const noexcept {
        insert_(key_slot(a, slot));
    }
    void insert_code(const evmc::bytes32& h) const noexcept { insert_(key_code(h)); }

    // ---- build --------------------------------------------------------------
    //! Sizes from the store's own table counts and arms the inserts. False when
    //! the counts cannot be read.
    bool begin_build(const HostDb& db) noexcept;
    //! One paced chunk in one short read txn; rows inserted this step. kStepError
    //! = a txn/cursor failure (the caller retries; the scan is not done).
    static constexpr size_t kStepError = static_cast<size_t>(-1);
    size_t build_step(const HostDb& db, size_t max_rows = kScanChunk) noexcept;
    //! The scan has covered all three tables.
    bool scan_done() const noexcept { return scan_.phase == 3; }
    void finish_build() noexcept { state_.store(State::kReady, std::memory_order_release); }

    // ---- persist ------------------------------------------------------------
    // File invariant: bits ⊇ {k present at `height` : the scan's cursor is past k}; complete = phase 3 (past every key).
    //! Loads the file beside the store and replays the commits past its height
    //! from the undo journal (every key a replayed record names: a record cannot
    //! say create vs overwrite, and an extra bit is a read, never a wrong answer);
    //! with a gap the whole code table is taken (a CREATE has no undo key).
    //! True: state() kReady (a complete file) or kBuilding (a partial one: the scan resumes at its cursor).
    //! False -- no file, bad header, the head moved to another branch, a record
    //! outside the journal's retention -- leaves the filter empty for begin_build.
    bool load_and_replay(const HostDb& db, const std::filesystem::path& file) noexcept;
    //! z6m_import --unwind-to, before the unwind to `target`. A file tagged above `target`, canonical at or below the head:
    //! loaded (kBuilding: inserts armed, probes "maybe") and returned -- attach it so HostDb::unwind_to inserts every key
    //! it restores (state(U) ⊆ state(F) ∪ keys(undo U+1..F)), then save it at the target. A file at or below `target` is
    //! left as is (the load replays the journal); any other file is removed. Null when nothing is to be done.
    static std::shared_ptr<AbsenceFilter> open_for_unwind(const HostDb& db, const std::filesystem::path& file,
                                                          uint64_t target) noexcept;
    //! Writes the bits, the scan cursor and the height they cover (tmp + rename). False on an io error.
    //! Inserts only add bits, so bits copied after `height` was read cover it.
    //! `pause` runs before each kSaveChunk (the caller's yield). The scan's own thread only (it reads the cursor).
    bool save(const std::filesystem::path& file, uint64_t height, const evmc::bytes32& head_hash,
              const std::function<void()>& pause = {}) const noexcept;
    uint64_t saved_height() const noexcept { return saved_height_.load(std::memory_order_relaxed); }

    //! Under the undo retention the replay needs (host_db.hpp Options::retention).
    static constexpr uint64_t kPersistEveryBlocks = 256;
    static constexpr size_t kSaveChunk = 8u << 20;
    //! Rows per short read txn of the scan.
    static constexpr size_t kScanChunk = 200000;
    //! A building scan writes a partial file this often (and only after kCheckpointPct more of the scan).
    static constexpr unsigned kCheckpointSeconds = 600;
    static constexpr unsigned kCheckpointPct = 5;
    //! The file beside the store: <store> + this suffix.
    static const char* kFileSuffix() noexcept { return ".absent"; }

  private:
    // One 64-byte block (8 x 64-bit words) per key, 8 bits set in it: ~9 bits/key,
    // ~2% of absent keys read as "maybe" (a read, never a wrong answer).
    static constexpr size_t kWordsPerBlock = 8;
    static constexpr unsigned kProbes = 8;
    static constexpr uint64_t kBlockMix = 0x9E3779B97F4A7C15ULL;

    static uint64_t mix64(uint64_t x) noexcept {
        x ^= x >> 33;
        x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33;
        x *= 0xc4ceb9fe1a85ec53ULL;
        x ^= x >> 33;
        return x;
    }
    static uint64_t fold_hash(const ethash::hash256& h) noexcept {
        uint64_t w[4];
        std::memcpy(w, h.bytes, 32);
        return w[0] ^ w[1] ^ w[2] ^ w[3];
    }
    static uint64_t key_account(const evmc::address& a) noexcept {
        return mix64(fold_hash(silkworm::keccak256(ByteView{a.bytes, sizeof a.bytes})));
    }
    static uint64_t key_slot(const evmc::address& a, const evmc::bytes32& slot) noexcept {
        const uint64_t fa = mix64(fold_hash(silkworm::keccak256(ByteView{a.bytes, sizeof a.bytes})));
        const uint64_t fs = mix64(fold_hash(silkworm::keccak256(ByteView{slot.bytes, 32})));
        return fa ^ std::rotl(fs, 31);
    }
    static uint64_t key_code(const evmc::bytes32& h) noexcept {
        // The code table's key is already a keccak: fold it, no keccak of our own.
        uint64_t w[4];
        std::memcpy(w, h.bytes, 32);
        return mix64(w[0] ^ w[1] ^ w[2] ^ w[3]);
    }

    bool probe_(uint64_t h) const noexcept {
        const uint64_t block = ((h >> 32) * n_blocks_) >> 32;
        const uint64_t lo = h * kBlockMix;
        const std::atomic<uint64_t>* w = words_.get() + static_cast<ptrdiff_t>(block * kWordsPerBlock);
        for (unsigned i = 0; i < kProbes; ++i) {
            const uint64_t p = std::rotl(lo, static_cast<int>(i) * 9) & 0x1FF;
            if ((w[static_cast<ptrdiff_t>(p >> 6)].load(std::memory_order_relaxed) &
                 (uint64_t{1} << (p & 63))) == 0) return false;
        }
        return true;
    }
    void insert_(uint64_t h) const noexcept {
        if (words_ == nullptr) return;  // kOff: no bits, nothing armed
        const uint64_t block = ((h >> 32) * n_blocks_) >> 32;
        const uint64_t lo = h * kBlockMix;
        std::atomic<uint64_t>* w = words_.get() + static_cast<ptrdiff_t>(block * kWordsPerBlock);
        for (unsigned i = 0; i < kProbes; ++i) {
            const uint64_t p = std::rotl(lo, static_cast<int>(i) * 9) & 0x1FF;
            // Relaxed: the insert precedes the row's commit, and the reader's
            // begin_read orders against it (mdbx reader registration).
            w[static_cast<ptrdiff_t>(p >> 6)].fetch_or(uint64_t{1} << (p & 63), std::memory_order_relaxed);
        }
    }

    Mode mode_;
    std::atomic<State> state_{State::kOff};
    std::atomic<bool> bypass_{false};  //!< a re-run from the database (set_bypass)
    std::unique_ptr<std::atomic<uint64_t>[]> words_;
    uint64_t n_blocks_{0};
    size_t n_words_{0};
    //! Scan resume: phase + the last key fully processed (only once `started`: the zero cursor is a real key, 0x0).
    struct Scan {
        uint8_t phase{0};  // 0 accounts, 1 code, 2 storage
        bool started{false};
        evmc::address acc{};
        evmc::bytes32 slot{};
        evmc::bytes32 code{};
    };
    Scan scan_;
    std::atomic<uint64_t> rows_done_{0}, rows_total_{0};
    mutable std::atomic<uint64_t> saved_height_{0};
    mutable std::atomic<uint64_t> probes_{0}, absent_{0}, bad_{0}, chk_{0}, on_absent_{0};
    struct Check {
        Kind kind;
        evmc::address addr;
        evmc::bytes32 word;
    };
    void enqueue_check_(Kind k, const evmc::address& a, const evmc::bytes32& w) const noexcept;
    struct Tag {
        uint64_t height{0};
        evmc::bytes32 head_hash{};
    };
    //! Reads a file's bits and scan cursor (state untouched); false = no file or a bad one, filter left empty.
    bool load_bits_(const std::filesystem::path& file, Tag& tag) noexcept;
    static bool read_tag_(const std::filesystem::path& file, Tag& tag) noexcept;
    void drop_bits_() noexcept;
    mutable std::mutex chk_mu_;
    mutable std::vector<Check> chk_q_;
};

}  // namespace zilkworm::host