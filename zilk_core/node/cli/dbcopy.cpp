// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_dbcopy -- rebuild a z6m database by walking its tables, not its free list.
//
//   z6m_dbcopy --src <path> --dst <path> [--commit-mb <n>]
//   z6m_dbcopy --src <path> --dst <path> --to-schema 3 [--storage-stubs] [--page-size <bytes>] [--tmp <dir>]
//
// mdbx_copy -c (compaction) and the allocator both read the garbage-collection
// records; a damaged GC record (mdbx_chk: "bad sequence") makes both fail with
// MDBX_CORRUPTED while every table is intact. This walks each named table
// through a read transaction in key order and appends the rows into a fresh
// environment, which therefore has a clean, minimal free list. Table flags
// (DUPSORT etc.) are taken from the source. Rows are appended, so the result
// is also compacted. A long read transaction on a live source pins its pages
// for the duration; the source keeps working and grows by what it writes.

#include <atomic>
#include <cerrno>
#include <chrono>
#include <thread>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include <mdbx.h>

#include <algorithm>
#include <bit>
#include <filesystem>

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/extent_store.hpp>
#include <zilk_core/node/external_sort.hpp>
#include <zilk_core/node/leaf_stub.hpp>
#include <zilk_core/node/node_key.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

int die(const char* what, int rc) {
    std::fprintf(stderr, "%s: %s (%d)\n", what, mdbx_strerror(rc), rc);
    return 1;
}

double secs(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

//! Whether a table's keys spread over 2-byte prefixes at all. A schema-3
//! nodes_p keys by a 6-byte owner id, so every row shares the prefix 0x0000
//! and a range warmer would take the whole table as one range.
bool prefixes_spread(MDBX_cursor* c) {
    MDBX_val k{}, v{};
    uint8_t first[2]{}, last[2]{};
    if (mdbx_cursor_get(c, &k, &v, MDBX_FIRST) != MDBX_SUCCESS || k.iov_len < 2) return false;
    std::memcpy(first, k.iov_base, 2);
    if (mdbx_cursor_get(c, &k, &v, MDBX_LAST) != MDBX_SUCCESS || k.iov_len < 2) return false;
    std::memcpy(last, k.iov_base, 2);
    return std::memcmp(first, last, 2) != 0;
}


//! Readers that walk 2-byte key-prefix ranges of a table a bounded window
//! ahead of the writer's own walk, touching the leaf pages so the writer finds
//! them in the page cache. A single cursor walk is one random 4 KB read per
//! leaf at queue depth 1 (measured ~11 MB/s on the code table); sixteen walks
//! at once use the drive. Nothing is buffered.
class RangeWarmers {
  public:
    RangeWarmers(MDBX_env* env, const std::string& table, unsigned threads, unsigned window)
        : env_{env}, table_{table}, window_{window} {
        for (unsigned t = 0; t < threads; ++t) readers_.emplace_back([this] { run(); });
    }
    ~RangeWarmers() { finish(); }
    //! The walk is at `prefix`: the window ends `window_` prefixes past it, and
    //! a warmer never starts behind it (a bounded walk that begins deep in the
    //! table must not send a warmer through everything before it).
    void advance(unsigned prefix) noexcept {
        limit_.store(std::min(65536u, prefix + window_));
        unsigned cur = next_.load();
        while (cur < prefix && !next_.compare_exchange_weak(cur, prefix)) {
        }
    }
    void finish() {
        limit_.store(65536);
        for (auto& r : readers_) if (r.joinable()) r.join();
        readers_.clear();
    }
    //! Stop without walking the rest of the table (a bounded run).
    void stop() {
        stop_.store(true);
        next_.store(65536);
        limit_.store(65536);
        for (auto& r : readers_) if (r.joinable()) r.join();
        readers_.clear();
    }
    unsigned long long pages() const noexcept { return rows_.load(); }

  private:
    void run() {
        MDBX_txn* txn = nullptr;
        if (mdbx_txn_begin(env_, nullptr, MDBX_TXN_RDONLY, &txn) != MDBX_SUCCESS) return;
        MDBX_dbi dbi = 0;
        if (mdbx_dbi_open(txn, table_.c_str(), MDBX_DB_ACCEDE, &dbi) != MDBX_SUCCESS) {
            mdbx_txn_abort(txn);
            return;
        }
        MDBX_cursor* c = nullptr;
        if (mdbx_cursor_open(txn, dbi, &c) != MDBX_SUCCESS) {
            mdbx_txn_abort(txn);
            return;
        }
        unsigned long long mine = 0;
        for (;;) {
            unsigned p = next_.load();
            if (p >= 65536) break;
            if (p >= limit_.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
                continue;
            }
            if (!next_.compare_exchange_weak(p, p + 1)) continue;
            uint8_t lo[2] = {static_cast<uint8_t>(p >> 8), static_cast<uint8_t>(p & 0xFF)};
            MDBX_val k{lo, 2}, v{};
            int rc = mdbx_cursor_get(c, &k, &v, MDBX_SET_RANGE);
            while (rc == MDBX_SUCCESS) {
                const auto* kb = static_cast<const uint8_t*>(k.iov_base);
                if (k.iov_len < 2 || kb[0] != lo[0] || kb[1] != lo[1]) break;
                ++mine;
                // One prefix can be a whole trie (the account trie is all of
                // prefix 0): a stop must not wait for its end.
                if ((mine & 4095) == 0 && stop_.load(std::memory_order_relaxed)) break;
                rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT);
            }
            if (stop_.load(std::memory_order_relaxed)) break;
        }
        rows_.fetch_add(mine);
        mdbx_cursor_close(c);
        mdbx_txn_abort(txn);
    }

    MDBX_env* env_;
    std::string table_;
    unsigned window_;
    std::atomic<unsigned> next_{0}, limit_{0};
    std::atomic<bool> stop_{false};
    std::atomic<unsigned long long> rows_{0};
    std::vector<std::thread> readers_;
};

// ---- schema 3 conversion -----------------------------------------------------
// --to-schema 3 rewrites nodes_p from the schema-2 layout
//     owner_keccak(32) ‖ packed_path ‖ len  ->  hash(32) ‖ payload
// into the schema-3 layout (node_key.hpp)
//     owner_id(6) ‖ packed_path ‖ len       ->  fp(8) ‖ payload
// assigning owner ids in the order the owners appear (keccak order, so the
// destination keys stay sorted and APPEND holds), filling the `owners` and
// `owners_rev` indexes, and -- with --storage-stubs -- replacing every storage
// leaf whose slot is known with `0x02 ‖ slot` (leaf_stub.hpp). Every such
// replacement is checked: the leaf rebuilt from the flat slot must equal the
// stored RLP byte for byte, exactly as z6m_restub checks account leaves.
// undo, witness, the dormant hash-keyed `nodes` table and the old owner index
// are not copied: an undo record of the old format cannot be unwound across
// the format change, so the converted store starts its history at its head.

evmc::bytes32 keccak_of(ByteView v) { return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(v)); }

//! Pull cursor over fixed-size records in a file.
class RecordReader {
  public:
    RecordReader(const std::filesystem::path& p, size_t rec_len) : rec_{rec_len} {
        f_ = std::fopen(p.c_str(), "rb");
        buf_.resize(rec_len * 16384);
    }
    ~RecordReader() {
        if (f_ != nullptr) std::fclose(f_);
    }
    bool ok() const noexcept { return f_ != nullptr; }
    const uint8_t* peek() {
        if (cursor_ >= have_) {
            if (eof_) return nullptr;
            const size_t want = buf_.size() / rec_;
            const size_t got = std::fread(buf_.data(), rec_, want, f_);
            if (got < want) eof_ = true;
            have_ = got;
            cursor_ = 0;
            if (got == 0) return nullptr;
        }
        return buf_.data() + cursor_ * rec_;
    }
    void advance() { ++cursor_; }

  private:
    std::FILE* f_{nullptr};
    size_t rec_;
    std::vector<uint8_t> buf_;
    size_t have_{0}, cursor_{0};
    bool eof_{false};
};

//! One owner's slots sorted by keccak(slot): rec = hk(32) ‖ slot(32) ‖ len(1) ‖ value(32).
//! In memory up to kInMemory slots; past that, an external sort (the giant
//! token tries hold 10^8 slots).
constexpr size_t kSlotRec = 32 + 32 + 1 + 32;
class SlotSet {
  public:
    static constexpr size_t kInMemory = 2'000'000;
    explicit SlotSet(std::filesystem::path tmp) : tmp_{std::move(tmp)} {}
    ~SlotSet() {
        reader_.reset();
        if (map_ != nullptr) ::munmap(map_, map_len_);
        if (map_fd_ >= 0) ::close(map_fd_);
        std::error_code ec;
        if (!dir_.empty()) std::filesystem::remove_all(dir_, ec);
    }
    bool add(const uint8_t* rec) {
        ++n_;
        if (sorter_) return sorter_->add(rec).has_value();
        mem_.insert(mem_.end(), rec, rec + kSlotRec);
        if (n_ > kInMemory) {
            static std::atomic<unsigned> seq{0};
            dir_ = tmp_ / ("slots_" + std::to_string(seq++));
            std::error_code ec;
            std::filesystem::create_directories(dir_, ec);
            sorter_ = std::make_unique<ExternalSorter>(dir_, kSlotRec, 32, 1ull << 30);
            for (size_t i = 0; i < n_; ++i) {
                if (!sorter_->add(mem_.data() + i * kSlotRec)) return false;
            }
            mem_.clear();
            mem_.shrink_to_fit();
        }
        return true;
    }
    bool finish() {
        if (sorter_) {
            const auto merged = dir_ / "merged.bin";
            std::FILE* f = std::fopen(merged.c_str(), "wb");
            if (f == nullptr) return false;
            bool bad = false;
            auto m = sorter_->merge([&](const uint8_t* r) {
                if (!bad && std::fwrite(r, 1, kSlotRec, f) != kSlotRec) bad = true;
            });
            if (std::fclose(f) != 0) bad = true;
            sorter_.reset();
            if (!m || bad) return false;
            reader_ = std::make_unique<RecordReader>(merged, kSlotRec);
            map_fd_ = ::open(merged.c_str(), O_RDONLY);
            if (map_fd_ < 0) return false;
            map_len_ = n_ * kSlotRec;
            void* mm = ::mmap(nullptr, map_len_, PROT_READ, MAP_SHARED, map_fd_, 0);
            if (mm == MAP_FAILED) return false;
            map_ = static_cast<uint8_t*>(mm);
            taken_.assign((n_ + 7) / 8, 0);
            claimed_.assign((n_ + 7) / 8, 0);
            return reader_->ok();
        }
        std::vector<uint32_t> idx(n_);
        for (size_t i = 0; i < n_; ++i) idx[i] = static_cast<uint32_t>(i);
        const uint8_t* base = mem_.data();
        std::sort(idx.begin(), idx.end(), [base](uint32_t x, uint32_t y) {
            return std::memcmp(base + size_t{x} * kSlotRec, base + size_t{y} * kSlotRec, 32) < 0;
        });
        sorted_.resize(mem_.size());
        for (size_t i = 0; i < n_; ++i) {
            std::memcpy(sorted_.data() + i * kSlotRec, base + size_t{idx[i]} * kSlotRec, kSlotRec);
        }
        mem_.clear();
        mem_.shrink_to_fit();
        taken_.assign((n_ + 7) / 8, 0);
        claimed_.assign((n_ + 7) / 8, 0);
        return true;
    }
    //! Binary search by keccak(slot); the record, or nullptr. Random access
    //! over the in-memory array or the mapped merged file; a hit marks the
    //! slot as claimed so the unclaimed ones can be counted at the end.
    const uint8_t* find(const uint8_t* key32) {
        const uint8_t* base = reader_ ? map_ : sorted_.data();
        if (base == nullptr) return nullptr;
        size_t lo = 0, hi = n_;
        while (lo < hi) {
            const size_t mid = (lo + hi) / 2;
            const int c = std::memcmp(base + mid * kSlotRec, key32, 32);
            if (c == 0) {
                taken_[mid >> 3] |= static_cast<uint8_t>(1u << (mid & 7));
                return base + mid * kSlotRec;
            }
            if (c < 0) lo = mid + 1; else hi = mid;
        }
        return nullptr;
    }
    //! A mismatching row claimed this slot: if no row pairs it cleanly, the
    //! disagreement is an orphan (damage candidate), else a stale duplicate.
    void claim(const uint8_t* rec) noexcept {
        const uint8_t* base = reader_ ? map_ : sorted_.data();
        const size_t i = static_cast<size_t>(rec - base) / kSlotRec;
        claimed_[i >> 3] |= static_cast<uint8_t>(1u << (i & 7));
        taken_[i >> 3] &= static_cast<uint8_t>(~(1u << (i & 7)));  // find() marked it; undo
    }
    //! (unpaired slots, orphan disagreements): slots no row paired cleanly,
    //! split by whether a mismatching row claimed them.
    std::pair<size_t, size_t> unmatched() const noexcept {
        size_t u = 0, o = 0;
        for (size_t i = 0; i < n_; ++i) {
            if (((taken_[i >> 3] >> (i & 7)) & 1) != 0) continue;
            if (((claimed_[i >> 3] >> (i & 7)) & 1) != 0) ++o; else ++u;
        }
        return {u, o};
    }
    size_t size() const noexcept { return n_; }

  private:
    std::filesystem::path tmp_, dir_;
    std::vector<uint8_t> mem_, sorted_, taken_, claimed_;
    size_t n_{0};
    std::unique_ptr<ExternalSorter> sorter_;
    std::unique_ptr<RecordReader> reader_;
    uint8_t* map_{nullptr};
    size_t map_len_{0};
    int map_fd_{-1};
};

struct ConvertOpts {
    bool storage_stubs{false};
    std::filesystem::path tmp;
    size_t commit_bytes{1u << 30};
    unsigned warm_threads{16}, warm_window{64};
    uint64_t limit{0};  //!< stop after this many source rows (testing)
    std::string from_owner;  //!< hex of the 32-byte owner to start at (testing)
    //! Build an extent region for the account trie below depth extent_k
    //! (extent_store.hpp) instead of writing those rows into nodes_p.
    std::filesystem::path extent_dir;
    uint8_t extent_k{0};
    double extent_fill{0.85};
};

struct ConvertStats {
    unsigned long long rows{0}, acct_rows{0}, stor_rows{0}, owners{0}, owners_with_addr{0},
        owners_no_account{0}, stor_leaves{0}, stubbed{0}, already_stub{0}, leaf_no_slot{0},
        slot_no_leaf{0}, repaired{0}, flat_disagrees{0}, misordered{0}, bytes_in{0}, bytes_out{0},
        slots_loaded{0}, big_owners{0}, extent_rows{0}, extent_bytes{0}, orphans{0};
    uint64_t next_id{1};
};

int put_append_or_refile(MDBX_txn* dt, MDBX_dbi dbi, const uint8_t* k, size_t kl, const uint8_t* v,
                         size_t vl, const char* table, unsigned long long row, unsigned long long& misordered) {
    MDBX_val kk{const_cast<uint8_t*>(k), kl}, vv{const_cast<uint8_t*>(v), vl};
    int prc = mdbx_put(dt, dbi, &kk, &vv, MDBX_APPEND);
    if (prc == MDBX_EKEYMISMATCH) {
        std::string hex;
        for (size_t i = 0; i < kl; ++i) {
            static const char* d = "0123456789abcdef";
            hex.push_back(d[k[i] >> 4]);
            hex.push_back(d[k[i] & 15]);
        }
        std::printf("  %s: row %llu key out of order in the source, filed by value: %s\n", table, row,
                    hex.c_str());
        std::fflush(stdout);
        ++misordered;
        kk = MDBX_val{const_cast<uint8_t*>(k), kl};
        vv = MDBX_val{const_cast<uint8_t*>(v), vl};
        prc = mdbx_put(dt, dbi, &kk, &vv, MDBX_UPSERT);
    }
    return prc;
}

//! Sort the source's accounts by keccak(address), carrying the address.
int sort_owners(MDBX_env* se, MDBX_txn* st, const std::filesystem::path& out, const std::filesystem::path& tmp) {
    (void)se;
    MDBX_dbi adbi = 0;
    int rc = mdbx_dbi_open(st, "accounts", MDBX_DB_ACCEDE, &adbi);
    if (rc != MDBX_SUCCESS) return die("src dbi accounts", rc);
    MDBX_cursor* c = nullptr;
    rc = mdbx_cursor_open(st, adbi, &c);
    if (rc != MDBX_SUCCESS) return die("src cursor accounts", rc);
    const auto t0 = std::chrono::steady_clock::now();
    std::error_code ec;
    std::filesystem::create_directories(tmp / "owners_sort", ec);
    ExternalSorter sorter{tmp / "owners_sort", 52, 32, 1ull << 30};
    unsigned long long n = 0;
    MDBX_val k{}, v{};
    uint8_t rec[52];
    for (rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST); rc == MDBX_SUCCESS; rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
        if (k.iov_len != 20) continue;
        const auto h = keccak_of(ByteView{static_cast<const uint8_t*>(k.iov_base), 20});
        std::memcpy(rec, h.bytes, 32);
        std::memcpy(rec + 32, k.iov_base, 20);
        if (!sorter.add(rec)) return die("owners sort add", MDBX_PROBLEM);
        if ((++n % 50'000'000) == 0) {
            std::printf("  owners: hashed %llu accounts, %.0fs\n", n, secs(t0));
            std::fflush(stdout);
        }
    }
    mdbx_cursor_close(c);
    if (rc != MDBX_NOTFOUND) return die("walk accounts", rc);
    std::FILE* f = std::fopen(out.c_str(), "wb");
    if (f == nullptr) return die("owners file", MDBX_PROBLEM);
    bool bad = false;
    auto m = sorter.merge([&](const uint8_t* r) {
        if (!bad && std::fwrite(r, 1, 52, f) != 52) bad = true;
    });
    if (std::fclose(f) != 0) bad = true;
    if (!m || bad) return die("owners sort merge", MDBX_PROBLEM);
    std::printf("owners: %llu accounts hashed and sorted, %zu runs, %.0fs\n", n, sorter.runs(), secs(t0));
    std::fflush(stdout);
    std::filesystem::remove_all(tmp / "owners_sort", ec);
    return 0;
}

int convert_nodes_p(MDBX_env* se, MDBX_txn* st, MDBX_env* de, const ConvertOpts& o, ConvertStats& cs) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto owners_path = o.tmp / "owners_sorted.bin";
    if (int r = sort_owners(se, st, owners_path, o.tmp); r != 0) return r;
    RecordReader acct{owners_path, 52};
    if (!acct.ok()) return die("owners file", MDBX_PROBLEM);

    MDBX_dbi sdbi = 0, stor_dbi = 0;
    int rc = mdbx_dbi_open(st, "nodes_p", MDBX_DB_ACCEDE, &sdbi);
    if (rc != MDBX_SUCCESS) return die("src dbi nodes_p", rc);
    rc = mdbx_dbi_open(st, "storage", MDBX_DB_ACCEDE, &stor_dbi);
    if (rc != MDBX_SUCCESS) return die("src dbi storage", rc);
    MDBX_cursor* c = nullptr;
    rc = mdbx_cursor_open(st, sdbi, &c);
    if (rc != MDBX_SUCCESS) return die("src cursor nodes_p", rc);
    MDBX_cursor* sc = nullptr;
    rc = mdbx_cursor_open(st, stor_dbi, &sc);
    if (rc != MDBX_SUCCESS) return die("src cursor storage", rc);

    MDBX_txn* dt = nullptr;
    rc = mdbx_txn_begin(de, nullptr, MDBX_TXN_READWRITE, &dt);
    if (rc != MDBX_SUCCESS) return die("dst txn", rc);
    MDBX_dbi ddbi = 0, own_dbi = 0, rev_dbi = 0;
    rc = mdbx_dbi_open(dt, "nodes_p", static_cast<MDBX_db_flags_t>(MDBX_DB_DEFAULTS | MDBX_CREATE), &ddbi);
    if (rc == MDBX_SUCCESS) rc = mdbx_dbi_open(dt, "owners", static_cast<MDBX_db_flags_t>(MDBX_DB_DEFAULTS | MDBX_CREATE), &own_dbi);
    if (rc == MDBX_SUCCESS) rc = mdbx_dbi_open(dt, "owners_rev", static_cast<MDBX_db_flags_t>(MDBX_DB_DEFAULTS | MDBX_CREATE), &rev_dbi);
    if (rc != MDBX_SUCCESS) return die("dst dbi", rc);

    std::unique_ptr<ExtentRegion> region;
    std::unique_ptr<ExtentRegion::Builder> builder;
    if (o.extent_k != 0) {
        ExtentRegion::Options eo{};
        eo.prefix_nibbles = o.extent_k;
        eo.build_fill = o.extent_fill;
        auto reg = ExtentRegion::open(o.extent_dir, "account", eo);
        if (!reg) return die("extent region open", MDBX_PROBLEM);
        region = std::move(*reg);
        if (region->stats().extents != 0) return die("extent region is not empty", MDBX_PROBLEM);
        builder = std::make_unique<ExtentRegion::Builder>(*region);
    }

    MDBX_stat stt{};
    mdbx_dbi_stat(st, sdbi, &stt, sizeof stt);
    std::unique_ptr<RangeWarmers> warm;
    if (o.warm_threads > 1 && stt.ms_entries > 1000000 && prefixes_spread(c)) {
        warm = std::make_unique<RangeWarmers>(se, "nodes_p", o.warm_threads, o.warm_window);
    }
    unsigned cur_prefix = 0;

    evmc::bytes32 cur_owner{};
    bool have_owner = false;
    uint64_t cur_id = kAccountTrieId;
    bool cur_has_addr = false;
    evmc::address cur_addr{};
    std::unique_ptr<SlotSet> slots;
    unsigned long long since_commit = 0, reported = 0;
    uint8_t synth[kLeafRlpMax];
    uint8_t kout[kNodeKeyMax];
    Bytes vout;

    auto commit_dst = [&]() -> int {
        int prc = mdbx_txn_commit(dt);
        if (prc != MDBX_SUCCESS) return prc;
        prc = mdbx_txn_begin(de, nullptr, MDBX_TXN_READWRITE, &dt);
        since_commit = 0;
        return prc;
    };

    MDBX_val k{}, v{};
    uint8_t from_key[33]{};
    MDBX_cursor_op first_op = MDBX_FIRST;
    if (!o.from_owner.empty()) {
        if (o.from_owner.size() != 64) return die("--from-owner wants 64 hex digits", MDBX_PROBLEM);
        for (size_t i = 0; i < 32; ++i) from_key[i] = static_cast<uint8_t>(std::stoul(o.from_owner.substr(2 * i, 2), nullptr, 16));
        k = MDBX_val{from_key, 33};  // owner ‖ len 0: the owner's root row or the first row after
        first_op = MDBX_SET_RANGE;
    }
    for (rc = mdbx_cursor_get(c, &k, &v, first_op); rc == MDBX_SUCCESS; rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
        if (o.limit != 0 && cs.rows >= o.limit) break;
        const auto* kb = static_cast<const uint8_t*>(k.iov_base);
        const auto* vb = static_cast<const uint8_t*>(v.iov_base);
        if (k.iov_len < 33 || v.iov_len < 32) {
            std::fprintf(stderr, "nodes_p row %llu is not a schema-2 row (key %zu B, value %zu B)\n", cs.rows,
                         k.iov_len, v.iov_len);
            return 1;
        }
        if (warm) {
            const unsigned p = (static_cast<unsigned>(kb[0]) << 8) | kb[1];
            if (p != cur_prefix) {
                cur_prefix = p;
                warm->advance(p);
            }
        }
        ++cs.rows;
        cs.bytes_in += k.iov_len + v.iov_len;

        // ---- owner change: id, index rows, and this owner's slots ------------
        if (!have_owner || std::memcmp(kb, cur_owner.bytes, 32) != 0) {
            std::memcpy(cur_owner.bytes, kb, 32);
            have_owner = true;
            if (slots) {
                const auto [unpaired, orphan] = slots->unmatched();
                cs.slot_no_leaf += unpaired;
                cs.orphans += orphan;
            }
            slots.reset();
            cur_has_addr = false;
            if (evmc::is_zero(cur_owner)) {
                cur_id = kAccountTrieId;
            } else {
                cur_id = cs.next_id++;
                ++cs.owners;
                const uint8_t* rec = acct.peek();
                while (rec != nullptr && std::memcmp(rec, cur_owner.bytes, 32) < 0) {
                    acct.advance();
                    rec = acct.peek();
                }
                if (rec != nullptr && std::memcmp(rec, cur_owner.bytes, 32) == 0) {
                    cur_has_addr = true;
                    std::memcpy(cur_addr.bytes, rec + 32, 20);
                    ++cs.owners_with_addr;
                } else {
                    ++cs.owners_no_account;
                }
                uint8_t fwd[kOwnerIdLen + 20], rk[kOwnerIdLen], rv[52];
                put_owner_id(cur_id, fwd);
                put_owner_id(cur_id, rk);
                std::memcpy(rv, cur_owner.bytes, 32);
                size_t fl = kOwnerIdLen, rl = 32;
                if (cur_has_addr) {
                    std::memcpy(fwd + kOwnerIdLen, cur_addr.bytes, 20);
                    std::memcpy(rv + 32, cur_addr.bytes, 20);
                    fl += 20;
                    rl += 20;
                }
                int prc = put_append_or_refile(dt, own_dbi, cur_owner.bytes, 32, fwd, fl, "owners", cs.rows, cs.misordered);
                if (prc != MDBX_SUCCESS) return die("put owners", prc);
                prc = put_append_or_refile(dt, rev_dbi, rk, kOwnerIdLen, rv, rl, "owners_rev", cs.rows, cs.misordered);
                if (prc != MDBX_SUCCESS) return die("put owners_rev", prc);
                since_commit += 32 + fl + kOwnerIdLen + rl;

                if (o.storage_stubs && cur_has_addr) {
                    slots = std::make_unique<SlotSet>(o.tmp);
                    MDBX_val ak{cur_addr.bytes, 20}, av{};
                    int src = mdbx_cursor_get(sc, &ak, &av, MDBX_SET_KEY);
                    while (src == MDBX_SUCCESS) {
                        const auto* d = static_cast<const uint8_t*>(av.iov_base);
                        if (av.iov_len >= 32 && av.iov_len <= 64) {
                            uint8_t rec2[kSlotRec];
                            const auto hk = keccak_of(ByteView{d, 32});
                            std::memcpy(rec2, hk.bytes, 32);
                            std::memcpy(rec2 + 32, d, 32);
                            const size_t vl = av.iov_len - 32;
                            rec2[64] = static_cast<uint8_t>(vl);
                            std::memset(rec2 + 65, 0, 32);
                            std::memcpy(rec2 + 65 + (32 - vl), d + 32, vl);
                            if (!slots->add(rec2)) return die("slot set", MDBX_PROBLEM);
                            ++cs.slots_loaded;
                        }
                        src = mdbx_cursor_get(sc, &ak, &av, MDBX_NEXT_DUP);
                    }
                    if (!slots->finish()) return die("slot set finish", MDBX_PROBLEM);
                    if (slots->size() > SlotSet::kInMemory) ++cs.big_owners;
                }
            }
        }
        if (cur_id == kAccountTrieId) ++cs.acct_rows; else ++cs.stor_rows;

        // ---- the row ----------------------------------------------------------
        const size_t len = kb[k.iov_len - 1];
        const size_t packed = k.iov_len - 33;
        if (len > 64 || (len + 1) / 2 != packed) {
            std::fprintf(stderr, "nodes_p row %llu has a malformed path (len %zu, packed %zu)\n", cs.rows, len, packed);
            return 1;
        }
        const ByteView payload{vb + 32, v.iov_len - 32};
        vout.clear();
        vout.append(vb, vb + kRowHash);
        bool stub_written = false;
        if (cur_id != kAccountTrieId && is_stub_payload(payload)) ++cs.already_stub;
        if (slots && !is_stub_payload(payload)) {
            LeafView leaf{};
            evmc::bytes32 key{};
            uint8_t nibs[64];
            for (size_t i = 0; i < len; ++i) {
                const uint8_t b = kb[32 + i / 2];
                nibs[i] = (i & 1) ? (b & 0x0F) : (b >> 4);
            }
            if (parse_leaf(payload, leaf) && leaf_full_key({nibs, len}, leaf, key)) {
                ++cs.stor_leaves;
                // A lookup per leaf, not a merge: a stale shallow row sorts in
                // path order before deeper live leaves while its full key
                // sorts after them, and a merge pointer advanced past it would
                // skip those leaves' slots (impl/18 §18.5, the audit).
                const uint8_t* rec = slots->find(key.bytes);
                if (rec != nullptr) {
                    evmc::bytes32 value{};
                    std::memcpy(value.bytes, rec + 65, 32);
                    const size_t n = synth_storage_leaf(key, len, value, synth);
                    const bool same = n == payload.size() && std::memcmp(synth, payload.data(), n) == 0;
                    evmc::bytes32 h{};
                    std::memcpy(h.bytes, vb, 32);
                    bool take = same;
                    if (!same) {
                        const bool stored_ok = keccak_of(payload) == h;
                        const bool rebuilt_ok = keccak_of(ByteView{synth, n}) == h;
                        if (rebuilt_ok && !stored_ok) {
                            ++cs.repaired;
                            take = true;
                        } else {
                            // A row for a key whose slot rebuilds to something
                            // else: a stale row (its live leaf is elsewhere in
                            // this trie and pairs on its own) or damage. Left
                            // in full either way; told apart at the owner's end.
                            ++cs.flat_disagrees;
                            slots->claim(rec);
                        }
                    }
                    if (take) {
                        vout.push_back(kStubStorage);
                        vout.append(rec + 32, rec + 64);
                        stub_written = true;
                        ++cs.stubbed;
                    }
                } else {
                    ++cs.leaf_no_slot;
                }
            }
        }
        if (!stub_written) vout.append(payload.begin(), payload.end());

        if (builder && cur_id == kAccountTrieId && len >= o.extent_k) {
            uint8_t nibs[64];
            for (size_t i = 0; i < len; ++i) {
                const uint8_t b = kb[32 + i / 2];
                nibs[i] = (i & 1) ? (b & 0x0F) : (b >> 4);
            }
            if (auto x = builder->add({nibs, len}, ByteView{vout}); !x) {
                std::fprintf(stderr, "extent builder: %s at row %llu\n", to_string(x.error()), cs.rows);
                return 1;
            }
            ++cs.extent_rows;
            cs.extent_bytes += vout.size();
            cs.bytes_out += vout.size();
            continue;
        }

        put_owner_id(cur_id, kout);
        std::memcpy(kout + kOwnerIdLen, kb + 32, packed + 1);
        const size_t kl = kOwnerIdLen + packed + 1;
        int prc = put_append_or_refile(dt, ddbi, kout, kl, vout.data(), vout.size(), "nodes_p", cs.rows, cs.misordered);
        if (prc != MDBX_SUCCESS) return die("put nodes_p", prc);
        cs.bytes_out += kl + vout.size();
        since_commit += kl + vout.size();
        if (since_commit >= o.commit_bytes) {
            if (int cr = commit_dst(); cr != MDBX_SUCCESS) return die("dst commit", cr);
        }
        if (cs.rows - reported >= 20'000'000) {
            reported = cs.rows;
            std::printf("  nodes_p: %llu rows (%llu owners, %llu stubbed, %llu slots), %.1f -> %.1f GB, %.0fs\n",
                        cs.rows, cs.owners, cs.stubbed, cs.slots_loaded, static_cast<double>(cs.bytes_in) / 1e9,
                        static_cast<double>(cs.bytes_out) / 1e9, secs(t0));
            std::fflush(stdout);
        }
    }
    if (rc != MDBX_NOTFOUND && rc != MDBX_SUCCESS) return die("walk nodes_p", rc);
    if (slots) {
        const auto [unpaired, orphan] = slots->unmatched();
        cs.slot_no_leaf += unpaired;
        cs.orphans += orphan;
    }
    if (warm && rc == MDBX_SUCCESS) warm->stop();  // stopped at --limit: do not read the rest
    if (builder) {
        if (auto x = builder->finish(); !x) return die("extent builder finish", MDBX_PROBLEM);
        const auto es = region->stats();
        std::printf("extent region: %llu rows, %llu record bytes, %llu extents, %llu B file, %.0fs\n",
                    cs.extent_rows, static_cast<unsigned long long>(es.record_bytes),
                    static_cast<unsigned long long>(es.extents), static_cast<unsigned long long>(es.file_bytes), secs(t0));
        builder.reset();
        region.reset();
    }
    if (warm) warm->finish();
    mdbx_cursor_close(sc);
    mdbx_cursor_close(c);
    rc = mdbx_txn_commit(dt);
    if (rc != MDBX_SUCCESS) return die("dst commit", rc);
    std::printf("table nodes_p: %llu rows -> schema 3 (%llu account-trie, %llu storage-trie), %.1f -> %.1f GB, %.0fs\n"
                "  owners %llu (%llu with an address, %llu without an account), next id %llu\n"
                "  storage leaves seen %llu: stubbed %llu (repaired %llu), already stubs %llu, no slot %llu, "
                "disagreeing rows %llu of which orphans (slot paired by no row) %llu; slots without a leaf %llu; "
                "slots loaded %llu (%llu owners external-sorted)\n"
                "  keys refiled %llu\n",
                cs.rows, cs.acct_rows, cs.stor_rows, static_cast<double>(cs.bytes_in) / 1e9,
                static_cast<double>(cs.bytes_out) / 1e9, secs(t0), cs.owners, cs.owners_with_addr,
                cs.owners_no_account, static_cast<unsigned long long>(cs.next_id), cs.stor_leaves, cs.stubbed,
                cs.repaired, cs.already_stub, cs.leaf_no_slot, cs.flat_disagrees, cs.orphans, cs.slot_no_leaf,
                cs.slots_loaded, cs.big_owners, cs.misordered);
    std::fflush(stdout);
    std::error_code ec;
    std::filesystem::remove(owners_path, ec);
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string src, dst;
    size_t commit_mb = 1024;
    unsigned warm_threads = 16, warm_window = 64;
    std::string only;  // copy just this table (testing)
    unsigned to_schema = 0;
    ConvertOpts conv{};
    size_t page_size = 4096;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 >= argc) { std::fprintf(stderr, "%s needs a value\n", a.c_str()); std::exit(2); }
            return argv[++i];
        };
        if (a == "--src") src = next();
        else if (a == "--dst") dst = next();
        else if (a == "--commit-mb") commit_mb = std::stoull(next());
        else if (a == "--warm-threads") warm_threads = static_cast<unsigned>(std::stoul(next()));
        else if (a == "--warm-window") warm_window = static_cast<unsigned>(std::stoul(next()));
        else if (a == "--only") only = next();
        else if (a == "--to-schema") to_schema = static_cast<unsigned>(std::stoul(next()));
        else if (a == "--storage-stubs") conv.storage_stubs = true;
        else if (a == "--page-size") page_size = std::stoull(next());
        else if (a == "--tmp") conv.tmp = next();
        else if (a == "--limit") conv.limit = std::stoull(next());
        else if (a == "--from-owner") conv.from_owner = next();
        else if (a == "--extent-dir") conv.extent_dir = next();
        else if (a == "--extent-k") conv.extent_k = static_cast<uint8_t>(std::stoul(next()));
        else if (a == "--extent-fill") conv.extent_fill = std::stod(next());
        else {
            std::fprintf(stderr, "usage: z6m_dbcopy --src <path> --dst <path> [--commit-mb <n>]\n"
                                 "       [--to-schema 3 [--storage-stubs] [--page-size <bytes>] [--tmp <dir>]\n"
                                 "        [--extent-dir <dir> [--extent-k 5] [--extent-fill 0.85]]]\n");
            return 2;
        }
    }
    if (src.empty() || dst.empty() || (to_schema != 0 && to_schema != 3)) {
        std::fprintf(stderr, "usage: z6m_dbcopy --src <path> --dst <path> [--commit-mb <n>]\n"
                             "       [--to-schema 3 [--storage-stubs] [--page-size <bytes>] [--tmp <dir>]]\n");
        return 2;
    }
    if (conv.tmp.empty()) conv.tmp = std::filesystem::path{dst}.parent_path() / "convert-tmp";
    if (!conv.extent_dir.empty() && conv.extent_k == 0) conv.extent_k = 5;
    if (conv.extent_dir.empty()) conv.extent_k = 0;
    conv.commit_bytes = commit_mb << 20;
    conv.warm_threads = warm_threads;
    conv.warm_window = warm_window;

    MDBX_env* se = nullptr;
    MDBX_env* de = nullptr;
    int rc = mdbx_env_create(&se);
    if (rc != MDBX_SUCCESS) return die("src env_create", rc);
    mdbx_env_set_option(se, MDBX_opt_max_db, 32);
    rc = mdbx_env_open(se, src.c_str(), static_cast<MDBX_env_flags_t>(MDBX_NOSUBDIR | MDBX_RDONLY), 0);
    if (rc != MDBX_SUCCESS) return die("src env_open", rc);

    rc = mdbx_env_create(&de);
    if (rc != MDBX_SUCCESS) return die("dst env_create", rc);
    mdbx_env_set_option(de, MDBX_opt_max_db, 32);
    // Same geometry as HostDb::open: 2 TB of address space, 4 KB pages, lazily backed.
    rc = mdbx_env_set_geometry(de, -1, -1, static_cast<intptr_t>(2ull << 40), -1, -1,
                               static_cast<intptr_t>(page_size));
    if (rc != MDBX_SUCCESS) return die("dst geometry", rc);
    // Big write transactions: hold the dirty pages rather than spill them one at a time.
    mdbx_env_set_option(de, MDBX_opt_txn_dp_limit, 2u << 20);
    rc = mdbx_env_open(de, dst.c_str(),
                       static_cast<MDBX_env_flags_t>(MDBX_NOSUBDIR | MDBX_SAFE_NOSYNC | MDBX_LIFORECLAIM), 0664);
    if (rc != MDBX_SUCCESS) return die("dst env_open", rc);

    MDBX_txn* st = nullptr;
    rc = mdbx_txn_begin(se, nullptr, MDBX_TXN_RDONLY, &st);
    if (rc != MDBX_SUCCESS) return die("src txn", rc);

    // The main table's keys are the names of the named tables.
    MDBX_dbi main_dbi = 0;
    rc = mdbx_dbi_open(st, nullptr, MDBX_DB_DEFAULTS, &main_dbi);
    if (rc != MDBX_SUCCESS) return die("src main dbi", rc);
    std::vector<std::string> names;
    {
        MDBX_cursor* c = nullptr;
        rc = mdbx_cursor_open(st, main_dbi, &c);
        if (rc != MDBX_SUCCESS) return die("src main cursor", rc);
        MDBX_val k{}, v{};
        for (rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST); rc == MDBX_SUCCESS;
             rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
            names.emplace_back(static_cast<const char*>(k.iov_base), k.iov_len);
        }
        mdbx_cursor_close(c);
    }
    std::printf("tables: %zu\n", names.size());

    const size_t commit_bytes = commit_mb << 20;
    const auto t_all = std::chrono::steady_clock::now();
    unsigned long long total_rows = 0, total_bytes = 0;
    ConvertStats cs{};
    for (const auto& name : names) {
        if (!only.empty() && ("," + only + ",").find("," + name + ",") == std::string::npos) continue;
        if (to_schema == 3) {
            // Dropped: history of the old format, the dormant hash-keyed table
            // and the old owner index, which the conversion rebuilds.
            if (name == "undo" || name == "witness" || name == "nodes" || name == "gc" ||
                name == "owners" || name == "owners_rev") {
                // Created empty with the source's flags, so every store has
                // the full table set and a read-only open finds them.
                MDBX_dbi sdbi0 = 0;
                unsigned flags0 = 0, state0 = 0;
                if (mdbx_dbi_open(st, name.c_str(), MDBX_DB_ACCEDE, &sdbi0) == MDBX_SUCCESS) {
                    mdbx_dbi_flags_ex(st, sdbi0, &flags0, &state0);
                }
                MDBX_txn* dt0 = nullptr;
                rc = mdbx_txn_begin(de, nullptr, MDBX_TXN_READWRITE, &dt0);
                if (rc != MDBX_SUCCESS) return die("dst txn", rc);
                MDBX_dbi ddbi0 = 0;
                rc = mdbx_dbi_open(dt0, name.c_str(), static_cast<MDBX_db_flags_t>(flags0 | MDBX_CREATE), &ddbi0);
                if (rc != MDBX_SUCCESS) return die(("dst dbi " + name).c_str(), rc);
                rc = mdbx_txn_commit(dt0);
                if (rc != MDBX_SUCCESS) return die("dst commit", rc);
                std::printf("table %s: created empty (schema 3)\n", name.c_str());
                continue;
            }
            if (name == "nodes_p") {
                std::error_code ec;
                std::filesystem::create_directories(conv.tmp, ec);
                if (int r = convert_nodes_p(se, st, de, conv, cs); r != 0) return r;
                total_rows += cs.rows;
                total_bytes += cs.bytes_out;
                continue;
            }
        }
        MDBX_dbi sdbi = 0;
        rc = mdbx_dbi_open(st, name.c_str(), MDBX_DB_ACCEDE, &sdbi);
        if (rc != MDBX_SUCCESS) return die(("src dbi " + name).c_str(), rc);
        unsigned flags = 0, state = 0;
        rc = mdbx_dbi_flags_ex(st, sdbi, &flags, &state);
        if (rc != MDBX_SUCCESS) return die(("src dbi flags " + name).c_str(), rc);
        const bool dup = (flags & MDBX_DUPSORT) != 0;

        MDBX_txn* dt = nullptr;
        rc = mdbx_txn_begin(de, nullptr, MDBX_TXN_READWRITE, &dt);
        if (rc != MDBX_SUCCESS) return die("dst txn", rc);
        MDBX_dbi ddbi = 0;
        rc = mdbx_dbi_open(dt, name.c_str(), static_cast<MDBX_db_flags_t>(flags | MDBX_CREATE), &ddbi);
        if (rc != MDBX_SUCCESS) return die(("dst dbi " + name).c_str(), rc);

        MDBX_cursor* c = nullptr;
        rc = mdbx_cursor_open(st, sdbi, &c);
        if (rc != MDBX_SUCCESS) return die(("src cursor " + name).c_str(), rc);
        const auto t0 = std::chrono::steady_clock::now();
        MDBX_stat stt{};
        mdbx_dbi_stat(st, sdbi, &stt, sizeof stt);
        std::unique_ptr<RangeWarmers> warm;
        if (warm_threads > 1 && stt.ms_entries > 1000000 && prefixes_spread(c)) {
            warm = std::make_unique<RangeWarmers>(se, name, warm_threads, warm_window);
        }
        unsigned cur_prefix = 0;
        unsigned long long rows = 0, bytes = 0, since_commit = 0, misordered = 0;
        MDBX_val k{}, v{};
        // APPEND for plain tables only. MDBX_APPENDDUP on a large dupsort table
        // produced a leaf page with keys out of order (mdbx_chk on the hoodi
        // copy: "corrupted leaf-page, node[23] key wrong order", mod-txnid of
        // the copy's own commit) with libmdbx 0.12.9; plain upserts in sorted
        // order are nearly as fast and go through the checked insert path.
        const MDBX_put_flags_t pf = static_cast<MDBX_put_flags_t>(dup ? MDBX_UPSERT : MDBX_APPEND);
        for (rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST); rc == MDBX_SUCCESS;
             rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
            if (warm && k.iov_len >= 2) {
                const auto* kb = static_cast<const uint8_t*>(k.iov_base);
                const unsigned p = (static_cast<unsigned>(kb[0]) << 8) | kb[1];
                if (p != cur_prefix) {
                    cur_prefix = p;
                    warm->advance(p);
                }
            }
            MDBX_val kk = k, vv = v;
            int prc = mdbx_put(dt, ddbi, &kk, &vv, pf);
            if (prc == MDBX_EKEYMISMATCH && pf == MDBX_APPEND) {
                // The source delivered a key not greater than its predecessor:
                // a key out of order inside the source's own page (the
                // checkpoint-20261019 bit flips, impl/18 §18.3). A plain put
                // files the row where its bytes say it belongs; the copy then
                // has consistent page order, which the source did not. The
                // true position the flipped key displaced is still missing.
                std::string hex;
                for (size_t i = 0; i < k.iov_len; ++i) {
                    static const char* d = "0123456789abcdef";
                    const auto b = static_cast<const uint8_t*>(k.iov_base)[i];
                    hex.push_back(d[b >> 4]);
                    hex.push_back(d[b & 15]);
                }
                std::printf("  %s: row %llu key out of order in the source, filed by value: %s\n", name.c_str(),
                            rows, hex.c_str());
                std::fflush(stdout);
                ++misordered;
                kk = k; vv = v;
                prc = mdbx_put(dt, ddbi, &kk, &vv, MDBX_UPSERT);
            }
            if (prc != MDBX_SUCCESS) return die(("put " + name).c_str(), prc);
            ++rows;
            bytes += k.iov_len + v.iov_len;
            since_commit += k.iov_len + v.iov_len;
            if (since_commit >= commit_bytes) {
                prc = mdbx_txn_commit(dt);
                if (prc != MDBX_SUCCESS) return die("dst commit", prc);
                prc = mdbx_txn_begin(de, nullptr, MDBX_TXN_READWRITE, &dt);
                if (prc != MDBX_SUCCESS) return die("dst txn", prc);
                since_commit = 0;
                std::printf("  %s: %llu rows, %.1f GB, %.0fs\n", name.c_str(), rows,
                            static_cast<double>(bytes) / 1e9, secs(t0));
                std::fflush(stdout);
            }
        }
        if (rc != MDBX_NOTFOUND) return die(("walk " + name).c_str(), rc);
        if (warm) warm->finish();
        mdbx_cursor_close(c);
        rc = mdbx_txn_commit(dt);
        if (rc != MDBX_SUCCESS) return die("dst commit", rc);
        std::printf("table %s: %llu rows, %.1f GB, %.0fs%s%s\n", name.c_str(), rows,
                    static_cast<double>(bytes) / 1e9, secs(t0), dup ? " (dupsort)" : "",
                    misordered ? (" (" + std::to_string(misordered) + " keys refiled)").c_str() : "");
        std::fflush(stdout);
        total_rows += rows;
        total_bytes += bytes;
    }
    mdbx_txn_abort(st);
    if (to_schema == 3) {
        // Stamp the schema and the owner counter last, when every row is in.
        MDBX_txn* dt = nullptr;
        rc = mdbx_txn_begin(de, nullptr, MDBX_TXN_READWRITE, &dt);
        if (rc != MDBX_SUCCESS) return die("dst meta txn", rc);
        MDBX_dbi mdbi = 0;
        rc = mdbx_dbi_open(dt, "meta", static_cast<MDBX_db_flags_t>(MDBX_DB_DEFAULTS | MDBX_CREATE), &mdbi);
        if (rc != MDBX_SUCCESS) return die("dst meta dbi", rc);
        const uint8_t sv[4]{0, 0, 0, 3};
        uint8_t nid[8];
        for (int i = 0; i < 8; ++i) nid[i] = static_cast<uint8_t>(cs.next_id >> (8 * (7 - i)));
        MDBX_val k1{const_cast<char*>("schema_version"), 14}, v1{const_cast<uint8_t*>(sv), 4};
        MDBX_val k2{const_cast<char*>("next_owner_id"), 13}, v2{nid, 8};
        if (rc = mdbx_put(dt, mdbi, &k1, &v1, MDBX_UPSERT); rc != MDBX_SUCCESS) return die("meta schema", rc);
        if (rc = mdbx_put(dt, mdbi, &k2, &v2, MDBX_UPSERT); rc != MDBX_SUCCESS) return die("meta next_owner_id", rc);
        if (conv.extent_k != 0) {
            const uint8_t ek = conv.extent_k;
            const uint8_t zero8[8]{};
            MDBX_val k3{const_cast<char*>("extent_k"), 8}, v3{const_cast<uint8_t*>(&ek), 1};
            MDBX_val k4{const_cast<char*>("extent_seq"), 10}, v4{const_cast<uint8_t*>(zero8), 8};
            if (rc = mdbx_put(dt, mdbi, &k3, &v3, MDBX_UPSERT); rc != MDBX_SUCCESS) return die("meta extent_k", rc);
            if (rc = mdbx_put(dt, mdbi, &k4, &v4, MDBX_UPSERT); rc != MDBX_SUCCESS) return die("meta extent_seq", rc);
        }
        if (rc = mdbx_txn_commit(dt); rc != MDBX_SUCCESS) return die("dst meta commit", rc);
        std::printf("meta: schema_version 3, next_owner_id %llu\n", static_cast<unsigned long long>(cs.next_id));
    }
    mdbx_env_sync(de);
    mdbx_env_close(de);
    mdbx_env_close(se);
    std::printf("done: %llu rows, %.1f GB in %.0fs\n", total_rows, static_cast<double>(total_bytes) / 1e9,
                secs(t_all));
    return 0;
}
