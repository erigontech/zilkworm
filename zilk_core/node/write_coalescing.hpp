// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Write-coalescing meter: how much of a block's database writes would a node that commits the trie only every K
// blocks still have to do?
//
// z6m commits every block to mdbx, and the path-keyed trie node table is most of what a block dirties. A position
// (owner, path) that block N rewrites is very often one that blocks N-1 .. N-7 rewrote too: the top of the account
// trie is written by every block, and so are the storage tries of the hot contracts. Commit every K blocks and each
// of those is written once per batch instead of once per block. What is left is the positions that no neighbouring
// block touches (the cold tail: the leaf and the few nodes above it of an account or a slot that is written once).
// This meter counts, on the live node and for every block that lands, how big each of the two parts is.
//
//   nodes       distinct trie positions the block wrote (BlockWriteSet::nodes_put; one mdbx row each)
//   new8        ...of those, the positions none of the previous 8 blocks wrote
//   new32       ...none of the previous 32
//   age[a-1]    ...of those, the positions whose previous write was exactly a blocks ago (a = 1..32);
//               nodes - sum(age) = new32, and new8 = nodes - sum(age[0..7])
//   acct, slot  the same for the flat account rows and the storage rows (acct_new8, acct_new32, slot_new8, ...)
//   unlink      BlockWriteSet::nodes_unlink.size(). Not metered: an unlink is the hash of a node that went away, not
//               a position, and HostDb::commit_block acts on it only with the hash-keyed table on (--no-hash-nodes:
//               never)
//   dirty_kb    the bytes of pages mdbx says this block's commit dirtied (every table; mdbx_txn_info, read before
//               the commit); retired_kb the bytes of pages it replaced. The measured baseline the shares scale. It is
//               the dirty list at that moment: pages mdbx spilled to disk early (a transaction past its dirty-page
//               limit, which a mainnet block does not reach) are not in it, and neither are the freelist and meta
//               pages the commit itself then writes (a few hundred KB).
//   hist        how many blocks immediately before this one the meter saw (0..32). new8 over-counts below 8 and
//               new32 below 32: take windows of blocks with hist == 32 (a restart, a reorg, a failed commit or a gap
//               starts it over)
//
// Reading it. Over a window of consecutive blocks, sum(new8)/sum(nodes) is the share of node-row writes that remains
// if every write is merged with a write of the same position in the 8 blocks before it, and 1 minus it is the saving.
// That is the best a K = 8 batch could do, and a batch does worse: it commits at a fixed block, so its i-th block
// (i = 0..K-1) can only merge with the i blocks before it in the batch, not with 8. The writes of an aligned K-batch,
// per block on average, are CoalesceReport::batched_writes(K) / K, from the age histogram; that is the number to
// quote. Rows are not bytes: the positions are scattered over the table, so a row is about a page of its own, and
// a block's dirty pages are close to its positions plus the B-tree pages above them (which a batch also shares); but
// which leaf page a key is on is not something the meter can see (mdbx does not say, and a page moves at every
// copy-on-write), so dirty_kb x the share is the estimate of what a K-batch would dirty, not a count of pages.
//
// How. One table maps a 64-bit hash of a row's key to the number of the last block that wrote it (8 bytes a slot: 40
// bits of the hash and 24 of the block number); a row's age is the distance to that block. That is the information of
// the last 32 blocks' sets of hashes kept in a ring, in about twice the memory (the table is at most half full) and
// with one probe per row instead of a merge against each of the 32 sets (~10 ms for 30 k positions). Entries older
// than the window stay until the table is next rebuilt (they answer "not in the window", like a missing one); the
// rebuild keeps the live ones and grows or shrinks the table to hold them at half full. Memory is bounded by the
// limits below (8 MB for the node table to begin with, 64 at most). The work is one pass over the block's rows:
// about 1 ms for 24 k positions, 2 k accounts and 3 k slots, and a rebuild, every few dozen blocks, ~15 ms.
//
// Where. observe() runs on the commit thread after the block has landed, so it adds nothing to the payload's latency
// and counts only blocks the database holds; the VALID line of the next block carries the report (BlockPipeline::
// execute reads it after joining the commit; "block" in the object says which one it is). That join is also why the
// meter is off the critical path only while a block's commit ends before the next payload arrives (a node at the tip,
// 12 s apart): with blocks back to back (a catch-up) the next execute() waits for the commit thread, and the meter's ms
// is part of that wait (us.parts.commit_wait; prev_commit is not, it is taken before the meter runs). That is why it
// is off unless --coalesce-meter on asks for it. With --sync-commit the commit is the engine thread's, the meter's ~1 ms comes before
// VALID, and the line carries the block's own report.
// A block that does not follow the last (a reorg, a replay) starts the window over; a gap leaves the history as it
// is, with hist at 0. Nothing here can throw into the caller.

#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

//! How many blocks back a position's previous write is looked for.
inline constexpr uint32_t kCoalesceWindow = 32;

namespace coalesce_detail {

__extension__ typedef unsigned __int128 u128;

inline uint64_t load64(const uint8_t* p) noexcept {
    uint64_t w;
    std::memcpy(&w, p, sizeof w);
    return w;
}

//! The 128-bit product of the two, its halves folded together (wyhash's mum): every input bit reaches many output bits
//! in one multiply, which a multiply-and-rotate step does not do -- that one let two structured keys cancel to the
//! same hash, a pair in every 10^5 of the account ids a test could think of.
inline uint64_t mum(uint64_t a, uint64_t b) noexcept {
    const u128 r = static_cast<u128>(a) * b;
    return static_cast<uint64_t>(r) ^ static_cast<uint64_t>(r >> 64);
}

inline constexpr uint64_t kMix1 = 0xA0761D6478BD642FULL;
inline constexpr uint64_t kMix2 = 0xE7037ED1A0B428DBULL;

//! The bytes, sixteen at a time, the last block zero-padded: the length is the caller's to mix in.
inline uint64_t hash_bytes(const uint8_t* p, size_t n, uint64_t h) noexcept {
    for (; n >= 16; p += 16, n -= 16) h = mum(load64(p) ^ kMix1, load64(p + 8) ^ h);
    if (n >= 8) {
        uint64_t tail = 0;
        std::memcpy(&tail, p + 8, n - 8);
        h = mum(load64(p) ^ kMix1, tail ^ h);
    } else if (n != 0) {
        uint64_t tail = 0;
        std::memcpy(&tail, p, n);
        h = mum(tail ^ kMix1, h ^ kMix2);
    }
    return h;
}

//! murmur3's finalizer: every input bit reaches every output bit, so the low bits that index a table and the high
//! bits that identify a key are both good.
inline uint64_t finish(uint64_t h) noexcept {
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33;
    h *= 0xC4CEB9FE1A85EC53ULL;
    h ^= h >> 33;
    return h;
}

}  // namespace coalesce_detail

//! The identity of a trie row, as the row is stored (node_key.hpp: owner, the path, its length): two puts with the
//! same hash are the same mdbx row. The path is taken up to path_len, whatever follows it in the array.
inline uint64_t node_position_hash(const BlockWriteSet::NodePut& n) noexcept {
    using namespace coalesce_detail;
    const size_t len = std::min<size_t>(n.path_len, n.path.size());
    // The length is in the seed: [1] and [1, 0] are different rows, and both pad to the same bytes.
    uint64_t h = hash_bytes(n.owner.bytes, sizeof n.owner.bytes, 0x6A09E667F3BCC908ULL ^ len);
    return finish(hash_bytes(n.path.data(), len, h));
}

inline uint64_t account_row_hash(const evmc::address& a) noexcept {
    using namespace coalesce_detail;
    return finish(hash_bytes(a.bytes, sizeof a.bytes, 0xBB67AE8584CAA73BULL));
}

inline uint64_t storage_row_hash(const evmc::address& a, const evmc::bytes32& slot) noexcept {
    using namespace coalesce_detail;
    const uint64_t h = hash_bytes(a.bytes, sizeof a.bytes, 0x3C6EF372FE94F82BULL);
    return finish(hash_bytes(slot.bytes, sizeof slot.bytes, h));
}

//! A 64-bit key's last block, for the keys of the last kCoalesceWindow blocks.
//!
//! Open addressing, linear probing, one 64-bit slot a key: the high 40 bits of the key's hash (the key's identity here)
//! and the low 24 of the block number it was last touched at, the age being their difference. A slot of 0 is empty. The
//! home slot comes from the same 40 bits, so a rebuild can place an entry without the key.
//!
//! Two keys of the same 40 bits are one: a key that is not in the table is taken for one that is, and given that
//! entry's age, when some entry has its 40 bits. That is entries / 2^40 of such lookups, about 1 in 10^6 for a table of
//! a million entries. At a mainnet block's 15-20 k new positions it is about one position in every hundred blocks
//! counted as old when it was new, which moves any share by about 10^-6. A model that keeps the exact keys finds that
//! difference (the test's model does not meet it: its universe is a few thousand keys).
//!
//! A block calls begin_block() once, with the number of keys it is about to touch, and then touch() for each. Not
//! thread-safe.
class RecencyTable {
  public:
    //! touch()'s answer for a key with no entry or one older than the window.
    static constexpr uint32_t kFar = kCoalesceWindow + 1;

    //! The table starts at 2^min_log2 slots and holds at most 2^max_log2 (a key that does not fit is not recorded:
    //! it will be counted as new, and dropped() says how many were).
    RecencyTable(unsigned min_log2, unsigned max_log2) noexcept
        : min_log2_{std::clamp(min_log2, 4u, 30u)}, max_log2_{std::clamp(std::max(min_log2, max_log2), 4u, 30u)} {}

    //! Room for `incoming` more keys at `block`. Rebuilds when stale entries and the new keys would fill the table to
    //! seven tenths, and in any case every kRebuildEvery blocks: the entries older than the window are dropped, and the
    //! table is sized for what is left and what is coming (at most half full when the limits allow it, and halved
    //! again while under a fifth, so a block of a size nobody planned for does not keep its memory).
    //! Throws std::bad_alloc and then leaves the table as it was.
    void begin_block(uint64_t block, size_t incoming) {
        if (slots_.empty()) install(std::vector<uint64_t>(size_t{1} << min_log2_), 0);
        if ((used_ + incoming) * 10 > slots_.size() * 7 || ++blocks_since_rebuild_ >= kRebuildEvery) {
            rebuild(block, incoming);
        }
    }

    void prefetch(uint64_t h) const noexcept {
#if defined(__GNUC__) || defined(__clang__)
        if (!slots_.empty()) __builtin_prefetch(&slots_[static_cast<size_t>(tag_of(h)) & mask_], 1, 1);
#else
        (void)h;
#endif
    }

    //! Records that `h` was written at `block` and answers how many blocks ago it was last: 1 to kCoalesceWindow, 0 if
    //! it was already written by this very block, kFar if there is no such entry (never, or longer ago).
    //! `block` never goes backwards between calls to begin_block (the meter starts over when it does).
    uint32_t touch(uint64_t h, uint64_t block) noexcept {
        if (slots_.empty()) return kFar;
        const uint64_t tag = tag_of(h);
        const uint32_t stamp = stamp_of(block);
        size_t i = static_cast<size_t>(tag) & mask_;
        for (;;) {
            const uint64_t s = slots_[i];
            if (s == 0) {
                if (used_ >= limit_) {
                    ++dropped_;  // full: never probe a table with no empty slot
                    return kFar;
                }
                slots_[i] = (tag << kStampBits) | stamp;
                ++used_;
                return kFar;
            }
            if ((s >> kStampBits) == tag) {
                slots_[i] = (tag << kStampBits) | stamp;
                const uint32_t age = age_of(s, stamp);
                return age > kCoalesceWindow ? kFar : age;
            }
            i = (i + 1) & mask_;
        }
    }

    //! Forgets every key, keeping the memory.
    void clear() noexcept {
        std::fill(slots_.begin(), slots_.end(), uint64_t{0});
        used_ = 0;
    }

    size_t slots() const noexcept { return slots_.size(); }
    size_t entries() const noexcept { return used_; }  //!< live and stale
    size_t bytes() const noexcept { return slots_.capacity() * sizeof(uint64_t); }
    uint64_t dropped() const noexcept { return dropped_; }  //!< keys not recorded for want of room, ever

  private:
    static constexpr unsigned kStampBits = 24;
    static constexpr uint32_t kRebuildEvery = 128;
    static constexpr uint64_t kStampMask = (uint64_t{1} << kStampBits) - 1;

    static uint64_t tag_of(uint64_t h) noexcept {
        const uint64_t t = h >> kStampBits;
        return t + (t == 0);  // a slot is empty only when it is 0, and a tag of 0 would let one be
    }
    static uint32_t stamp_of(uint64_t block) noexcept { return static_cast<uint32_t>(block & kStampMask); }
    static uint32_t age_of(uint64_t slot, uint32_t stamp) noexcept {
        return (stamp - static_cast<uint32_t>(slot & kStampMask)) & static_cast<uint32_t>(kStampMask);
    }

    void install(std::vector<uint64_t> fresh, size_t used) noexcept {
        slots_ = std::move(fresh);
        mask_ = slots_.size() - 1;
        used_ = used;
        limit_ = slots_.size() - slots_.size() / 8;  // an empty slot always remains
    }

    void rebuild(uint64_t block, size_t incoming) {
        const uint32_t stamp = stamp_of(block);
        size_t live = 0;
        for (const uint64_t s : slots_) live += (s != 0 && age_of(s, stamp) <= kCoalesceWindow);
        const size_t lo = size_t{1} << min_log2_, hi = size_t{1} << max_log2_;
        size_t want = slots_.size();
        while ((live + incoming) * 2 > want && want < hi) want <<= 1;
        while (want > lo && (live + incoming) * 5 < want) want >>= 1;
        std::vector<uint64_t> fresh(want);  // may throw: slots_ is still the old table
        const size_t mask = want - 1;
        size_t n = 0;
        for (const uint64_t s : slots_) {
            if (s == 0 || age_of(s, stamp) > kCoalesceWindow) continue;
            size_t i = static_cast<size_t>(s >> kStampBits) & mask;
            while (fresh[i] != 0) i = (i + 1) & mask;
            fresh[i] = s;
            ++n;
        }
        install(std::move(fresh), n);
        blocks_since_rebuild_ = 0;
    }

    unsigned min_log2_, max_log2_;
    std::vector<uint64_t> slots_;
    size_t mask_{0}, used_{0}, limit_{0};
    uint32_t blocks_since_rebuild_{0};
    uint64_t dropped_{0};
};

//! One block's reading. Plain data: it rides BlockPipeline::Outcome to the VALID line.
struct CoalesceReport {
    bool valid{false};
    //! The block measured: one behind the VALID line it is printed on, unless the commit is synchronous.
    uint64_t block{0};
    uint32_t hist{0};   //!< blocks seen immediately before this one, at most kCoalesceWindow
    uint32_t nodes{0}, new8{0}, new32{0};
    uint32_t acct{0}, acct_new8{0}, acct_new32{0};
    uint32_t slot{0}, slot_new8{0}, slot_new32{0};
    uint32_t unlink{0};
    uint32_t dropped{0};  //!< rows this block that the table had no room to record (they count as new)
    uint32_t dirty_kb{0}, retired_kb{0};  //!< mdbx's own figures for the commit; 0 when not given
    uint32_t cost_us{0};  //!< what observe() took, on the commit thread
    //! Node positions by the age of their previous write: age[a - 1] wrote it a blocks before this one.
    std::array<uint32_t, kCoalesceWindow> age{};

    //! Positions this block wrote that none of the previous k blocks did (k = 0: all of them; 8: new8; 32: new32).
    uint32_t new_k(unsigned k) const noexcept {
        uint32_t left = nodes;
        for (unsigned i = 0; i < k && i < age.size(); ++i) left -= std::min(left, age[i]);
        return left;
    }

    //! The rows a node that commits every k blocks writes for a run of blocks like this one, per k blocks: the i-th
    //! block of a batch (i = 0 .. k-1) writes the positions none of the i blocks before it in the batch wrote.
    //! Divide by k for the average per block; the share of nodes is that over `nodes`.
    uint64_t batched_writes(unsigned k) const noexcept {
        uint64_t total = 0;
        for (unsigned i = 0; i < k; ++i) total += new_k(i);
        return total;
    }

    //! The JSON object of the VALID line. nodes, new8, new32, acct and slot come first, and what a reader of this
    //! object by prefix needs does not move when a figure is added at the end.
    std::string json() const {
        std::string s;
        s.reserve(480);
        const auto add = [&s](const char* key, uint64_t v, bool first = false) {
            if (!first) s += ',';
            s += '"';
            s += key;
            s += "\":";
            s += std::to_string(v);
        };
        s += '{';
        add("nodes", nodes, true);
        add("new8", new8);
        add("new32", new32);
        add("acct", acct);
        add("slot", slot);
        add("acct_new8", acct_new8);
        add("acct_new32", acct_new32);
        add("slot_new8", slot_new8);
        add("slot_new32", slot_new32);
        add("unlink", unlink);
        add("dirty_kb", dirty_kb);
        add("retired_kb", retired_kb);
        add("hist", hist);
        add("block", block);
        add("cost_us", cost_us);
        if (dropped != 0) add("dropped", dropped);
        s += ",\"age\":[";
        for (size_t i = 0; i < age.size(); ++i) {
            if (i != 0) s += ',';
            s += std::to_string(age[i]);
        }
        s += "]}";
        return s;
    }
};

//! The sizes of the three tables, as powers of two of slots: where each starts and the most it grows to. The defaults
//! hold the live set of a mainnet block (10-30 k positions, ~2.5 k accounts, ~6 k slots, over 32 blocks) at about a
//! third full, and cost 8 + 1 + 2 MB; a block that is far larger grows them up to 64 + 8 + 16 MB (and a rebuild holds
//! the old table and the new one together, so the step to the largest size briefly takes 96 MB for the node table).
struct CoalesceLimits {
    unsigned nodes_min{20}, nodes_max{23};
    unsigned acct_min{17}, acct_max{20};
    unsigned slot_min{18}, slot_max{21};
};

class WriteCoalescingMeter {
  public:
    WriteCoalescingMeter() : WriteCoalescingMeter(CoalesceLimits{}) {}
    explicit WriteCoalescingMeter(const CoalesceLimits& l)
        : nodes_{l.nodes_min, l.nodes_max}, acct_{l.acct_min, l.acct_max}, slot_{l.slot_min, l.slot_max} {}

    WriteCoalescingMeter(const WriteCoalescingMeter&) = delete;
    WriteCoalescingMeter& operator=(const WriteCoalescingMeter&) = delete;

    //! Meters a block that has landed in the database. `dirty_bytes` and `retired_bytes` are mdbx's figures for its
    //! commit (mdbx_txn_info), passed through to the report. Never throws: if anything fails (memory), the window
    //! starts over and the report of this block is not made.
    void observe(const BlockWriteSet& ws, uint64_t dirty_bytes = 0, uint64_t retired_bytes = 0) noexcept {
        std::lock_guard lk{state_mu_};
        try {
            const auto t0 = std::chrono::steady_clock::now();
            CoalesceReport r = measure(ws);
            r.dirty_kb = kb(dirty_bytes);
            r.retired_kb = kb(retired_bytes);
            r.cost_us = static_cast<uint32_t>(std::min<int64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count(),
                UINT32_MAX));
            std::lock_guard pk{report_mu_};
            last_ = r;
        } catch (...) {
            forget();
        }
    }

    //! The latest report (valid = false before the first block). A copy, under a lock of its own that observe() holds
    //! only to store it, so a reader never waits for a block's pass.
    CoalesceReport report() const {
        std::lock_guard pk{report_mu_};
        return last_;
    }

    //! Bytes held by the tables and the scratch.
    size_t bytes() const {
        std::lock_guard lk{state_mu_};
        return nodes_.bytes() + acct_.bytes() + slot_.bytes() + hashes_.capacity() * sizeof(uint64_t);
    }

  private:
    struct Tally {
        uint32_t n{0}, new8{0}, new32{0};
        std::array<uint32_t, kCoalesceWindow> age{};
    };

    static uint32_t kb(uint64_t bytes) noexcept {
        return static_cast<uint32_t>(std::min<uint64_t>(bytes >> 10, UINT32_MAX));
    }
    static uint32_t cap32(size_t n) noexcept { return static_cast<uint32_t>(std::min<size_t>(n, UINT32_MAX)); }

    void forget() noexcept {
        nodes_.clear();
        acct_.clear();
        slot_.clear();
        have_last_ = false;
        run_ = 0;
    }

    //! One table's pass over one block's rows: the keys' hashes first, then the probes, the table's memory
    //! fetched a dozen rows ahead.
    template <class Rows, class HashOf>
    Tally pass(RecencyTable& table, const Rows& rows, HashOf hash_of, uint64_t block) {
        constexpr size_t kAhead = 12;
        Tally t;
        const size_t n = rows.size();
        if (n == 0) return t;
        hashes_.resize(n);
        for (size_t i = 0; i < n; ++i) hashes_[i] = hash_of(rows[i]);
        table.begin_block(block, n);
        for (size_t i = 0; i < n; ++i) {
            if (i + kAhead < n) table.prefetch(hashes_[i + kAhead]);
            const uint32_t age = table.touch(hashes_[i], block);
            if (age == 0) continue;  // written twice by this block: one row
            ++t.n;
            if (age <= kCoalesceWindow) ++t.age[age - 1];
            if (age > 8) ++t.new8;
            if (age > kCoalesceWindow) ++t.new32;
        }
        return t;
    }

    CoalesceReport measure(const BlockWriteSet& ws) {
        // A block that does not follow the last one is a reorg or a replay: the rows the last blocks wrote are of a
        // branch this one is not on. A gap of more than the window leaves nothing worth keeping (and stamps wrap at
        // 2^24); a shorter one keeps what is there, and hist says it is not a whole window.
        if (have_last_ && ws.number <= last_block_) {
            forget();
        } else if (have_last_ && ws.number - last_block_ > kCoalesceWindow) {
            nodes_.clear();
            acct_.clear();
            slot_.clear();
        }
        CoalesceReport r;
        r.valid = true;
        r.block = ws.number;
        r.hist = have_last_ && ws.number == last_block_ + 1 ? run_ : 0;

        const Tally nodes = pass(
            nodes_, ws.nodes_put, [](const BlockWriteSet::NodePut& p) { return node_position_hash(p); }, ws.number);
        const Tally acct =
            pass(acct_, ws.accounts, [](const auto& p) { return account_row_hash(p.first); }, ws.number);
        const Tally slot = pass(
            slot_, ws.storage, [](const auto& t) { return storage_row_hash(std::get<0>(t), std::get<1>(t)); },
            ws.number);
        // A block of a size nobody planned for must not leave its scratch behind.
        if (hashes_.capacity() > (size_t{1} << 18)) std::vector<uint64_t>{}.swap(hashes_);

        r.nodes = nodes.n;
        r.new8 = nodes.new8;
        r.new32 = nodes.new32;
        r.age = nodes.age;
        r.acct = acct.n;
        r.acct_new8 = acct.new8;
        r.acct_new32 = acct.new32;
        r.slot = slot.n;
        r.slot_new8 = slot.new8;
        r.slot_new32 = slot.new32;
        r.unlink = cap32(ws.nodes_unlink.size());
        r.dropped = static_cast<uint32_t>(std::min<uint64_t>(
            nodes_.dropped() + acct_.dropped() + slot_.dropped() - dropped_before_, UINT32_MAX));
        dropped_before_ = nodes_.dropped() + acct_.dropped() + slot_.dropped();

        last_block_ = ws.number;
        have_last_ = true;
        run_ = std::min<uint32_t>(r.hist + 1, kCoalesceWindow);
        return r;
    }

    mutable std::mutex state_mu_;   //!< the tables and what goes with them: one block's pass at a time
    mutable std::mutex report_mu_;  //!< last_ alone
    RecencyTable nodes_, acct_, slot_;
    std::vector<uint64_t> hashes_;  //!< scratch: the current block's hashes for the table being passed
    uint64_t last_block_{0};
    bool have_last_{false};
    uint32_t run_{0};  //!< blocks seen in a row up to and including last_block_, at most the window
    uint64_t dropped_before_{0};
    CoalesceReport last_;
};

}  // namespace zilkworm::host
