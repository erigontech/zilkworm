// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The only unit that knows mdbx exists. See docs/host-exec/impl/01-host-db.md.

#pragma once

#include <filesystem>
#include <memory>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <mdbx.h>

#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

class HostDb {
  public:
    struct Options {
        uint64_t map_size{2ull << 40};  // 2 TB of address space, lazily backed
        uint32_t max_readers{128};
        //! mdbx's in-process dirty-page limit for a write transaction, in
        //! pages; 0 keeps mdbx's default (RAM/42). A range apply dirties one
        //! leaf page per trie position -- millions, ~10 GB -- and past the
        //! limit mdbx spills them to disk one at a time, synchronously, which
        //! measured 4.6 k pages/s. Held in memory until commit they go out as
        //! one sorted write instead.
        size_t dirty_pages_limit{0};
        //! mdbx's MDBX_opt_rp_augment_limit, in pages; 0 keeps mdbx's default
        //! (1/3 of the database). When a write needs a long contiguous run of
        //! pages -- a block's ~3.5 MB undo record is ~900 pages -- mdbx scans
        //! garbage-collection records accumulating free pages until it finds
        //! one, up to this limit, and only then grows the file instead. The
        //! default makes it scan the whole 1.2 M-page free list of a 1 TB
        //! database, and a damaged record deep in that list turned every
        //! large commit into MDBX_CORRUPTED (2026-10-14). A small limit
        //! keeps large values at the end of the file and the scan shallow.
        size_t rp_augment_limit{0};
        //! MDBX_LIFORECLAIM: reuse the most recently freed pages first, so the
        //! allocator's scan starts from the newest garbage-collection records
        //! and, with rp_augment_limit, never reaches an old damaged one.
        bool lifo_reclaim{false};
        uint32_t sync_every{64};   // blocks between explicit mdbx_env_sync
        uint32_t retention{512};   // blocks of undo + witness + headers + GC delay
        bool read_ahead{false};    // on only for unit 09's full scans
        bool read_only{false};
        //! mdbx page size, fixed at creation. Larger pages mean a shallower
        //! B-tree, and mdbx is copy-on-write -- every modified page rewrites its
        //! whole ancestor chain -- so depth is a direct multiplier on write
        //! amplification. 0 leaves mdbx's default (4 KB).
        uint32_t page_size{0};
        //! Also write the hash-keyed node table (unit 17 §17.9).
        //!
        //! On by default, and not because it is wanted. It is what answers reads
        //! the path store gets wrong, and while it does, a hole in the path store
        //! costs nothing and shows up as a counter rather than a failure. That is
        //! the whole reason §17.9 went unnoticed for as long as it did.
        //!
        //! Turning it off makes a missing position a hard failure, which is the
        //! point -- but only do it on a database whose path store has been shown
        //! complete, because existing holes become failures immediately.
        //! z6m_dbstat --walk is what shows that; it is the gate on this flag,
        //! not a formality.
        bool write_hash_nodes{true};
    };

    //! A transaction. Reads are MVCC snapshots and never block the single
    //! writer; the pipeline holds one writer for the duration of a block.
    //!
    //! mdbx binds a transaction to the thread that opened it, so a thread may
    //! hold only one at a time -- begin_write() fails on a thread that already
    //! holds a reader. That constraint is kept rather than switching to
    //! MDBX_NOSTICKYTHREADS, because it matches the intended shape exactly: the
    //! pipeline owns the sole writer, RPC handlers take readers.
    class Txn {
      public:
        Txn() = default;
        ~Txn();
        Txn(const Txn&) = delete;
        Txn& operator=(const Txn&) = delete;
        Txn(Txn&&) noexcept;
        Txn& operator=(Txn&&) noexcept;

        Result<void> commit();
        void abort() noexcept;

        bool read_only() const noexcept { return read_only_; }
        MDBX_txn* raw() const noexcept { return txn_; }
        explicit operator bool() const noexcept { return txn_ != nullptr; }

      private:
        friend class HostDb;
        MDBX_txn* txn_{nullptr};
        bool read_only_{false};
    };

    static Result<std::unique_ptr<HostDb>> open(const std::filesystem::path&, const Options&);
    static Result<std::unique_ptr<HostDb>> open(const std::filesystem::path& p) {
        return open(p, Options{});
    }
    ~HostDb();

    HostDb(const HostDb&) = delete;
    HostDb& operator=(const HostDb&) = delete;

    Result<Txn> begin_read() const;
    Result<Txn> begin_write();

    // ---- reads -------------------------------------------------------------
    // Views returned by get_code / get_node point into the mmap and are valid
    // for the transaction's lifetime only. Nothing copies them on this path;
    // callers that outlive the txn must (unit 04 §4.3, seam C).
    std::optional<AccountRow> get_account(const Txn&, const evmc::address&) const;
    std::optional<evmc::bytes32> get_storage(const Txn&, const evmc::address&,
                                             const evmc::bytes32& slot) const;
    std::optional<ByteView> get_code(const Txn&, const evmc::bytes32& code_hash) const;
    std::optional<ByteView> get_node(const Txn&, const evmc::bytes32& node_hash) const;

    //! Path-keyed node read (unit 17 §17.3). Returns the stored hash alongside
    //! the RLP: the hash is no longer the key, so it becomes the integrity
    //! check, and the caller compares it against the reference it followed.
    std::optional<std::pair<evmc::bytes32, ByteView>>
    get_node_at(const Txn&, const evmc::bytes32& owner, std::span<const uint8_t> path) const;
    std::optional<Bytes> get_header_rlp(const Txn&, uint64_t block_num) const;
    //! Body RLP of a block inside the retention window, by block hash.
    std::optional<Bytes> get_body_rlp(const Txn&, const evmc::bytes32& hash) const;
    std::optional<evmc::bytes32> get_canonical(const Txn&, uint64_t block_num) const;

    //! The height of a block by its hash, if it is a canonical block still inside
    //! the retention window.
    //!
    //! This is what lets newPayload recognise a shallow reorg: the CL feeds the
    //! new branch from its fork point, so the first block's parent is a block we
    //! recently had canonical. Without a hash index there is no way to tell that
    //! parent from an unknown one, and every reorg has to leave the process to be
    //! reconciled against a peer EL. The index only ever holds the canonical
    //! chain over the unwindable window -- exactly the blocks a reorg could
    //! target -- so a hit is also a guarantee the unwind can reach it.
    std::optional<uint64_t> block_number_by_hash(const Txn&, const evmc::bytes32&) const;

    //! Empty the hash->height index. Exists only to let a test reproduce a
    //! database that predates the index and check that open() backfills it.
    Result<void> clear_hash_index_for_test(Txn&);

    //! The MFBD commit_block stored for this block, while it is still inside the
    //! retention window. This is what debug_executionWitness serves from.
    std::optional<Bytes> get_witness(const Txn&, uint64_t block_num) const;
    Meta get_meta(const Txn&) const;

    //! Every storage slot of one account, ascending by slot key. Used by the
    //! snapshot export and by tests.
    std::vector<std::pair<evmc::bytes32, evmc::bytes32>>
    storage_of(const Txn&, const evmc::address&) const;

    // ---- writes ------------------------------------------------------------
    //! One call per block; the whole write set lands in one transaction.
    //! Refuses unless set.number == meta.head + 1 (unit 01 I-3).
    Result<void> commit_block(Txn&, const BlockWriteSet&);

    //! Restore the flat state to `target` by replaying undo records backwards.
    //! Does not touch `nodes`: hash-keyed nodes are immutable and nothing
    //! inside the retention window is swept, so the previous trie is still
    //! intact -- unwind is O(changed keys), not O(trie).
    Result<void> unwind_to(Txn&, uint64_t target);

    //! Does the trie on disk agree with the head the meta names?
    //!
    //! A node row is keyed by position, so "the root the meta claims" and "the
    //! node sitting at the root position" are two separate facts. They came
    //! apart once for real: a reorg unwound over undo records written before
    //! node journaling existed, which moved the meta back a block and left every
    //! trie row on the newer branch. Nothing noticed. The hash-keyed table
    //! answered the reads the path store got wrong, so the database limped on
    //! for 284,032 stale positions before failing on a node neither store had --
    //! by which point the cause was a day and a reorg away.
    //!
    //! An ABSENT root row is not an error here: a trie whose root RLP is under
    //! 32 bytes is inlined rather than stored, so tiny tries legitimately have
    //! nothing at the root position. Only a row that disagrees is a fault.
    Result<void> verify_head_root(const Txn&) const;

    //! The undo record for a block, if it is still inside the retention window.
    //!
    //! Exposed because it is the only record of WHICH keys a block touched, and
    //! a state diff over a range is exactly that key set paired with the values
    //! the database now holds.
    Result<UndoRecord> get_undo(const Txn&, uint64_t block) const;

    //! Direct writes, for snapshot import and tests. commit_block is the path
    //! the pipeline uses.
    Result<void> put_account(Txn&, const evmc::address&, const AccountRow&);
    Result<void> del_account(Txn&, const evmc::address&);
    Result<void> put_storage(Txn&, const evmc::address&, const evmc::bytes32& slot,
                             const evmc::bytes32& value);
    Result<void> put_code(Txn&, const evmc::bytes32& code_hash, ByteView code);
    Result<void> put_node(Txn&, const evmc::bytes32& node_hash, ByteView rlp);

    //! In-place write at a trie position. No refcount and no unlink: the row IS
    //! the position, so an update overwrites rather than adding a row and
    //! orphaning one (unit 17 §17.7).
    Result<void> put_node_at(Txn&, const evmc::bytes32& owner, std::span<const uint8_t> path,
                             const evmc::bytes32& node_hash, ByteView rlp);

    //! Remove the row at a position. Used by unwind to undo a node that this
    //! block created where none existed.
    Result<void> del_node_at(Txn&, const evmc::bytes32& owner, std::span<const uint8_t> path);
    Result<void> put_header(Txn&, uint64_t block_num, ByteView header_rlp);
    Result<void> put_canonical(Txn&, uint64_t block_num, const evmc::bytes32&);
    //! Index a canonical hash by height so block_number_by_hash answers for it.
    //! commit_block does this per block; apply_diff does it for a range.
    Result<void> put_hash2num(Txn&, const evmc::bytes32&, uint64_t block_num);

    //! Undo records are stored in 32 KB chunks under number(8)||chunk(2).
    //! A record is ~3.5 MB on mainnet, i.e. ~900 contiguous pages as one
    //! value; finding such a run in a large free list made every commit
    //! take ~20 s under FIFO reclaim (2026-10-15). Chunks need runs of 8.
    //! Records written before this (one value under number(8)) still read.
    Result<void> put_undo_chunked(Txn&, uint64_t block_num, ByteView encoded);
    std::optional<Bytes> get_undo_raw(const Txn&, uint64_t block_num) const;
    void del_undo(Txn&, uint64_t block_num);
    Result<void> put_meta(Txn&, const Meta&);

    //! Node-store refcounting (unit 02). link inserts or increments; unlink
    //! decrements and schedules a candidate at refcount 0. A refcount is a
    //! LOWER bound on the true count -- never an upper one (unit 02 I-5).
    Result<void> node_link(Txn&, const evmc::bytes32& node_hash, ByteView rlp);
    Result<void> node_unlink(Txn&, uint64_t block_num, const evmc::bytes32& node_hash);
    Result<uint32_t> node_refcount(const Txn&, const evmc::bytes32& node_hash) const;

    //! Row counts, for the store-growth metric unit 02 §2.6 asks for from day
    //! one: the refcount leak on structural rewrites is invisible until a disk
    //! fills, so `nodes` growth has to be observable before it is a problem.
    size_t node_row_count(const Txn&) const;

    //! Rows and bytes per table.
    //!
    //! Written because the obvious way to ask "what does path-keying cost"
    //! -- du on the mdbx file -- answers a different question: the file is
    //! preallocated, so it does not move when the data inside it does. Pages
    //! actually in use do.
    struct TableStat {
        size_t entries{0};
        size_t pages{0};
        size_t bytes{0};
    };
    std::vector<std::pair<std::string, TableStat>> table_stats(const Txn&) const;

    //! Full scans, for the exporter. Both walk in key order, which is the order
    //! the dump format wants, so nothing downstream has to sort. The visitor
    //! returns false to stop early.
    using AccountVisitor = std::function<bool(const evmc::address&, const AccountRow&)>;
    Result<void> for_each_account(const Txn&, const AccountVisitor&) const;

    using StorageVisitor = std::function<bool(const evmc::address&, const evmc::bytes32& slot,
                                              const evmc::bytes32& value)>;
    Result<void> for_each_storage(const Txn&, const StorageVisitor&) const;
    size_t gc_candidate_count(const Txn&) const;

    //! Delete GC candidates from blocks at or below `horizon` whose refcount is
    //! still zero. Returns the number of rows deleted. Bounded per call.
    Result<size_t> sweep(Txn&, uint64_t horizon, size_t budget = 200000);

    const Options& options() const noexcept { return opts_; }

    //! Truncated node key: the first 8 bytes of the hash, matching
    //! zilkworm::hash_key8 so the host store and the witness MPHF agree on what
    //! a node key is (unit 02 §2.1).
    static uint64_t node_key8(const evmc::bytes32&) noexcept;

  private:
    HostDb() = default;
    Result<void> open_dbis();

    MDBX_env* env_{nullptr};
    Options opts_{};

    MDBX_dbi accounts_{0};
    MDBX_dbi storage_{0};
    MDBX_dbi code_{0};
    MDBX_dbi nodes_{0};
    MDBX_dbi nodes_p_{0};  //!< path-keyed, unit 17
    MDBX_dbi headers_{0};
    MDBX_dbi bodies_{0};    //!< block hash -> body RLP, retention window
    MDBX_dbi canonical_{0};
    MDBX_dbi hash2num_{0};  //!< canonical block hash -> height, over the unwind window
    MDBX_dbi undo_{0};
    MDBX_dbi witness_{0};
    MDBX_dbi gc_{0};
    MDBX_dbi meta_{0};

    uint32_t since_sync_{0};
};

}  // namespace zilkworm::host
