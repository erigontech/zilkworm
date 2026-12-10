// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The only unit that knows mdbx exists. See docs/host-exec/impl/01-host-db.md.

#pragma once

#include <array>
#include <cstring>
#include <expected>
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
#include <zilk_core/node/leaf_stub.hpp>

#include <atomic>
#include <mutex>
#include <unordered_map>

#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/extent_store.hpp>
#include <zilk_core/node/store_layout.hpp>

#include <memory>

namespace zilkworm::host {

class AbsenceFilter;

//! Test only: stands in for ::madvise in HostDb::get_code's --code-readahead, so a test sees the call.
//! Null in production; a test must clear it.
inline void (*code_ra_madvise_hook_for_test)(void*, size_t) = nullptr;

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
        //! A steady point (mdbx_env_sync, recipe §6.2) every this many
        //! committed blocks: after a power loss the store opens consistent at
        //! a head at most N behind the last block replied VALID, and catches
        //! up from the consensus client. 0 = today's behaviour (no periodic
        //! sync; under MDBX_SAFE_NOSYNC the only steady points are file
        //! growth and close, so a loss can go back thousands of commits).
        uint32_t sync_every{64};
        uint32_t retention{512};   // blocks of undo + witness + headers + GC delay
        bool read_ahead{false};    // on only for unit 09's full scans
        bool read_only{false};
        //! --catchup-commit-batch 0 (no-commit mode): this process must not
        //! write the store, ever. begin_write() refuses with a clear error,
        //! and the extent region (if any) opens read-only so its close
        //! checkpoint cannot write either. The database itself is what holds
        //! the flag: every write path in the process goes through begin_write
        //! or the region, and both are shut. The pipeline arms the same guard
        //! at runtime too (set_never_commit), for a rig that runs both modes
        //! on one open.
        bool never_commit{false};
        //! MDBX_EXCLUSIVE: the open fails (MDBX_BUSY) if another process has
        //! the environment open, and keeps every other process out while this
        //! one holds it. For the offline tools that rewrite a store
        //! (z6m_diff apply, z6m_reconcile): never beside a running node.
        bool exclusive{false};
        //! Read-only at this meta page (0..2) instead of the newest steady one,
        //! through mdbx_env_open_for_recovery, which is how `mdbx_chk -<n>`
        //! reads a store an unclean shutdown left with a weak head
        //! (MDBX_WANNA_RECOVERY: the node commits with MDBX_SAFE_NOSYNC). The
        //! file is not touched -- no rollback, no turn -- and the open is
        //! exclusive. -1: the ordinary open. Requires read_only.
        int recovery_meta{-1};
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
        //! Leaf stubs (leaf_stub.hpp). An account leaf row holds
        //! `hash ‖ 0x01 ‖ address` and its RLP is rebuilt from the flat row on
        //! read; the flat tables stay authoritative. Written wherever the key's
        //! preimage is known: the block's write set, the import, or a stub row
        //! the write displaces. A leaf without one is written in full, counted.
        bool stub_account_leaves{true};
        //! Storage leaves as `hash ‖ 0x02 ‖ slot`. Reaching the flat row needs
        //! the `owners` table (keccak(address) -> address), which this keeps.
        //! Off until the absence-proof cost is measured (disk report §4).
        bool stub_storage_leaves{false};
        //! Recompute keccak over every synthesized leaf and count a mismatch
        //! in stub_stats().stub_hash_bad. Checks the flat row against the trie
        //! on every read; for tests and the converter, not the hot path.
        bool verify_stub_reads{false};
        //! Extent region for the account trie below depth k (extent_store.hpp,
        //! disk report §4). Empty: the whole trie lives in nodes_p. A store
        //! records in its meta whether it was split (Meta::extent_k), and an
        //! open that disagrees with the meta is refused: the rows are in one
        //! place or the other, never both.
        std::filesystem::path extent_dir;
        uint8_t extent_k{5};
        //! Region checkpoint (fsync, directory, log truncation) every this
        //! many committed batches.
        uint32_t extent_checkpoint_every{64};
        ExtentPrefault extent_prefault{ExtentPrefault::kOn};
        //! --extent-map-random: MADV_RANDOM over the region's mapping at open (restart-level; the per-block
        //! arm is extent_prefault).
        bool extent_map_random{false};
        //! mdbx environment flags for the write-path experiment (unit 18
        //! §18.6): MDBX_WRITEMAP dirties pages in the mapping instead of in
        //! malloc'd copies; MDBX_NORDAHEAD turns the kernel's readahead off
        //! for a random-read workload.
        bool mdbx_writemap{false};
        bool mdbx_nordahead{false};
        //! Layout of a fresh store (store_layout.hpp).
        StoreLayout schema{StoreLayout::kSchema3};
    };

    //! The first option `l` cannot honor, as its CLI flag; null if all are supported (store_layout.hpp caps_of).
    static const char* unsupported_option(StoreLayout l, const Options& o) noexcept;

    //! What the `owners` index knows about keccak(address): the 6-byte id its
    //! trie rows are keyed by (node_key.hpp) and, once some write named it,
    //! the address itself (needed to rebuild storage leaf stubs).
    struct OwnerEntry {
        uint64_t id{0};
        bool has_addr{false};
        evmc::address addr{};
    };

    class Overlay;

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

        //! Wraps a transaction begun on a bare mdbx env (a store that is not a HostDb); owned: commit() and the
        //! destructor end it. Its reads carry no overlay and its commit no region batch.
        static Txn adopt(MDBX_txn* t, bool read_only) noexcept {
            Txn x;
            x.txn_ = t;
            x.read_only_ = read_only;
            return x;
        }

        Result<void> commit();
        void abort() noexcept;

        //! What this transaction's commit did about the steady point
        //! (Options::sync_every, F11's pre-checkpoint sync): the number of
        //! mdbx_env_sync calls it ran (0 or 1) and what they took. Both are
        //! zero for a read-only transaction and for a commit that synced
        //! nothing; the VALID line prints them only when syncs != 0.
        uint32_t syncs() const noexcept { return syncs_; }
        uint64_t sync_us() const noexcept { return sync_us_; }
        //! The store's consecutive failed steady syncs as this commit's
        //! commit() left them (0 = healthy): the VALID line prints it
        //! (commit_sync_fails, top level, outside us.parts) only while the
        //! streak is live. Read off the store, so a commit that made no sync
        //! of its own still reports a streak another thread's failure opened.
        uint32_t sync_fails() const noexcept {
            return db_ == nullptr ? 0 : db_->sync_fails_.load(std::memory_order_relaxed);
        }

        bool read_only() const noexcept { return read_only_; }
        MDBX_txn* raw() const noexcept { return txn_; }
        //! The snapshot's mdbx txn id (0: none). Two read txns with one id see the same rows.
        uint64_t id() const noexcept { return txn_ != nullptr ? mdbx_txn_id(txn_) : 0; }
        explicit operator bool() const noexcept { return txn_ != nullptr; }

        //! Scratch for the views get_node_at synthesizes (a stub leaf's RLP).
        //! Lives as long as the transaction, exactly like a view into the map,
        //! so the documented lifetime of a node view holds either way. A walk
        //! over millions of leaves in one transaction should reset_scratch()
        //! between chunks once it has let go of the views.
        uint8_t* scratch(size_t n) const;
        void reset_scratch() const noexcept;
        size_t scratch_bytes() const noexcept { return arena_used_total_; }

        //! The overlay this transaction's reads ask first, or null. Opt-in:
        //! only begin_read_overlay() captures it, so a plain read -- a write
        //! transaction, the diff and unwind paths, an RPC reader -- is always
        //! answered by mdbx alone (catchup_batch.hpp). Null costs one load of
        //! a member that is in cache anyway: nothing measurable. The pointer
        //! is the pipeline's CatchupBatch, alive for as long as any reader
        //! that captured it may live (the pipeline joins the batch's threads
        //! before its own members go).
        const Overlay* overlay() const noexcept { return overlay_; }

      private:
        friend class HostDb;
        MDBX_txn* txn_{nullptr};
        bool read_only_{false};
        const Overlay* overlay_{nullptr};
        //! get_storage's DUPSORT cursor, opened on first use and closed when
        //! the transaction ends (abort/commit); one open per transaction
        //! instead of one per slot read. The transaction is single-threaded.
        mutable MDBX_cursor* storage_cursor_{nullptr};
        //! Owner ids this write transaction allocated. They reach the shared
        //! cache only when the transaction commits: an aborted transaction
        //! must not leave an id in the cache that the table never got, or a
        //! restart would hand the same id to another address.
        HostDb* db_{nullptr};
        std::vector<std::pair<evmc::bytes32, OwnerEntry>> pending_owners_;
        //! Where each of them is in pending_owners_. Every row write asks
        //! whether its owner is pending; an import's transaction allocates
        //! tens of thousands, and a scan per row made its storage pass
        //! quadratic (measured: 95% of one chunk's 25 min in that scan).
        struct PendingHash {
            size_t operator()(const evmc::bytes32& h) const noexcept {
                uint64_t v;
                std::memcpy(&v, h.bytes, 8);
                return static_cast<size_t>(v);
            }
        };
        std::unordered_map<evmc::bytes32, size_t, PendingHash> pending_owner_index_;
        OwnerEntry* pending_owner_(const evmc::bytes32& h) noexcept {
            auto it = pending_owner_index_.find(h);
            return it == pending_owner_index_.end() ? nullptr : &pending_owners_[it->second].second;
        }
        const OwnerEntry* pending_owner_(const evmc::bytes32& h) const noexcept {
            auto it = pending_owner_index_.find(h);
            return it == pending_owner_index_.end() ? nullptr : &pending_owners_[it->second].second;
        }
        void add_pending_owner_(const evmc::bytes32& h, const OwnerEntry& e) {
            pending_owner_index_.emplace(h, pending_owners_.size());
            pending_owners_.emplace_back(h, e);
        }
        void clear_pending_owners_() noexcept {
            pending_owners_.clear();
            pending_owner_index_.clear();
        }
        //! Rows this write transaction put into the extent region, applied
        //! as one batch when it commits (see HostDb::Txn::commit). Reads in
        //! the same transaction see them first.
        std::vector<ExtentRegion::Put> pending_extent_;
        std::unordered_map<std::string, size_t> pending_extent_index_;
        //! The steady-sync report of the last commit on this object
        //! (syncs()/sync_us()); zero until one ran. sync_us is uint64: a
        //! hung fsync is minutes, uint32 wraps at ~71.6 min. Both move
        //! operations clear them: a move puts a transaction this object has
        //! not committed into the object, so the report of the previous
        //! commit must not survive it (a stale syncs_ reads like a steady
        //! point that never happened -- the count the checkpoint gate and
        //! the VALID line read).
        uint32_t syncs_{0};
        uint64_t sync_us_{0};
        mutable std::vector<std::unique_ptr<uint8_t[]>> arena_;
        mutable size_t arena_cap_{0};         //!< capacity of arena_.back()
        mutable size_t arena_used_{0};        //!< bytes used in arena_.back()
        mutable size_t arena_used_total_{0};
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
    //! A read that also captures the overlay (set_overlay), if one is live.
    //! The block pipeline's own readers only: the block being executed, its
    //! speculative and prefetch workers, and the pool's prewarm round. The
    //! captured pointer is read once, here -- never per read. Everything else
    //! keeps begin_read(), which never sees the overlay: a write transaction
    //! (it reads the rows it is accumulating), the diff and unwind paths and
    //! the RPC readers (they must see the committed store, and the paths that
    //! decide on it flush the batch first).
    Result<Txn> begin_read_overlay() const;

    //! Arms (or disarms) the never-commit guard at runtime. The pipeline sets
    //! it when the no-commit mode starts; Options::never_commit sets it at
    //! open. Both must agree -- the flag is one-way in practice, and a node
    //! that armed it writes nothing until it exits.
    void set_never_commit(bool on) noexcept { never_commit_.store(on, std::memory_order_release); }
    bool never_commit() const noexcept { return never_commit_.load(std::memory_order_acquire); }

    //! Write commits are refused from this many failed steady syncs on, until restart: a retried fdatasync can
    //! report success after a writeback error, so a failed sync is never retried.
    static constexpr uint32_t kSyncFailRefuseAfter = 1;

    //! Test-only fault injection: make the next n env syncs fail as if the
    //! device refused the flush, without touching the disk. Drives the paths
    //! an EIO would take -- the mid-run sync, the close syncs and the refusal
    //! -- that no healthy filesystem reaches. Production never calls it.
    void set_test_fail_syncs(uint32_t n) noexcept { test_sync_fails_ = n; }
    //! Test-only: the destructor syncs and checkpoints nothing, like a kill -9 on the same boot (weak head kept).
    void set_test_unclean_close(bool on) noexcept { test_unclean_close_ = on; }

    //! A read-through overlay: the rows of the blocks a batched catch-up has executed but not committed
    //! (catchup_batch.hpp; docs/host-exec/catchup-batch.md).
    //! - Opt-in per transaction: set_overlay() arms it, begin_read_overlay() captures it, and only the block
    //!   pipeline's readers do; write transactions, diff, unwind/apply and RPC readers see mdbx alone.
    //! - Invariant: a write txn never sees the overlay (the engine thread mutates its maps).
    //! - A read tries the overlay, then mdbx: the state as of the last appended block.
    //! - One atomic pointer (set at batch start, cleared at stop), captured at begin: a null check, no lock. The maps
    //!   change only between blocks and are read under per-shard locks; mdbx moves only by the batch's own flush.
    class Overlay {
      public:
        virtual ~Overlay() = default;
        //! kNone: not covered, ask mdbx. kPresent: `out` holds the row.
        //! kAbsent: covered, and the row is not there.
        enum class Hit : uint8_t { kNone, kPresent, kAbsent };
        virtual Hit account(const evmc::address&, AccountRow& out) const noexcept = 0;
        virtual Hit storage(const evmc::address&, const evmc::bytes32& slot,
                            evmc::bytes32& out) const noexcept = 0;
        //! Null: not covered. A covered body is never empty.
        virtual std::shared_ptr<const Bytes> code(const evmc::bytes32& code_hash) const noexcept = 0;
        //! The hash-keyed table's read. Null: not covered.
        virtual std::shared_ptr<const Bytes> node(const evmc::bytes32& node_hash) const noexcept = 0;
        //! The path-keyed row at a position, as stored is not needed here: the
        //! overlay holds what the block put, which is the full RLP a stub row
        //! would have synthesized. rlp is null when not covered.
        struct NodeAt {
            evmc::bytes32 hash{};
            std::shared_ptr<const Bytes> rlp;
        };
        virtual NodeAt node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept = 0;
        //! A body RLP of a block the batch holds (engine_getPayloadBodies*).
        //! Null: not covered.
        virtual std::shared_ptr<const Bytes> body(const evmc::bytes32& hash) const noexcept = 0;
        //! The hash index's read (block_number_by_hash). nullopt: not covered
        //! (the index only gains rows inside a batch, so covered means present).
        virtual std::optional<uint64_t> number_by_hash(const evmc::bytes32&) const noexcept = 0;
    };

    //! Sets (or clears, with null) the overlay. Called once at batch start and
    //! once when the pipeline stops, never per read; readers pick it up at
    //! begin_read_overlay(). The pipeline's destructor clears it before it
    //! joins the threads that read the overlay, so a reader that has not yet
    //! begun sees none; one that has holds a captured pointer to a batch that
    //! still exists.
    void set_overlay(const Overlay* o) const noexcept {
        overlay_.store(o, std::memory_order_release);
    }
    const Overlay* overlay() const noexcept { return overlay_.load(std::memory_order_acquire); }

    // ---- reads -------------------------------------------------------------
    // Views returned by get_code / get_node point into the mmap and are valid
    // for the transaction's lifetime only. Nothing copies them on this path;
    // callers that outlive the txn must (unit 04 §4.3, seam C). An overlay hit
    // is copied into the transaction's scratch, which lives as long.
    std::optional<AccountRow> get_account(const Txn&, const evmc::address&) const;
    //! touch=false: a warm-up read scores no --hot-warm touch.
    std::optional<evmc::bytes32> get_storage(const Txn&, const evmc::address&,
                                             const evmc::bytes32& slot, bool touch = true) const;
    std::optional<ByteView> get_code(const Txn&, const evmc::bytes32& code_hash) const;
    std::optional<ByteView> get_node(const Txn&, const evmc::bytes32& node_hash) const;

    //! Path-keyed node read (unit 17 §17.3). Returns the stored hash alongside
    //! the RLP: the hash is no longer the key, so it becomes the integrity
    //! check, and the caller compares it against the reference it followed.
    std::optional<std::pair<evmc::bytes32, ByteView>>
    get_node_at(const Txn&, const evmc::bytes32& owner, std::span<const uint8_t> path) const;

    //! get_node_at with the reason of a miss: absent (no row answered) or corrupt (a row is there and was not served,
    //! e.g. a stub its flat row contradicts). The one entry point for trie node reads that need the classification.
    std::expected<std::pair<evmc::bytes32, ByteView>, TrieFault>
    node_at(const Txn&, const evmc::bytes32& owner, std::span<const uint8_t> path) const;

    //! The row at a position as stored: hash(32) ‖ payload, the payload being
    //! the node's RLP or a stub (leaf_stub.hpp). For the undo journal, unwind
    //! and converters, which move rows without interpreting them. Inside a
    //! write transaction that has already updated the flat tables this is the
    //! only correct read: a synthesized leaf there would be built from the NEW
    //! flat row and journal a node the previous block never had.
    std::optional<ByteView> get_node_row_raw(const Txn&, const evmc::bytes32& owner,
                                             std::span<const uint8_t> path) const;

    //! keccak(address) -> address, from the `owners` index (storage stubs).
    std::optional<evmc::address> get_owner(const Txn&, const evmc::bytes32& hashed_addr) const;
    //! The owner id a trie is keyed by, if the owner has one (0 for the account
    //! trie). An owner without an id has no rows.
    std::optional<uint64_t> owner_id(const Txn&, const evmc::bytes32& hashed_addr) const;
    //! The owner an id was allocated to: keccak(address) and, when known, the
    //! address. From the reverse index (`owners_rev`).
    struct OwnerById {
        evmc::bytes32 hashed{};
        bool has_addr{false};
        evmc::address addr{};
    };
    std::optional<OwnerById> owner_by_id(const Txn&, uint64_t id) const;
    //! Allocate (or look up) the id of keccak(address), recording the address.
    Result<uint64_t> ensure_owner(Txn&, const evmc::address&);
    //! Ids allocated so far: the next one is this.
    uint64_t next_owner_id() const noexcept { return next_owner_id_.load(std::memory_order_relaxed); }

    //! The extent region, when the store is split (Options::extent_dir).
    const ExtentRegion* extent_region() const noexcept { return region_.get(); }
    uint8_t extent_k() const noexcept { return extent_k_; }
    //! --extent-prefault: the region's advice arm, armed per block; reads on any thread see the arm.
    void set_extent_prefault(ExtentPrefault m) noexcept {
        if (region_ != nullptr) region_->set_prefault_mode(m);
    }
    //! The block's lookups and the bytes their advises named (us.parts ext_lookups/ext_willneed_kib).
    void reset_extent_meter() noexcept {
        if (region_ != nullptr) region_->reset_meter();
    }
    uint64_t extent_lookups() const noexcept { return region_ != nullptr ? region_->lookups() : 0; }
    uint64_t extent_willneed_bytes() const noexcept { return region_ != nullptr ? region_->willneed_bytes() : 0; }
    //! Whether a position's row lives in the region rather than nodes_p.
    bool extent_covers(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept {
        return region_ != nullptr && evmc::is_zero(owner) && path.size() >= extent_k_;
    }

    //! Who is reading: set by a caller around its node reads so a stub fault
    //! is attributed (kSiteOther = everything else, e.g. the pipeline's fold).
    enum ReadSite : uint8_t { kSiteOther = 0, kSitePrefetch = 1, kSiteBackend = 2, kSiteWalk = 3 };
    static void set_read_site(ReadSite s) noexcept { t_site_ = s; }

    struct StubStats {
        uint64_t leaves_stubbed{0};           //!< leaf writes that became stubs
        uint64_t leaves_full_no_preimage{0};  //!< leaf writes stored in full for want of one
        uint64_t leaves_probed{0};            //!< preimages found by probing the row's children
        uint64_t stub_reads{0};               //!< get_node_at calls that synthesized
        uint64_t stub_unresolved{0};          //!< a stub whose flat row is missing: data fault
        uint64_t stub_hash_bad{0};            //!< verify_stub_reads: synthesized RLP ≠ stored hash
        uint64_t faults_by_site[4]{};         //!< unresolved + hash_bad, by ReadSite
    };
    StubStats stub_stats() const noexcept;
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
    //! The block access list row commit_block stored for this block (the
    //! `bal` table, the row's layout in bal.hpp), while it is inside the
    //! retention window. Stored in 32 KB chunks under number(8)||chunk(2) as
    //! the undo journal is, and for the same reason: a ~180 KB mainnet row as
    //! one value wants a run of ~45 contiguous pages from the free list, which
    //! is what made large commits slow (put_undo_chunked); the first rows, one
    //! value under number(8), still read and delete. Pruned with the undo
    //! journal and deleted by an unwind: a row exists only for a canonical
    //! block this store executed itself. Nothing for an older store without
    //! the table.
    std::optional<Bytes> get_bal(const Txn&, uint64_t block_num) const;
    Result<void> put_bal(Txn&, uint64_t block_num, ByteView row);
    void del_bal(Txn&, uint64_t block_num);
    Meta get_meta(const Txn&) const;

    //! Every storage slot of one account, ascending by slot key. Used by the
    //! snapshot export and by tests.
    std::vector<std::pair<evmc::bytes32, evmc::bytes32>>
    storage_of(const Txn&, const evmc::address&) const;
    //! The same, one call per slot, so an owner of 170 M slots (0x06450dee…:
    //! 11 GB as a vector) is streamed rather than held.
    using SlotVisitor = std::function<void(const evmc::bytes32& slot, const evmc::bytes32& value)>;
    Result<void> for_each_slot_of(const Txn&, const evmc::address&, const SlotVisitor&) const;

    // ---- writes ------------------------------------------------------------
    //! One call per block; the whole write set lands in one transaction.
    //! Refuses unless set.number == meta.head + 1 (unit 01 I-3).
    Result<void> commit_block(Txn&, const BlockWriteSet&);

    //! Restore the flat state to `target` by replaying undo records backwards.
    //! Does not touch `nodes`: hash-keyed nodes are immutable and nothing
    //! inside the retention window is swept, so the previous trie is still
    //! intact -- unwind is O(changed keys), not O(trie).
    //!
    //! With `records` given, each block's undo record is copied into it as it is
    //! decoded, head first -- the keys the blocks being rolled back changed.
    //! The cross-block caches use this to bring exactly those keys back to the
    //! values the database is restored to, instead of dropping everything
    //! (--cache-targeted-unwind). The records are the caller's to free. A
    //! collection that ran out of memory mid-way is not an error -- the unwind
    //! goes on -- but it leaves the vector short of the whole rollback, which
    //! the caller must treat as no records at all; the head the unwind started
    //! at comes back so it can.
    Result<uint64_t> unwind_to(Txn&, uint64_t target, std::vector<UndoRecord>* records = nullptr);

    //! Does the trie on disk agree with the head the meta names? Rows are keyed by position, so the meta's root and the node
    //! at the root position are separate facts (a reorg unwound over undo records without node journaling moved the meta
    //! back and left the newer branch's rows). An ABSENT root row is fine: a root RLP under 32 bytes is inlined, not
    //! stored. Only a row that disagrees is a fault.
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

    //! The same write, allowed to store a leaf as a stub when `pre` (or a stub
    //! row at one of the position's children, which is where a leaf that a
    //! deletion lifted came from) names the key's preimage. Every path that
    //! writes trie nodes should come through here; the five-argument form
    //! always writes the RLP and exists for callers that have no preimages.
    Result<void> put_node_at(Txn&, const evmc::bytes32& owner, std::span<const uint8_t> path,
                             const evmc::bytes32& node_hash, ByteView rlp, const PreimageMap& pre);

    //! Before a batch of node writes: for every leaf in `sorted` (key order,
    //! as commit_block sorts) whose preimage `pre` lacks, look at the rows the
    //! batch is about to overwrite at that leaf's prefix positions -- where a
    //! leaf pushed down by a new neighbour used to live -- and harvest a stub
    //! found there. Reads are raw, so it is safe after the flat tables moved;
    //! it must run before any of the writes, which destroy what it reads.
    void harvest_displaced(const Txn&, const std::vector<const BlockWriteSet::NodePut*>& sorted,
                           PreimageMap& pre) const;

    //! Put a batch of node writes into key order (owner id, then path, as the
    //! rows are stored), allocating an id for every owner that has none. The
    //! sort is stable: the sink dedups by hash, not by position, so a block can
    //! write the same position more than once and the LAST emission is the
    //! final value. Every batch writer (commit_block, apply_diff) sorts here so
    //! that harvest_displaced, which binary-searches the batch, agrees on the
    //! order.
    Result<void> sort_node_puts(Txn&, std::vector<const BlockWriteSet::NodePut*>& order);

    //! A cursor over the path-keyed rows in key order, for converters and
    //! scans that must not pay a B-tree descent per row. The row is decoded
    //! into (owner, path, raw) on each step; replace_payload rewrites the row
    //! under the cursor in place. Bound to its transaction like any view.
    class NodeCursor {
      public:
        NodeCursor() = default;
        ~NodeCursor();
        NodeCursor(const NodeCursor&) = delete;
        NodeCursor& operator=(const NodeCursor&) = delete;
        NodeCursor(NodeCursor&&) noexcept;
        NodeCursor& operator=(NodeCursor&&) noexcept;

        //! Position on the first row at or after (owner, path). False at end.
        bool seek(const evmc::bytes32& owner, std::span<const uint8_t> path);
        bool first();
        bool next();
        bool valid() const noexcept { return valid_; }

        const evmc::bytes32& owner() const noexcept { return owner_; }
        std::span<const uint8_t> path() const noexcept { return {path_.data(), path_len_}; }
        //! fp(8) ‖ payload, as stored.
        ByteView raw() const noexcept { return raw_; }
        //! The owner id of the row under the cursor.
        uint64_t owner_id() const noexcept { return owner_id_; }

        //! Rewrite the row under the cursor as fp(hash) ‖ payload.
        Result<void> replace_payload(const evmc::bytes32& hash, ByteView payload);

      private:
        friend class HostDb;
        bool load_();
        MDBX_cursor* c_{nullptr};
        const HostDb* db_{nullptr};
        const Txn* t_{nullptr};
        bool valid_{false};
        uint64_t owner_id_{0};
        uint64_t memo_id_{0};  //!< owner_ is the resolution of memo_id_ (valid when memo_ok_)
        bool memo_ok_{false};
        evmc::bytes32 owner_{};
        std::array<uint8_t, 64> path_{};
        size_t path_len_{0};
        ByteView raw_{};
    };
    Result<NodeCursor> node_cursor(const Txn&) const;

    //! Store a row exactly as get_node_row_raw returned it.
    Result<void> put_node_row_raw(Txn&, const evmc::bytes32& owner, std::span<const uint8_t> path,
                                  ByteView raw);

    //! Record an address under its keccak, allocating its id if it has none.
    //! Idempotent.
    Result<void> put_owner(Txn&, const evmc::address&);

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
    //! Whether an undo record exists for the block, without reading it: a
    //! legacy one-value probe, then the first chunk. The journal probe a deep
    //! --unwind-to walks (z6m_import) pays this per block instead of the
    //! record's ~3.5 MB.
    bool has_undo(const Txn&, uint64_t block_num) const;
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
    //! Every key of the code table, in order (the bytecodes are not read).
    Result<void> for_each_code_hash(const Txn&, const std::function<void(const evmc::bytes32&)>&) const;
    size_t gc_candidate_count(const Txn&) const;

    //! Delete GC candidates from blocks at or below `horizon` whose refcount is
    //! still zero. Returns the number of rows deleted. Bounded per call.
    Result<size_t> sweep(Txn&, uint64_t horizon, size_t budget = 200000);

    const Options& options() const noexcept { return opts_; }
    StoreLayout layout() const noexcept { return opts_.schema; }

    //! --absent-filter: the absence filter reads probe through and the commit
    //! path inserts into. Null (off): every read goes to mdbx as before.
    void set_absent_filter(std::shared_ptr<AbsenceFilter> f) noexcept { absent_ = std::move(f); }
    const std::shared_ptr<AbsenceFilter>& absent_filter() const noexcept { return absent_; }
    //! The persist file beside the store.
    std::filesystem::path absent_filter_path() const;
    //! --code-readahead: get_code advises a value's pages in one MADV_WILLNEED when it crosses one,
    //! before it returns the view. The pipeline arms it for the block; reads on any thread see the arm.
    void set_code_readahead(bool on) noexcept { code_ra_.store(on, std::memory_order_relaxed); }
    bool code_readahead() const noexcept { return code_ra_.load(std::memory_order_relaxed); }
    //! The block's advises and the pages they covered (the VALID line's us.parts code_ra_n/code_ra_pages).
    void reset_code_ra_meter() noexcept {
        code_ra_n_.store(0, std::memory_order_relaxed);
        code_ra_pages_.store(0, std::memory_order_relaxed);
    }
    uint64_t code_ra_n() const noexcept { return code_ra_n_.load(std::memory_order_relaxed); }
    uint64_t code_ra_pages() const noexcept { return code_ra_pages_.load(std::memory_order_relaxed); }
    //! The filter's three tables, for the build scan.
    MDBX_dbi account_dbi() const noexcept { return accounts_; }
    MDBX_dbi storage_dbi() const noexcept { return storage_; }
    MDBX_dbi code_dbi() const noexcept { return code_; }
    //! The store path the node was opened on.
    const std::filesystem::path& path() const noexcept { return path_; }

    //! Truncated node key: the first 8 bytes of the hash, matching
    //! zilkworm::hash_key8 so the host store and the witness MPHF agree on what
    //! a node key is (unit 02 §2.1).
    static uint64_t node_key8(const evmc::bytes32&) noexcept;

  private:
    HostDb() = default;
    Result<void> open_dbis();
    Result<void> put_node_payload_(Txn&, const evmc::bytes32& owner, std::span<const uint8_t> path,
                                   const evmc::bytes32& node_hash, ByteView payload);
    //! Expand a stub payload into the leaf's RLP in the transaction's scratch.
    std::optional<ByteView> synthesize_(const Txn&, const evmc::bytes32& owner,
                                        std::span<const uint8_t> path, const evmc::bytes32& hash,
                                        ByteView payload) const;

    mutable std::atomic<uint64_t> st_stubbed_{0}, st_full_{0}, st_probed_{0}, st_reads_{0},
        st_unresolved_{0}, st_hash_bad_{0};
    mutable std::atomic<uint64_t> st_site_faults_[4]{};
    static thread_local ReadSite t_site_;

    // ---- owner index -------------------------------------------------------
    // keccak(address) -> OwnerEntry, read by every trie access. Sharded so the
    // prefetch workers and the speculative pass do not serialise on it; a
    // shard that outgrows its budget is cleared, since the table is the truth.
    struct OwnerCache {
        struct Hash {
            size_t operator()(const evmc::bytes32& h) const noexcept {
                uint64_t v;
                std::memcpy(&v, h.bytes, 8);
                return static_cast<size_t>(v);
            }
        };
        struct Shard {
            std::mutex m;
            std::unordered_map<evmc::bytes32, OwnerEntry, Hash> map;
        };
        static constexpr size_t kShards = 64;
        static constexpr size_t kShardCap = 1u << 16;
        Shard shards[kShards];
        Shard& shard(const evmc::bytes32& h) noexcept { return shards[h.bytes[31] & (kShards - 1)]; }
        std::optional<OwnerEntry> get(const evmc::bytes32& h);
        void put(const evmc::bytes32& h, const OwnerEntry& e);
    };
    mutable OwnerCache owner_cache_;
    std::atomic<uint64_t> next_owner_id_{1};

    // ---- extent region -------------------------------------------------------
    std::unique_ptr<ExtentRegion> region_;
    uint8_t extent_k_{0};
    std::atomic<uint64_t> extent_seq_{0};
    uint32_t extent_applies_{0};  //!< since the last checkpoint
    //! Blocks committed (commit_block calls) since the last steady sync. The
    //! durability contract of recipe §6.2: with Options::sync_every = N, a
    //! commit that carries the Nth block since the last sync makes mdbx
    //! durable before returning, so a power loss costs at most N blocks
    //! behind the last one replied VALID. Bumped on the committing thread
    //! under the write transaction, drained by the sync in Txn::commit --
    //! serialized by mdbx's single-writer rule, so a relaxed atomic is all
    //! the hand-over needs.
    std::atomic<uint32_t> blocks_since_sync_{0};
    //! Failed steady syncs: bumped on every failure, never cleared. The VALID line carries it (commit_sync_fails)
    //! while non-zero; from kSyncFailRefuseAfter on write commits are refused (Txn::commit) and the close syncs and
    //! checkpoints nothing, so the region's WAL is left for recovery.
    std::atomic<uint32_t> sync_fails_{0};
    //! The test hook's remaining charges (set_test_fail_syncs): each env sync
    //! consumes one and fails instead of touching the disk.
    uint32_t test_sync_fails_{0};
    bool test_unclean_close_{false};
    //! One env sync, at the one place the steady points are made: the mid-run
    //! sync in Txn::commit and the two close syncs all go through here, so a
    //! failure report has one shape and the test hook sees every one of them.
    int env_sync_();
    //! <db_file>.SYNC_FAILED beside the store file: written at the first failed steady sync, refuses that store's
    //! writable opens until the operator has verified the store and deleted it (a fresh fd never sees the lost
    //! writeback error). Per file, so one store's marker never blocks another store in the same directory.
    static std::filesystem::path sync_marker_of(const std::filesystem::path& db_file) {
        std::filesystem::path marker = db_file;
        marker += ".SYNC_FAILED";
        return marker;
    }
    void write_sync_marker_(int rc) noexcept;
    std::filesystem::path sync_marker_;
    Result<void> extent_put_(Txn&, std::span<const uint8_t> path, ByteView row);
    //! `from_pending` is set when the answer came from the transaction's pending set.
    std::optional<ByteView> extent_get_(const Txn&, std::span<const uint8_t> path, bool* from_pending = nullptr) const;
    //! pending (write txn) -> cache -> table.
    std::optional<OwnerEntry> owner_entry_(const Txn&, const evmc::bytes32& hashed) const;
    std::optional<OwnerEntry> owner_entry_table_(const Txn&, const evmc::bytes32& hashed) const;
    //! Resolve for a write, allocating when absent; records the address when
    //! given and not yet known.
    Result<uint64_t> owner_id_for_write_(Txn&, const evmc::bytes32& hashed, const evmc::address* addr);
    Result<void> write_owner_rows_(Txn&, const evmc::bytes32& hashed, const OwnerEntry&);

    MDBX_env* env_{nullptr};
    Options opts_{};

    //! The read-through overlay (see Overlay above): one atomic pointer,
    //! stored once at batch start and cleared when the pipeline stops. A
    //! transaction captures it at begin_read_overlay() and its reads consult
    //! the transaction's own member -- no lock on any read path.
    mutable std::atomic<const Overlay*> overlay_{nullptr};

    //! The never-commit guard (Options::never_commit; set_never_commit).
    std::atomic<bool> never_commit_{false};

    MDBX_dbi accounts_{0};
    MDBX_dbi storage_{0};
    MDBX_dbi code_{0};
    MDBX_dbi nodes_{0};
    MDBX_dbi nodes_p_{0};  //!< path-keyed, unit 17
    MDBX_dbi owners_{0};      //!< keccak(address) -> id(6) ‖ [address(20)]
    MDBX_dbi owners_rev_{0};  //!< id(6) -> keccak(address)(32) ‖ [address(20)]
    MDBX_dbi headers_{0};
    MDBX_dbi bodies_{0};    //!< block hash -> body RLP, retention window
    MDBX_dbi canonical_{0};
    MDBX_dbi hash2num_{0};  //!< canonical block hash -> height, over the unwind window
    MDBX_dbi undo_{0};
    MDBX_dbi witness_{0};
    MDBX_dbi bal_{0};  //!< block access lists, retention window; 0 on an older read-only store
    MDBX_dbi gc_{0};
    MDBX_dbi meta_{0};

    //! --absent-filter; set once at startup, before any read or commit.
    std::shared_ptr<AbsenceFilter> absent_;
    //! --code-readahead, armed per block; the two counters are the block's (reset_code_ra_meter).
    mutable std::atomic<bool> code_ra_{false};
    mutable std::atomic<uint64_t> code_ra_n_{0}, code_ra_pages_{0};
    //! The advice of get_code's view, when armed and the value crosses a page (a no-op otherwise).
    void advise_code_pages_(ByteView) const noexcept;
    std::filesystem::path path_;
};

}  // namespace zilkworm::host
