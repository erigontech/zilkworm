// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// In-memory witness retention, persisted per block to two rotating log files.
//
// The MFBD for a mainnet block is ~8 MB. Writing it into the mdbx `witness`
// table inside every block's commit transaction put ~8 MB of random B-tree
// writes on the per-block hot path -- measured as a large part of why mainnet
// witness latency is disk-bound. This keeps the last N witnesses in memory
// (~1-2 GB at N=128) and appends each landed block's witness to a flat log.
//
// The log is a chain of self-describing records, so nothing in it is trusted
// until it proves itself: every record carries a magic, a sequence number and
// checksums, a torn or zero-filled tail fails them and is cut, and a length is
// bounded by what is left in the file before it sizes anything. Records are
// applied in append order, so the last one for a block wins; an unwind appends a
// tombstone, so a restart agrees with what the process was serving.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>

#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

//! Which block an MFBD witnesses, read from the header of its first block RLP.
//! A witness is for one block, not for a height: after a reorg two different
//! witnesses exist for the same number, and this is what tells them apart.
struct WitnessBlock {
    uint64_t number{0};
    evmc::bytes32 hash{};
    evmc::bytes32 parent_hash{};
};

//! nullopt for anything that is not a well-formed MFBD envelope holding a block.
//! Reads the envelope and the block header only; the witness is not loaded.
std::optional<WitnessBlock> witness_block(ByteView mfbd);

class WitnessStore {
  public:
    //! `keep` is how many recent witnesses stay resident and how often the dump
    //! runs (every `keep` puts, or as the caller of stage() flushes). `dir` holds
    //! the single rolling dump file.
    WitnessStore(size_t keep, std::filesystem::path dir);

    //! Incremental persistence instead of the periodic dump: each block's
    //! witness is appended (persist) to one of two segment files, which take
    //! turns holding `keep` records; the other one is truncated when the
    //! active one fills. Disk writes are ~one witness per block instead of the
    //! whole resident set (~1.1 GB at keep = 128) every `keep` blocks and at
    //! shutdown, a burst that stalled reads on the drive for seconds. In this
    //! mode stage() never reports a dump due and the destructor writes nothing.
    WitnessStore(size_t keep, std::filesystem::path dir, bool incremental);
    //! An empty `dir` with incremental: memory only. Nothing is read, created or written; persist() is a no-op.

    WitnessStore(const WitnessStore&) = delete;
    WitnessStore& operator=(const WitnessStore&) = delete;

    //! Record the witness for `block`. Evicts the oldest beyond `keep`, and
    //! every `keep`-th call flushes the resident set to disk, replacing the
    //! previous dump. Takes ownership of `witness`. In incremental mode this is
    //! stage() followed by persist().
    void put(uint64_t block, Bytes witness);

    //! put() without the flush: the witness is servable from now on, and the
    //! return says whether the dump is due. The caller flushes once the block has
    //! landed. Flushing here would put a resident-set write on the path that
    //! answers VALID, every `keep` blocks. Residents are evicted in the order
    //! they were staged, not by block number: after a database restore the
    //! blocks being re-executed are *below* the ones held, and must not be the
    //! ones that go. An empty witness is not kept.
    bool stage(uint64_t block, Bytes witness);

    //! Drop the witness for a block whose commit failed, and any older one for
    //! the same number: the block was executed on top of the head, so whatever
    //! this store held for that height is from a branch that is gone.
    void erase(uint64_t block);

    //! Drop every witness at or above `block`: the chain was rolled back below
    //! them, and they belong to blocks that are no longer canonical. Memory, the
    //! index and, in incremental mode, the log (a tombstone), so a restart does
    //! not bring them back.
    void erase_from(uint64_t block);

    //! The chain was rolled back to `block` (EngineApi::unwind_nolock): every
    //! live store drops what it holds above it. Static because the unwind runs in
    //! the engine, which does not own the pipeline's store.
    static void unwound_to(uint64_t block);

    //! At startup, cut the log back to the database's head: a kill between a
    //! batch's flush and the witness thread's persist leaves the log holding
    //! witnesses for blocks the database does not have -- the store would serve
    //! a witness for a height whose row is missing. Nothing to cut: no write.
    void trim_to(uint64_t db_head);

    //! Incremental mode: append the resident witness of `block` (which has
    //! landed) to the active segment. False when nothing was written: dump
    //! mode, a block that is not resident, or a write that failed (the segment
    //! is cut back to where it was, so later records are not stranded behind a
    //! torn one).
    bool persist(uint64_t block);

    //! The witness for `block` if it is still resident, or in the log or the
    //! last dump on disk. nullopt once it has rolled out of both. Copies outside
    //! every lock; get_shared() is the same without the copy.
    std::optional<Bytes> get(uint64_t block) const;
    std::shared_ptr<const Bytes> get_shared(uint64_t block) const;

    //! Flush the resident set now (also called on destruction). Atomic: writes a
    //! temp file and renames over the live one, so a crash mid-dump leaves the
    //! previous complete dump intact.
    void flush() const;

    ~WitnessStore();

    size_t resident() const noexcept;
    //! Dumps written; in incremental mode, records appended.
    uint64_t dumps() const noexcept { return dumps_.load(std::memory_order_relaxed); }

  private:
    //! Where a block's latest record sits in the log. `seq` is what a reader
    //! checks to know the bytes it found are still the record it was pointed at.
    struct Loc {
        int seg{0};
        uint64_t off{0};
        uint32_t len{0};
        uint32_t crc{0};
        uint64_t seq{0};
    };
    struct Resident {
        std::shared_ptr<const Bytes> bytes;
        uint64_t stamp{0};  //!< staging order, for eviction
    };

    void load_last_dump();  //!< on construction, so recent witnesses survive restart
    void load_segments();   //!< incremental mode: index both segments
    std::shared_ptr<const Bytes> read_dump(uint64_t block) const;
    std::shared_ptr<const Bytes> read_logged(uint64_t block, const Loc& loc) const;
    bool append_locked(uint32_t kind, uint64_t lo, uint64_t hi, const Bytes* body, uint32_t body_crc);
    void rotate_locked();
    void forget(uint64_t lo, uint64_t hi);
    void evict_locked();

    std::filesystem::path segment(int i) const { return dir_ / ("witnesses." + std::to_string(i) + ".log"); }

    bool incremental_{false};
    //! Serializes everything that writes the log (persist, tombstones, rotation);
    //! readers use mu_ and never wait on it. Taken before mu_, never after.
    std::mutex log_mu_;
    int active_{0};            //!< segment being appended to: the one holding the newest record
    size_t active_count_{0};   //!< witness records in it
    uint64_t active_off_{0};   //!< where the next record goes
    uint64_t next_seq_{1};

    const size_t keep_;
    const std::filesystem::path dir_;
    const std::filesystem::path file_;  //!< dir_/witnesses.dat

    mutable std::mutex mu_;
    std::map<uint64_t, Resident> mem_;
    std::map<uint64_t, Loc> index_;  //!< block -> its latest record in the log
    uint64_t stamp_{0};
    uint64_t since_flush_{0};
    mutable std::atomic<uint64_t> dumps_{0};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
