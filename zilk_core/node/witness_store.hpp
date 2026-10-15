// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// In-memory witness retention with periodic batched dumps.
//
// The MFBD for a mainnet block is ~8 MB. Writing it into the mdbx `witness`
// table inside every block's commit transaction put ~8 MB of random B-tree
// writes on the per-block hot path -- measured as a large part of why mainnet
// witness latency is disk-bound. This keeps the last N witnesses in memory
// (~1-2 GB at N=128) and flushes them to a single flat file every N blocks,
// replacing the previous dump. Total bytes written are unchanged, but 127 of
// every 128 block commits no longer touch witness storage at all, and the one
// that does writes a flat sequential file rather than updating a B-tree.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>

#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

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

    //! Record the witness for `block`. Evicts the oldest beyond `keep`, and
    //! every `keep`-th call flushes the resident set to disk, replacing the
    //! previous dump. Takes ownership of `witness`.
    void put(uint64_t block, Bytes witness);

    //! put() without the flush: the witness is servable from now on, and the
    //! return says whether the dump is due. The caller flushes once the block has
    //! landed. Flushing here would put a resident-set write on the path that
    //! answers VALID, every `keep` blocks.
    bool stage(uint64_t block, Bytes witness);

    //! Drop the witness for a block whose commit failed. Memory only, and that is
    //! enough: a dump is taken only after a block lands, so none has held this one.
    void erase(uint64_t block);

    //! Incremental mode: append the resident witness of `block` (which has
    //! landed) to the active segment. A no-op otherwise.
    void persist(uint64_t block);

    //! The witness for `block` if it is still resident, or in the last dump on
    //! disk. nullopt once it has rolled out of both.
    std::optional<Bytes> get(uint64_t block) const;

    //! Flush the resident set now (also called on destruction). Atomic: writes a
    //! temp file and renames over the live one, so a crash mid-dump leaves the
    //! previous complete dump intact.
    void flush() const;

    ~WitnessStore();

    size_t resident() const noexcept;
    uint64_t dumps() const noexcept { return dumps_; }

  private:
    void load_last_dump();  //!< on construction, so recent witnesses survive restart
    void load_segments();   //!< incremental mode: both segments, oldest first

    bool incremental_{false};
    std::mutex log_mu_;          //!< serializes persist(); readers use mu_
    int active_{0};              //!< segment being appended to
    size_t active_count_{0};     //!< records in it
    std::filesystem::path segment(int i) const { return dir_ / ("witnesses." + std::to_string(i) + ".log"); }

    const size_t keep_;
    const std::filesystem::path dir_;
    const std::filesystem::path file_;  //!< dir_/witnesses.dat

    mutable std::mutex mu_;
    std::map<uint64_t, Bytes> mem_;  //!< ordered so begin() is the oldest
    uint64_t since_flush_{0};
    uint64_t dumps_{0};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
