// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Extent store: trie rows below a fixed depth, split uniformly by nibble prefix
// into fixed-size extents, patched in place behind a write-ahead log.
//
// The idea (disk report §4, "prefix allocation"): keccak spreads trie positions
// uniformly, so the first k nibbles of a path split a trie into 16^k buckets
// of near-equal size -- for the account trie at k = 5, about 560 nodes and
// 34 KB each, with a standard deviation of ~24 nodes. Give each bucket an
// extent of its own and a node's address is its prefix: no B-tree descent to
// find it, no copy-on-write of a six-level ancestor chain to change it, and
// the owner and prefix bytes are never stored at all because they are the
// extent's address.
//
// This is a hybrid, not a replacement. The crown of the trie (depth < k), the
// directory and every flat table stay in mdbx; only rows at depth >= k live
// here. Reads of the crown are a few thousand hot rows; reads below it are one
// extent lookup.
//
// On disk, a region is three files:
//   <name>.ext   the extents, size classes 64 KB << c, allocated at the end
//   <name>.dir   16^k directory entries of 8 bytes, rewritten at checkpoint
//   <name>.wal   append-only; one record per apply(), truncated at checkpoint
//
// An extent is a slotted page: a 64-byte header, records growing forward, a
// table of 4-byte offsets growing backward from the end and kept sorted by
// key. A record is [klen u8][vlen u16][key][value]; the key is the path's
// suffix after the prefix, packed, followed by the path length (so a position
// at depth d and one at depth d+1 that pack alike stay distinct, as in
// node_key.hpp); the value is hash(32) ‖ payload exactly as nodes_p stores it.
//
// Durability: apply() first appends a WAL record carrying the 4 KB pre-image
// of every sector it is about to dirty and the logical puts, fsyncs it, then
// patches the extents in place. A torn in-place write is undone from the
// pre-images and redone from the puts at recovery; a record wholly applied is
// recognised by the extent's generation, which is the last field written.
// checkpoint() fsyncs the region, rewrites the directory and truncates the
// log. Readers see the extent as it is -- there is no snapshot; the caller
// (the pipeline) already serialises reads of the block being committed
// against its own write, and this prototype keeps that rule.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <array>
#include <string>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

class ExtentRegion {
  public:
    struct Options {
        uint8_t prefix_nibbles{5};  //!< k: 16^k extents in the directory
        uint8_t base_class_log2{16};  //!< class 0 extent size: 64 KB
        uint8_t max_class{6};  //!< up to 64 KB << 6 = 4 MB
        //! Fill target for a freshly built extent, so growth has room before
        //! the first move to a larger class. 0.5 = the measured 47 % slack.
        double build_fill{0.5};
        bool read_only{false};
        //! Ask the kernel for the whole extent before searching it. A lookup
        //! touches the slot table at the extent's end and a handful of
        //! records spread through it; faulted page by page that is several
        //! random 4 KB reads, measured slower than mdbx's descent (p50 152 µs
        //! vs 135 µs). One 64 KB read is the IO the design counts on.
        bool prefault{true};
        //! Virtual address space reserved for the region at open: the file is
        //! mapped once, this long, and grows into it with ftruncate, so a
        //! reader never holds a pointer into a mapping that moves. Must exceed
        //! the file; 1 TB by default.
        uint64_t map_bytes{1ull << 40};
        //! Recovery policy for a non-empty log: records tagged above this are
        //! undone, the rest redone. The owner (HostDb) passes the sequence its
        //! own commit reached; ~0 redoes everything (a standalone region).
        uint64_t committed_tag{~0ull};
    };

    struct Stats {
        uint64_t extents{0};         //!< allocated, any class
        uint64_t extents_by_class[8]{};
        uint64_t records{0};
        uint64_t record_bytes{0};    //!< keys + values + 3-byte record headers
        uint64_t file_bytes{0};      //!< size of <name>.ext
        uint64_t wal_bytes{0};
        uint64_t applies{0};
        uint64_t sectors_logged{0};  //!< pre-image sectors written to the WAL
        uint64_t moves{0};           //!< extents moved to a larger class
        uint64_t compactions{0};
        uint64_t last_tag{0};        //!< tag of the last apply (0 before any)
        uint64_t read_faults{0};     //!< get_copy answered "absent" for a damaged extent
    };

    //! Open or create. Recovery runs here when the log is non-empty.
    static Result<std::unique_ptr<ExtentRegion>> open(const std::filesystem::path& dir,
                                                      const std::string& name, const Options&);
    ~ExtentRegion();
    ExtentRegion(const ExtentRegion&) = delete;
    ExtentRegion& operator=(const ExtentRegion&) = delete;

    //! True for the paths this region holds: depth >= k.
    bool covers(std::span<const uint8_t> path) const noexcept {
        return path.size() >= opts_.prefix_nibbles;
    }

    //! The row at a position: fp ‖ payload, a view into the mapped region.
    //! Valid until the next apply() or checkpoint(). Single-threaded use
    //! (tools, tests): a concurrent apply() can move what it points at.
    std::optional<ByteView> get(std::span<const uint8_t> path) const noexcept;

    //! The same row copied into `out` (up to `cap` bytes), safe against a
    //! concurrent apply(): every extent carries a generation that the writer
    //! makes odd before patching it in place and even after, and the copy is
    //! retried until it was made under one even generation. Returns the row
    //! length, or nullopt for an absent position.
    std::optional<size_t> get_copy(std::span<const uint8_t> path, uint8_t* out,
                                   size_t cap) const noexcept;

    //! One logical change: a row (hash ‖ payload) or, with an empty value, a
    //! deletion.
    struct Put {
        std::array<uint8_t, 64> path{};
        uint8_t path_len{0};
        Bytes row;
    };

    //! Apply a batch atomically with respect to crashes: either every put
    //! lands or recovery restores the state before the batch. `tag` names the
    //! owner's commit this batch belongs to (HostDb's extent sequence);
    //! recovery redoes a batch whose tag the owner reached and undoes one it
    //! did not (Options::committed_tag).
    Result<void> apply(const std::vector<Put>& puts, uint64_t tag = 0);

    //! Undo the last apply() (its pre-images), for an owner whose own commit
    //! failed after the batch was applied. Nothing else may be in flight.
    Result<void> undo_last();

    //! Make everything durable and truncate the log.
    Result<void> checkpoint();

    //! Bulk build from rows in key order (owner fixed, path-major as nodes_p
    //! delivers them). Each extent is sealed when its prefix changes; a prefix
    //! that outgrows the base class is placed in the smallest class that holds
    //! it at build_fill. The region must be empty.
    class Builder {
      public:
        explicit Builder(ExtentRegion&);
        ~Builder();
        //! `row` is hash ‖ payload. Paths must arrive in nodes_p key order.
        Result<void> add(std::span<const uint8_t> path, ByteView row);
        Result<void> finish();

      private:
        Result<void> seal_();
        ExtentRegion& r_;
        uint64_t cur_prefix_{0};
        bool have_{false};
        std::vector<std::pair<Bytes, Bytes>> pending_;  // (key, row) of the open prefix
        size_t pending_bytes_{0};
    };

    //! Walk every record in prefix order. The visitor returns false to stop.
    using Visitor = std::function<bool(std::span<const uint8_t> path, ByteView row)>;
    Result<void> for_each(const Visitor&) const;

    Stats stats() const noexcept;
    const Options& options() const noexcept { return opts_; }

    //! Directory entry: where a prefix's extent is.
    struct DirEntry {
        uint64_t unit{0};  //!< offset in base-class units; 0 = no extent yet
        uint8_t cls{0};
    };
    DirEntry dir_entry(uint64_t prefix) const noexcept;

    //! Records in a prefix's extent, and the path of its i-th record: for
    //! sampling without a sweep.
    size_t record_count(uint64_t prefix) const noexcept;
    std::optional<std::vector<uint8_t>> nth_path(uint64_t prefix, size_t i) const;

    //! Drop the region's clean pages from the page cache (a cold-read
    //! measurement). Needs no privilege; dirty pages are written first.
    void evict_cache() const noexcept;

    // Exposed for tests: the encoded in-extent key of a path.
    static size_t suffix_key(std::span<const uint8_t> path, uint8_t k, uint8_t* out) noexcept;

  private:
    ExtentRegion() = default;
    Result<void> open_files_(const std::filesystem::path& dir, const std::string& name);
    Result<void> recover_();
    Result<void> remap_(uint64_t need_bytes);
    uint64_t prefix_of_(std::span<const uint8_t> path) const noexcept;
    size_t extent_size_(uint8_t cls) const noexcept { return size_t{1} << (opts_.base_class_log2 + cls); }
    Result<uint64_t> allocate_(uint8_t cls);  //!< new extent at the end; returns unit
    uint8_t* extent_ptr_(uint64_t unit) const noexcept;
    Result<void> write_dir_();
    Result<void> wal_append_(ByteView rec);

    Options opts_{};
    std::filesystem::path ext_path_, dir_path_, wal_path_;
    int ext_fd_{-1}, wal_fd_{-1};
    uint8_t* map_{nullptr};
    uint64_t map_len_{0};
    uint64_t file_len_{0};    //!< bytes allocated in <name>.ext
    std::vector<uint64_t> dir_;  //!< packed DirEntry per prefix: unit << 8 | cls
    uint64_t lsn_{0};
    uint64_t checkpoint_lsn_{0};
    bool replaying_{false};
    Stats st_{};
    mutable std::atomic<uint64_t> faults_{0};
    friend class Builder;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
