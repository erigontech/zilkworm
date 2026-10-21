// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Serves state diffs to other nodes over JSON-RPC.
//
// A base snapshot is stale the moment it is written, and re-exporting one is
// half an hour and 219 GB on mainnet. This is the other half of the answer: a
// receiver takes base-<N> once, out of band, then asks a running node for the
// diff from N to wherever the chain is now. See state_diff.hpp for the format.
//
// Transfer is paged rather than one response, because a diff over a few
// thousand mainnet blocks is far larger than anything worth holding in a single
// std::string on either side. `prepare` materialises the diff once and reports
// its section sizes; `chunk` reads byte ranges out of it. A prepared diff is
// pinned on disk until it is released or evicted, so the bytes a caller pages
// through cannot shift underneath it.
//
// Beside the JSON-RPC body the same port answers GET routes: /witness/<n>, and
// the checkpoint and diff API of design-state-checkpoint-format.md §4
// (/checkpoint, /checkpoint/accounts, /checkpoint/storage, /checkpoint/code,
// /checkpoint/preimages, /diff, /diff/block/<n>). Ranges are served from one
// read transaction pinned at a block, so a client pulling thousands of ranges
// sees one state; see DiffApi::with_pin for how the pin is held and why it
// expires.

#pragma once

#ifdef HOST_EXEC

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>

#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/state_diff.hpp>
#include <zilk_core/node/txpool.hpp>
#include <zilk_core/node/witness_store.hpp>

namespace zilkworm::host {

struct DiffApiConfig {
    std::filesystem::path cache_dir;      //!< where prepared diffs are materialised
    size_t max_prepared{4};               //!< prepared diffs kept before the oldest is evicted
    uint64_t max_chunk{4ull << 20};       //!< bytes per chunk call, before hex doubles it
    uint64_t max_range{50'000};           //!< blocks per prepare, so one call cannot pin the node
    //! Witness bytes one JSON-RPC batch may be answered with. A z6m_getWitness
    //! costs ~10 MB of reply and about ten times that in transient copies, and a
    //! batch can name the same block as often as the body has room for; once a
    //! batch has been handed this much, its remaining z6m_getWitness calls are
    //! refused unfetched. The first one always goes through. GET /witness/<n>
    //! has no such cap: it is one witness per request.
    uint64_t max_batch_witness_bytes{32ull << 20};

    //! Leaf bytes per range answered by /checkpoint/accounts and /storage
    //! (checkpoint::kDefaultRangeBytes: snap's convention).
    size_t range_bytes{512 * 1024};
    //! Leaves visited per /checkpoint/preimages page when the request names
    //! no limit (the walk counts leaves without a preimage too).
    uint64_t preimage_page{4096};
    //! How long the pinned read transaction outlives the last range request
    //! before it is dropped, and how old it may get regardless. A reader pins
    //! the mdbx snapshot it sees, and every page the writer has freed since
    //! then stays unreclaimable until the reader ends -- the file grows by the
    //! node's whole write rate for as long as the pin is held. A pull that
    //! pauses longer than the lease re-pins at the current head and sees it in
    //! the envelope's block.
    std::chrono::milliseconds pin_lease{std::chrono::seconds{120}};
    std::chrono::milliseconds pin_max_age{std::chrono::hours{2}};
};

class DiffApi {
  public:
    DiffApi(HostDb& db, DiffApiConfig cfg);
    ~DiffApi();

    DiffApi(const DiffApi&) = delete;
    DiffApi& operator=(const DiffApi&) = delete;

    //! The pool the feeder pushes into (z6m_pendingTransactions, txpool_status).
    void set_txpool(TxPool* pool) noexcept { pool_ = pool; }

    //! The witness for a block, or nullopt when it is not retained. Set before
    //! the servers start, like set_txpool. What it returns is checked against the
    //! database before it is served: a witness is for one block, and after a
    //! reorg the source can still hold one for a block that is no longer
    //! canonical (see on_canonical_chain).
    using WitnessSource = std::function<std::optional<Bytes>(uint64_t)>;
    void set_witness_source(WitnessSource f) { witness_source_ = std::move(f); }

    //! GET routes on the diff port, beside the JSON-RPC body (`target` is the
    //! request-line target, query string included). /witness/<n> returns the
    //! raw MFBD; the checkpoint and diff routes are listed in the header
    //! comment, and their replies carry their own status (GetReply::status).
    //! nullopt is a 404. Never throws: it runs outside the server's JSON-RPC
    //! guard.
    std::optional<GetReply> get(std::string_view target);

    //! Drop the pinned read transaction now, if one is held. The next range
    //! request pins a fresh snapshot at the current head.
    void release_pin();
    //! The block the pinned snapshot is at, or nullopt when nothing is pinned.
    std::optional<uint64_t> pinned_block();

    //! One JSON-RPC request body in, one response body out. Handles batches.
    std::string handle(std::string_view body);

    uint64_t prepared() const noexcept { return prepared_; }
    uint64_t chunks_served() const noexcept { return chunks_; }
    uint64_t bytes_served() const noexcept { return bytes_; }

  private:
    struct Prepared {
        uint64_t seq{0};
        DiffReport rep{};
        std::filesystem::path prefix;
        std::map<std::string, uint64_t> sections;  //!< suffix -> byte length
    };

    void evict_locked();
    void drop_locked(const std::string& id);

    //! The witness for `n` and the block it is for, or nullopt when there is none
    //! or it is not for the canonical block at that height.
    std::optional<Bytes> servable_witness(uint64_t n, std::optional<WitnessBlock>& block) const;
    //! Does the witness's block belong to the chain the database holds? At or
    //! below the head the canonical hash at that height must be the witness's
    //! own; the one block above it, staged at VALID while its commit lands, must
    //! be the head's child; anything higher is not a block this node has.
    bool on_canonical_chain(uint64_t n, const WitnessBlock& block) const;

    // ---- the checkpoint and diff routes ----------------------------------------

    //! What the pinned read transaction is at: the meta the snapshot holds,
    //! read once when the pin was taken. The transaction itself is a local of
    //! the pin thread (see with_pin); this is the part other threads may read.
    struct PinState {
        uint64_t block{0};
        evmc::bytes32 block_hash{};
        evmc::bytes32 state_root{};
        uint64_t chain_id{0};
        uint64_t next_owner_id{1};
        std::chrono::steady_clock::time_point pinned_at;
        std::chrono::steady_clock::time_point last_used;
    };
    using PinJob = std::function<void(const HostDb::Txn&, const PinState&)>;

    //! Run `job` under the pinned read transaction, pinning a fresh snapshot
    //! at the current head first when none is held (or the held one has
    //! passed pin_max_age). Jobs run one at a time, on the pin thread: mdbx
    //! binds a transaction to the thread that began it (host_db.hpp), so a
    //! reader the four HTTP workers share cannot be a member they take turns
    //! on, and a worker that held it could not begin its own reader for
    //! /witness beside it. Fails with kDbIo when the snapshot cannot be
    //! opened or the API is shutting down.
    Result<void> with_pin(const PinJob& job);
    void pin_loop();

    std::optional<GetReply> get_checkpoint(std::string_view query);
    std::optional<GetReply> get_accounts(std::string_view query);
    std::optional<GetReply> get_storage(std::string_view query);
    std::optional<GetReply> get_code(std::string_view query);
    std::optional<GetReply> get_preimages(std::string_view query);
    std::optional<GetReply> get_diff(std::string_view query);
    std::optional<GetReply> get_diff_block(std::string_view rest);

    //! The oldest block a diff can start at: where the undo journal, walked
    //! back from the head, stops being contiguous (see z6m_stateDiffRange).
    //! Memoised by head, because the walk reads every retained record.
    uint64_t journal_floor(const HostDb::Txn&, const Meta&);

    HostDb& db_;
    DiffApiConfig cfg_;
    TxPool* pool_{nullptr};
    WitnessSource witness_source_;
    std::mutex mu_;
    std::map<std::string, Prepared> prepared_diffs_;
    uint64_t seq_{0};
    uint64_t prepared_{0}, chunks_{0}, bytes_{0};

    std::mutex pin_mu_;
    std::condition_variable pin_cv_;
    std::thread pin_thread_;
    bool pin_stop_{false};
    bool pin_drop_{false};             //!< release_pin asked for the snapshot to go
    std::optional<PinState> pin_;      //!< set while the pin thread holds a reader
    struct PinRequest {
        const PinJob* job{nullptr};
        bool done{false};
        Result<void> result;
    };
    std::deque<PinRequest*> pin_queue_;
    //! Its own lock, not mu_: mu_ is held across a whole export in
    //! z6m_stateDiffPrepare, and a status call must not queue behind one.
    std::mutex floor_mu_;
    std::pair<uint64_t, uint64_t> floor_memo_{UINT64_MAX, 0};  //!< (head, floor)
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
