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

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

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

    //! GET routes on the diff port, beside the JSON-RPC body: /witness/<n>
    //! returns the raw MFBD. nullopt is a 404. Never throws: it runs outside the
    //! server's JSON-RPC guard.
    std::optional<GetReply> get(std::string_view target);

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

    HostDb& db_;
    DiffApiConfig cfg_;
    TxPool* pool_{nullptr};
    WitnessSource witness_source_;
    std::mutex mu_;
    std::map<std::string, Prepared> prepared_diffs_;
    uint64_t seq_{0};
    uint64_t prepared_{0}, chunks_{0}, bytes_{0};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
