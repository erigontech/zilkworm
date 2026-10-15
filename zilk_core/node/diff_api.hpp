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

namespace zilkworm::host {

struct DiffApiConfig {
    std::filesystem::path cache_dir;      //!< where prepared diffs are materialised
    size_t max_prepared{4};               //!< prepared diffs kept before the oldest is evicted
    uint64_t max_chunk{4ull << 20};       //!< bytes per chunk call, before hex doubles it
    uint64_t max_range{50'000};           //!< blocks per prepare, so one call cannot pin the node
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
    //! the servers start, like set_txpool.
    using WitnessSource = std::function<std::optional<Bytes>(uint64_t)>;
    void set_witness_source(WitnessSource f) { witness_source_ = std::move(f); }

    //! GET routes on the diff port, beside the JSON-RPC body: /witness/<n>
    //! returns the raw MFBD. nullopt is a 404.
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
