// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Backfill execution payloads from a consensus client's beacon API.
//
// Without this a node that falls behind cannot rejoin: the Engine API only ever
// offers the current head, newPayload correctly refuses anything that does not
// extend our head, and a node with no p2p has nowhere else to look. The beacon
// blocks the CL already holds carry the execution payloads, so the client that
// drives us can also be the one that catches us up.

#pragma once

#ifdef HOST_EXEC

#include <optional>
#include <string>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/node/http_client.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

struct ClPayload {
    //! The payload rewritten into the Engine API's shape, so payload_to_block
    //! stays the single place a payload becomes a block.
    std::string engine_json;
    evmc::bytes32 parent_beacon_block_root{};
    //! Absent before Prague; otherwise recomputed from the CL's request lists.
    std::optional<evmc::bytes32> requests_hash{};
    evmc::bytes32 parent_hash{};
    evmc::bytes32 block_hash{};
    uint64_t number{0};
};

class ClFetch {
  public:
    explicit ClFetch(HttpClient::Options o) : http_{std::move(o)} {}

    //! Walk back from the CL's head by parent root until reaching the block
    //! whose parent is `have_hash`, then return what was collected in forward
    //! order.
    //!
    //! Walking by parent root rather than by slot is what makes empty slots a
    //! non-issue: the chain of beacon blocks is dense even where slots are not.
    Result<std::vector<ClPayload>> backfill_after(const evmc::bytes32& have_hash, size_t max);

  private:
    Result<std::string> get(const std::string& path);
    HttpClient http_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
