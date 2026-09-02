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
//
// **This only reaches back as far as the CL retains full payloads.** Lighthouse
// prunes execution payloads from older beacon blocks and reconstructs them on
// demand by asking the execution layer for the bodies -- so beyond that window
// the CL is asking *us* for what we are trying to get from it, and the request
// fails. Measured on hoodi: the head slot served fine, head-2000 did not.
//
// So this closes a tail, not a large gap. A node far behind needs a peer
// execution client (--catchup-el) or p2p; there is no way around the
// circularity.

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
    uint64_t slot{0};
};

class ClFetch {
  public:
    explicit ClFetch(HttpClient::Options o) : http_{std::move(o)} {}

    //! Execution block number and slot at the CL's head.
    Result<std::pair<uint64_t, uint64_t>> head_block_and_slot();

    //! The beacon slot carrying execution block `number`, or nullopt if it is
    //! beyond the CL's head.
    //!
    //! Found by estimating from the head and correcting, rather than by binary
    //! search: slot minus execution block number is the number of empty slots so
    //! far, which changes slowly, so the first estimate is usually within a few
    //! and converges in two or three probes.
    Result<std::optional<uint64_t>> slot_for_block(uint64_t number);

    //! The payload at `slot`, or nullopt if that slot is empty. Empty slots are
    //! normal and are skipped by walking forward.
    Result<std::optional<ClPayload>> payload_at_slot(uint64_t slot);

    //! HTTP status of the last beacon request. 404 means an empty slot; 500 on
    //! this stack means the CL could not rebuild the payload because its own
    //! execution client is the node doing the asking.
    int last_status() const noexcept { return http_.last_status(); }

  private:
    Result<std::string> get(const std::string& path);
    Result<std::optional<ClPayload>> fetch(const std::string& id);
    HttpClient http_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
