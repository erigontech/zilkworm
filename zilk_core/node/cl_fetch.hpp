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

#include <nlohmann/json_fwd.hpp>
#include <evmc/evmc.hpp>
#include <zilk_core/node/http_client.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

struct ClPayload {
    //! The payload rewritten into the Engine API's shape, so payload_to_block
    //! stays the single place a payload becomes a block. The Amsterdam payload
    //! fields -- blockAccessList and slotNumber -- ride it when the CL's
    //! execution payload carries them (they are required members of the Gloas+
    //! ExecutionPayload, which from that fork rides the payload envelope rather
    //! than the beacon block body; before it the keys are absent, which is what
    //! the pre-Amsterdam rebuild wants too).
    std::string engine_json;
    evmc::bytes32 parent_beacon_block_root{};
    //! Absent before Prague; otherwise recomputed from the CL's request lists.
    std::optional<evmc::bytes32> requests_hash{};
    evmc::bytes32 parent_hash{};
    evmc::bytes32 block_hash{};
    uint64_t number{0};
    uint64_t slot{0};
};

//! What the catch-up reads from a consensus client, as an interface so that a test can stand in for the CL (ClFetch is
//! the beacon API over HTTP).
class BeaconSource {
  public:
    virtual ~BeaconSource() = default;

    //! The block at the CL's head, nullopt if it carries no execution payload.
    virtual Result<std::optional<ClPayload>> head_payload() = 0;

    //! The payload at `slot`, or nullopt if that slot is empty. Empty slots are
    //! normal: the caller steps over them (forward when walking the chain, down when searching it).
    virtual Result<std::optional<ClPayload>> payload_at_slot(uint64_t slot) = 0;

    //! The payload of the beacon block with this root (a ClPayload::parent_beacon_block_root), or nullopt if the CL does
    //! not have the block -- which, unlike an empty slot, is a failure for the caller: the root names a block that exists.
    //! A Gloas+ block the CL has but whose envelope it cannot give (never revealed) answers nullopt here too.
    virtual Result<std::optional<ClPayload>> payload_by_root(const evmc::bytes32& root) = 0;

    //! HTTP status of the last beacon request, 0 if there was none or it did not reach the CL. 404 is an empty slot (or a
    //! root the CL does not know), and on a Gloas+ block it is also the answer of the payload-envelope request when the
    //! builder never revealed its payload (cl_fetch.cpp); 500 on this stack means the CL could not rebuild the payload
    //! because its own execution client is the node doing the asking.
    virtual int last_status() const noexcept = 0;

    //! Execution block number and slot at the CL's head.
    Result<std::pair<uint64_t, uint64_t>> head_block_and_slot();

    //! The beacon slot carrying execution block `number`, or nullopt if it is
    //! beyond the CL's head.
    //!
    //! Found by estimating from the head and correcting, rather than by binary
    //! search: slot minus execution block number is the number of empty slots so
    //! far, which changes slowly, so the first estimate is usually within a few
    //! and converges in two or three probes. The estimate is where the block would
    //! be if no slot between it and the head were empty, so it is never below the
    //! block's slot, and every correction moves it DOWN: an empty slot is skipped
    //! downward, to the nearest block below, never forward. (It used to step forward
    //! over an empty slot, find a later block, correct back to the same empty slot,
    //! and fail after twelve probes whenever the block sat before an empty slot --
    //! which is exactly where a reorg leaves one.)
    Result<std::optional<uint64_t>> slot_for_block(uint64_t number);
};

class ClFetch final : public BeaconSource {
  public:
    explicit ClFetch(HttpClient::Options o) : http_{std::move(o)} {}

    Result<std::optional<ClPayload>> head_payload() override;
    Result<std::optional<ClPayload>> payload_at_slot(uint64_t slot) override;
    Result<std::optional<ClPayload>> payload_by_root(const evmc::bytes32& root) override;
    int last_status() const noexcept override { return http_.last_status(); }

  private:
    Result<std::string> get(const std::string& path);
    //! The block at `id`, by slot, by "head", or by beacon block root.
    //! `block_root` is that root when the caller asked by root (and nullopt on
    //! a slot or the head, where no root is known yet): it is what the payload
    //! envelope's own beacon_block_root is checked against.
    Result<std::optional<ClPayload>> fetch(const std::string& id,
                                           const std::optional<evmc::bytes32>& block_root);
    //! A Gloas+ body's payload: the execution payload envelope of the same
    //! block (see the note in cl_fetch.cpp's fetch). `msg` is the beacon block's
    //! message, whose parent_root the envelope has to agree with.
    Result<std::optional<ClPayload>> fetch_envelope(const std::string& id, const nlohmann::json& msg,
                                                    const std::optional<evmc::bytes32>& block_root);
    HttpClient http_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
