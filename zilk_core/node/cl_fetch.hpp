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
#include <utility>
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

//! Whether a beacon API version label names a fork whose block body carries its execution payload (or its payload header,
//! blinded) itself, rather than a bid with the payload in an envelope. A label this does not know is read as Gloas+.
bool is_pre_gloas_label(const std::string& version);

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

    //! Which request `last_status()` is about, since one status now answers for
    //! two routes: the status of a block request and that of the same block's
    //! execution payload envelope mean different things (a 404 on the first is a
    //! block the CL has not got, on the second a block it has with no payload
    //! for it), and a message that does not say which is a message that blames
    //! the wrong client.
    struct LastAnswer {
        std::string version;       //!< the block response's own fork label, "" when no block was read
        bool on_envelope{false};   //!< the last request was that block's payload envelope
    };

    //! The last answer, as described above. A source that does not read beacon
    //! blocks (a blinded-block source, a test's stand-in) says nothing, and the
    //! caller describes it as it always did.
    virtual LastAnswer last_answer() const { return {}; }

    //! The root of the parent of the beacon block with this root, and nothing
    //! else: what it takes to step OVER a Gloas+ beacon block whose payload the
    //! builder never revealed. Such a slot has a beacon block and no execution
    //! payload -- `payload_by_root` answers nullopt for it, like for a block the
    //! CL has not got -- and the chain does not stop there: the child proceeds
    //! from the last payload that WAS revealed, so the walk past it needs the
    //! block's place in the chain, not its payload. nullopt when the CL has no
    //! such block, or when the block is one whose payload belongs in its own
    //! body (a pre-Gloas or pre-merge block): that is not a slot to step over,
    //! it is a block the source cannot read.
    virtual Result<std::optional<evmc::bytes32>> beacon_parent_root(const evmc::bytes32& /*root*/) {
        return std::optional<evmc::bytes32>{};
    }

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
    LastAnswer last_answer() const override { return last_; }
    Result<std::optional<evmc::bytes32>> beacon_parent_root(const evmc::bytes32& root) override;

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
    //! message, whose parent_root the envelope has to agree with, and whose bid
    //! is what the envelope's payload has to be the payload of.
    Result<std::optional<ClPayload>> fetch_envelope(const std::string& id, const nlohmann::json& msg,
                                                    const std::optional<evmc::bytes32>& block_root);
    HttpClient http_;
    //! What the last request was, for `last_answer()`: written by `fetch` and
    //! `fetch_envelope` beside the request they make, and read by the caller
    //! only together with `last_status()`, from the same thread that made it.
    LastAnswer last_;
    //! The block root and the parent_root of the beacon block that the last `fetch` found payload-less on a Gloas+ fork
    //! (its envelope answered 404), for `beacon_parent_root` to answer from instead of asking for the block again.
    //! Dropped by the next `fetch` and when used. Same thread as `last_`.
    std::optional<std::pair<evmc::bytes32, evmc::bytes32>> stepover_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
