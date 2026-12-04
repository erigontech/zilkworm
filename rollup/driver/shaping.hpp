// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <span>
#include <string>
#include <string_view>

#include <nlohmann/json.hpp>

#include "witness_source.hpp"

namespace zilk::rollup {

// Raw RPC response bodies, as saved by L4/probe_witness.sh in {block,raw_block,witness_raw}.json.
struct RpcResponses {
    std::string block;        // eth_getBlockByNumber
    std::string raw_block;    // debug_getRawBlock or eth_getRawBlockByNumber
    std::string witness_raw;  // debug_executionWitness
};

// Probe-style envelope check; returns the parsed response.
WitnessResult<nlohmann::json> parse_rpc_response(std::string_view method, std::string_view body);

// Facts as the node reports them (unverified).
WitnessResult<BlockFacts> parse_block_facts(std::string_view block_response);

// Facts decoded from the block RLP.
WitnessResult<BlockFacts> facts_from_block_rlp(std::span<const uint8_t> block_rlp);

// The probe's jq shape, compact.
WitnessResult<std::string> shape_witness_json(std::string_view raw_block_response, std::string_view witness_raw_response);

// Block RLP of a raw-block response.
WitnessResult<std::vector<uint8_t>> parse_raw_block(std::string_view raw_block_response);

WitnessResult<std::vector<uint8_t>> convert_to_mfbd(std::string_view witness_json);

// Shape, convert, cross-check facts against the RLP.
WitnessResult<BlockWitness> build_block_witness(const RpcResponses&);

// Same from shaped JSON; empty block_response skips the cross-check.
WitnessResult<BlockWitness> build_block_witness_from_shaped(std::string witness_json, std::string_view block_response);

// Another network already named fails.
WitnessResult<void> label_network(BlockWitness& bw, std::string_view network);

}  // namespace zilk::rollup
