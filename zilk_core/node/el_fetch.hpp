// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// JSON-RPC calls against another execution client, and the witness -> HostDb
// import. See docs/host-exec/impl/13-el-fetch.md.

#pragma once

#include <string>
#include <vector>

#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/http_client.hpp>

namespace zilkworm::host {

//! A geth/Erigon `debug_executionWitness` response, decoded.
struct ExecutionWitness {
    std::vector<Bytes> state;          //!< trie nodes, RLP
    std::vector<Bytes> codes;          //!< bytecodes
    std::vector<Bytes> keys;           //!< 20-byte addresses and 32-byte slot keys
    std::vector<BlockHeader> headers;  //!< ascending; back() is the parent
};

class ElFetch {
  public:
    explicit ElFetch(HttpClient::Options o) : http_{std::move(o)} {}

    Result<uint64_t> block_number();
    Result<uint64_t> chain_id();
    Result<Bytes> raw_block(uint64_t n);

    //! By hash, which is how a branch the node is not on has to be walked: its
    //! blocks have no canonical number from our side.
    Result<Bytes> raw_block_by_hash(const evmc::bytes32&);
    Result<ExecutionWitness> execution_witness(uint64_t n);

  private:
    Result<std::string> call(std::string_view method, std::string_view params);
    HttpClient http_;
};

//! Counts from an import, for logging and for spotting a witness missing
//! preimages it should have.
struct ImportStats {
    size_t accounts{0};
    size_t slots{0};
    size_t nodes{0};
    size_t codes{0};
    size_t preimage_misses{0};
    //! Path-keyed node rows written (unit 17). Should track `nodes` closely; a
    //! large shortfall means the walk could not reach part of the witness.
    size_t nodes_at{0};
};

//! Rebuild the flat pre-state from a witness and write it into `db`, leaving
//! meta.head at the parent so BlockPipeline will accept the block.
//!
//! Walks the witness trie's leaves and resolves each to an address or slot key
//! through the `keys` preimages -- which Erigon supplies because its state
//! domains are plain-keyed, and geth does not.
Result<ImportStats> import_witness(HostDb& db, const ExecutionWitness&,
                                   const BlockHeader& parent, uint64_t chain_id);

}  // namespace zilkworm::host
