// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "hex.hpp"
#include "public_values.hpp"
#include "result.hpp"

namespace zilk::rollup {

enum class WitnessErrorKind {
    unreachable,   // transport failure (probe exit 3); the only retried kind
    bad_json,      // non-JSON or malformed response (4)
    rpc_error,     // JSON-RPC error object (5)
    null_result,   // unknown block or out of witness window (6)
    no_raw_block,  // neither raw-block method answered (7)
    convert_failed,  // witness JSON to MFBD failed (8)
    not_synced,    // eth_blockNumber is 0 (9)
    bad_input,     // local files missing or malformed
};

std::string_view to_string(WitnessErrorKind);
int probe_exit_code(WitnessErrorKind);  // L4/probe_witness.sh exit code, 10 for bad_input

// Slices to rollup::Error for plain Result<T>.
struct WitnessError : Error {
    WitnessErrorKind kind = WitnessErrorKind::bad_input;
};

template <class T>
using WitnessResult = std::expected<T, WitnessError>;

std::unexpected<WitnessError> witness_fail(WitnessErrorKind kind, std::string message);

// Facts from sources that read the block RLP are RLP-verified.
struct BlockFacts {
    uint64_t number = 0;
    Bytes32 hash{};
    Bytes32 parent_hash{};
    Bytes32 state_root{};
    uint64_t gas_used = 0;
    uint64_t timestamp = 0;
    uint64_t tx_count = 0;
};

struct BlockWitness {
    BlockFacts facts;
    std::string witness_json;  // empty when the source serves MFBD only (a node source)
    std::vector<uint8_t> mfbd;  // always set by the JSON sources
    uint64_t raw_block_bytes = 0;  // 0 when unknown
    double fetch_seconds = 0;
    double wait_seconds = 0;  // part of fetch_seconds spent waiting for the block to appear
    std::string source;  // id of the source that served it, when it differs from the asked one
};

// A node source fills mfbd only; facts come from a header call.
class WitnessSource {
public:
    virtual ~WitnessSource() = default;
    virtual std::string_view id() const = 0;
    // Must be safe to call from several threads.
    virtual WitnessResult<BlockWitness> fetch(uint64_t number) = 0;
    // Number, hash and stateRoot of block n; bad_input when the source cannot give one.
    virtual WitnessResult<BlockRef> header(uint64_t number);
    // True when header() reads the node's current canonical chain, so cached witnesses can be checked for reorgs.
    virtual bool tracks_canonical_chain() const { return false; }
    // Closes idle keep-alive connections; a fetch thread calls it when it runs out of blocks.
    virtual void release_connections() {}
    // Results in block order; at most max_concurrency fetches at once.
    virtual std::vector<WitnessResult<BlockWitness>> fetch_range(uint64_t from, uint64_t to, unsigned max_concurrency);
};

}  // namespace zilk::rollup
