// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "rpc_transport.hpp"
#include "witness_source.hpp"

namespace zilk::rollup {

inline constexpr const char* kDefaultNodeUrl = "http://127.0.0.1:18572";

struct MfbdFacts {
    BlockFacts block;
    BlockRef parent;  // last ancestor header, checked against block.parent_hash
};

// Facts of the one block in an MFBD envelope, from its own block RLP and ancestor headers.
WitnessResult<MfbdFacts> mfbd_facts(std::span<const uint8_t> mfbd);

struct NodeSourceOptions {
    std::string url = kDefaultNodeUrl;
    unsigned max_attempts = 3;  // transport errors only
    std::chrono::milliseconds backoff{250};  // doubled per attempt
    std::chrono::seconds call_deadline{120};
    unsigned io_timeout_s = 0;  // 0 derives call_deadline / 2
};

// Witnesses from z6m_node's z6m_getWitness; no Erigon call is made.
class NodeWitnessSource final : public WitnessSource {
public:
    static WitnessResult<std::unique_ptr<NodeWitnessSource>> open(NodeSourceOptions options);
    NodeWitnessSource(std::shared_ptr<RpcTransport> transport, NodeSourceOptions options);

    std::string_view id() const override { return "node"; }
    WitnessResult<BlockWitness> fetch(uint64_t number) override;
    // From a witness already fetched (the block or its child), else fetched from the node.
    WitnessResult<BlockRef> header(uint64_t number) override;

private:
    WitnessResult<std::string> call(std::string_view method, std::string_view params);
    void remember(const MfbdFacts& f);

    std::shared_ptr<RpcTransport> transport_;
    NodeSourceOptions opts_;
    std::mutex mu_;
    std::map<uint64_t, BlockRef> refs_;
};

}  // namespace zilk::rollup
