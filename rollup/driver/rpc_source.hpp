// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <chrono>
#include <memory>
#include <vector>

#include "rpc_transport.hpp"
#include "shaping.hpp"
#include "witness_source.hpp"

namespace zilk::rollup {

inline constexpr unsigned kMaxRpcInFlight = 4;  // process-wide, all instances

enum class WitnessMode { node_default, legacy, canonical };  // node_default omits the mode parameter, as the probe does

struct RpcSourceOptions {
    std::string url = "http://127.0.0.1:18545";
    WitnessMode mode = WitnessMode::node_default;
    unsigned max_attempts = 3;  // transport errors only
    std::chrono::milliseconds backoff{250};  // doubled per attempt
    std::chrono::seconds call_deadline{120};  // total budget of one call, retries included
    unsigned io_timeout_s = 0;  // per-recv timeout; 0 derives call_deadline / 2
};

class RpcWitnessSource final : public WitnessSource {
public:
    // Builds an HTTP transport from options.url.
    static WitnessResult<std::unique_ptr<RpcWitnessSource>> open(RpcSourceOptions options);
    // Injected transport (tests, future transports).
    RpcWitnessSource(std::shared_ptr<RpcTransport> transport, RpcSourceOptions options);

    std::string_view id() const override { return "rpc"; }
    WitnessResult<BlockWitness> fetch(uint64_t number) override;
    WitnessResult<BlockRef> header(uint64_t number) override;  // one eth_getBlockByNumber call
    void release_connections() override { transport_->close_idle(); }
    bool tracks_canonical_chain() const override { return true; }

    // eth_blockNumber; not_synced when it is 0.
    WitnessResult<uint64_t> latest_block_number();

    // Process-wide peak of in-flight requests.
    unsigned peak_in_flight() const;

private:
    WitnessResult<std::string> call(std::string_view method, std::string_view params);  // capped and retried
    WitnessResult<nlohmann::json> call_checked(std::string_view method, std::string_view params, std::string* raw);

    std::shared_ptr<RpcTransport> transport_;
    RpcSourceOptions opts_;
};

}  // namespace zilk::rollup
