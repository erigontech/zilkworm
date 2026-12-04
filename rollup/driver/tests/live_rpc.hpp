// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>

#include <nlohmann/json.hpp>

#include "public_values.hpp"
#include "rpc_source.hpp"
#include "rpc_transport.hpp"

namespace zilk::rollup::test {

struct LiveRpc {
    std::string url;
    uint64_t chain_id = 0;
    uint64_t head = 0;
    std::unique_ptr<RpcWitnessSource> source;
};

inline LiveRpc live_rpc_or_skip() {
    LiveRpc l;
    const char* env = std::getenv("ROLLUP_RPC_URL");
    l.url = env != nullptr && *env != '\0' ? env : ROLLUP_RPC_URL;
    auto ep = parse_http_url(l.url);
    INFO("ROLLUP_RPC_URL=" << l.url);
    REQUIRE(ep.has_value());
    HttpRpcTransport probe(*ep, 5);
    auto body = probe.call("eth_chainId", "[]");
    if (!body && body.error().kind == WitnessErrorKind::unreachable)
        SKIP("no RPC endpoint answers at " << l.url << " (" << body.error().message
                                           << "); set ROLLUP_RPC_URL to a synced node");
    INFO("eth_chainId: " << (body ? *body : body.error().message));
    REQUIRE(body.has_value());
    const auto j = nlohmann::json::parse(*body, nullptr, false);
    REQUIRE((j.is_object() && j.contains("result") && j["result"].is_string()));
    const std::string id = j["result"].get<std::string>();
    REQUIRE((id.size() > 2 && id.size() <= 18 && id.compare(0, 2, "0x") == 0 &&
             id.find_first_not_of("0123456789abcdefABCDEF", 2) == std::string::npos));
    l.chain_id = std::stoull(id, nullptr, 16);
    REQUIRE(chain_name_from_id(l.chain_id) != nullptr);
    RpcSourceOptions o;
    o.url = l.url;
    auto src = RpcWitnessSource::open(o);
    REQUIRE(src.has_value());
    auto head = (*src)->latest_block_number();
    if (!head && (head.error().kind == WitnessErrorKind::unreachable || head.error().kind == WitnessErrorKind::not_synced))
        SKIP("RPC endpoint at " << l.url << " has no usable head: " << head.error().message);
    INFO("eth_blockNumber: " << (head ? std::string("ok") : head.error().message));
    REQUIRE(head.has_value());
    l.head = *head;
    l.source = std::move(*src);
    return l;
}

}  // namespace zilk::rollup::test
