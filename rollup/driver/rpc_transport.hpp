// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "witness_source.hpp"

namespace zilk::rollup {

// One JSON-RPC round trip. A transport failure must be reported as WitnessErrorKind::unreachable.
class RpcTransport {
public:
    virtual ~RpcTransport() = default;
    // Returns the raw response body.
    virtual WitnessResult<std::string> call(std::string_view method, std::string_view params_json) = 0;
    virtual void close_idle() {}
};

struct HttpEndpoint {
    std::string host = "127.0.0.1";
    uint16_t port = 18545;
};

// Accepts "http://host:port" with optional trailing slash; no TLS.
WitnessResult<HttpEndpoint> parse_http_url(std::string_view url);

// zilkworm::host::HttpClient (blocking, keep-alive) with a pool of connections; thread safe.
class HttpRpcTransport final : public RpcTransport {
public:
    HttpRpcTransport(HttpEndpoint endpoint, unsigned io_timeout_s = 600);
    ~HttpRpcTransport() override;
    WitnessResult<std::string> call(std::string_view method, std::string_view params_json) override;
    // An idle pooled connection pins one of the node's few HTTP workers until its 30 s timeout.
    void close_idle() override;
    size_t idle_count() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zilk::rollup
