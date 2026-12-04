// SPDX-License-Identifier: Apache-2.0
#include <atomic>
#include <charconv>

#include <zilk_core/node/http_client.hpp>

#include "rpc_transport.hpp"

namespace zilk::rollup {

struct HttpRpcTransport::Impl {
    HttpEndpoint endpoint;
    unsigned io_timeout_s;
    std::mutex mu;
    std::vector<std::unique_ptr<zilkworm::host::HttpClient>> idle;
    std::atomic<uint64_t> next_id{1};
};

WitnessResult<HttpEndpoint> parse_http_url(std::string_view url) {
    constexpr std::string_view scheme = "http://";
    if (!url.starts_with(scheme)) return witness_fail(WitnessErrorKind::bad_input, "RPC url must start with http:// (no TLS): " + std::string(url));
    url.remove_prefix(scheme.size());
    while (!url.empty() && url.back() == '/') url.remove_suffix(1);
    HttpEndpoint ep;
    const auto colon = url.rfind(':');
    if (colon == std::string_view::npos) {
        ep.host = std::string(url);
        ep.port = 80;
    } else {
        ep.host = std::string(url.substr(0, colon));
        const auto ps = url.substr(colon + 1);
        unsigned p = 0;
        const auto [ptr, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), p);
        if (ec != std::errc{} || ptr != ps.data() + ps.size() || p == 0 || p > 65535) {
            return witness_fail(WitnessErrorKind::bad_input, "bad port in RPC url");
        }
        ep.port = static_cast<uint16_t>(p);
    }
    if (ep.host.empty() || ep.host.find('/') != std::string::npos) return witness_fail(WitnessErrorKind::bad_input, "bad host in RPC url");
    return ep;
}

HttpRpcTransport::HttpRpcTransport(HttpEndpoint endpoint, unsigned io_timeout_s) : impl_(new Impl{std::move(endpoint), io_timeout_s, {}, {}, {}}) {}
HttpRpcTransport::~HttpRpcTransport() = default;

void HttpRpcTransport::close_idle() {
    std::vector<std::unique_ptr<zilkworm::host::HttpClient>> drop;
    {
        std::lock_guard lock(impl_->mu);
        drop.swap(impl_->idle);
    }
    for (auto& c : drop) c->close();
}

size_t HttpRpcTransport::idle_count() const {
    std::lock_guard lock(impl_->mu);
    return impl_->idle.size();
}

WitnessResult<std::string> HttpRpcTransport::call(std::string_view method, std::string_view params_json) {
    std::unique_ptr<zilkworm::host::HttpClient> client;
    {
        std::lock_guard lock(impl_->mu);
        if (!impl_->idle.empty()) {
            client = std::move(impl_->idle.back());
            impl_->idle.pop_back();
        }
    }
    if (!client) {
        zilkworm::host::HttpClient::Options o;
        o.host = impl_->endpoint.host;
        o.port = impl_->endpoint.port;
        o.io_timeout_s = impl_->io_timeout_s;
        client = std::make_unique<zilkworm::host::HttpClient>(std::move(o));
    }
    std::string body = R"({"jsonrpc":"2.0","method":")";
    body += method;
    body += R"(","params":)";
    body += params_json;
    body += R"(,"id":)" + std::to_string(impl_->next_id.fetch_add(1)) + "}";
    zilkworm::host::Result<std::string> r = std::unexpected(zilkworm::host::Error::kUpstream);
    try {
        r = client->post_json(body);
    } catch (const std::exception& e) {  // e.g. stoull on a bad Content-Length
        client->close();
        return witness_fail(WitnessErrorKind::bad_json, std::string(method) + ": malformed HTTP response: " + e.what());
    }
    if (!r) {
        client->close();
        return witness_fail(WitnessErrorKind::unreachable, "node unreachable or HTTP failure at " + impl_->endpoint.host + ":" + std::to_string(impl_->endpoint.port) + " (" + std::string(method) + ", HTTP status " + std::to_string(client->last_status()) + ")");
    }
    {
        std::lock_guard lock(impl_->mu);
        impl_->idle.push_back(std::move(client));
    }
    return std::move(*r);
}

}  // namespace zilk::rollup
