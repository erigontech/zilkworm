// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "result.hpp"

namespace zilk::rollup {

struct HttpUrl {
    std::string host;
    uint16_t port = 80;
};

Result<HttpUrl> parse_prover_url(std::string_view url);

bool is_loopback_host(std::string_view host);

Result<HttpUrl> check_prover_url(std::string_view url, bool allow_remote);

// Server accepts only a loopback Host.
std::string host_header(const HttpUrl& url);

struct HttpReply {
    int status = 0;
    std::string body;
    bool server_close = false;  // Connection: close, or no Content-Length
};

struct HttpFailure {
    bool connect = false;
    bool stopped = false;
    std::string message;
    bool conn_lost = false;  // EOF or reset before a reply byte
};

struct HttpLimits {
    std::chrono::milliseconds timeout{30000};
    size_t max_body = size_t{1} << 20;
    std::function<bool()> stop;
};

// sent_ms: last request byte to the kernel.
struct HttpTiming {
    uint64_t connect_ms = 0, sent_ms = 0, first_byte_ms = 0, total_ms = 0;
    uint64_t sent_bytes = 0, received_bytes = 0;
    bool reused = false;
};

using HttpHeaders = std::vector<std::pair<std::string, std::string>>;

// One request on a fresh connection, closed after the reply.
std::expected<HttpReply, HttpFailure> http_request(const HttpUrl& url, std::string_view method, std::string_view target,
                                                   std::string_view content_type, std::string_view body,
                                                   const HttpLimits& limits, const HttpHeaders& extra = {},
                                                   HttpTiming* timing = nullptr);

// Thread safe keep-alive pool for one server.
class HttpSessionPool {
public:
    explicit HttpSessionPool(HttpUrl url, size_t max_idle = 2, std::chrono::milliseconds max_idle_age = std::chrono::milliseconds(4000));
    ~HttpSessionPool();
    HttpSessionPool(const HttpSessionPool&) = delete;
    HttpSessionPool& operator=(const HttpSessionPool&) = delete;

    // Retries once if a reused connection was lost.
    std::expected<HttpReply, HttpFailure> request(std::string_view method, std::string_view target, std::string_view content_type,
                                                  std::string_view body, const HttpLimits& limits, const HttpHeaders& extra = {},
                                                  HttpTiming* timing = nullptr);
    void close_idle();
    uint64_t connects() const;

private:
    struct Conn;
    HttpUrl url_;
    size_t max_idle_;
    std::chrono::milliseconds max_age_;
    mutable std::mutex mu_;
    std::vector<std::unique_ptr<Conn>> idle_;
    uint64_t connects_ = 0;
};

}  // namespace zilk::rollup
