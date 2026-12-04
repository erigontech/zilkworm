// SPDX-License-Identifier: Apache-2.0
// Minimal HTTP/1.1 server with bounded keep-alive.
#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

#include "result.hpp"

namespace zilk::rollup {

struct HttpRequest {
    std::string method;
    std::string path;
    std::map<std::string, std::string> query;
    std::map<std::string, std::string> headers;  // lowercase names
    std::string body;
    uint64_t body_ms = 0;  // first to last body byte
};

struct HttpResponse {
    int status = 200;
    std::string content_type = "application/json";
    std::string body;
};

using HttpHandler = std::function<HttpResponse(const HttpRequest&)>;
// Largest body a path accepts.
using BodyLimit = std::function<size_t(const std::string& path)>;

struct KeepAlive {
    std::chrono::milliseconds idle{5000};
    unsigned max_requests = 100;
};

class HttpServer {
public:
    HttpServer(std::string host, uint16_t port, BodyLimit limit, HttpHandler handler, size_t threads = 32,
               KeepAlive keep_alive = {});
    ~HttpServer();
    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    Result<void> start();
    void stop();
    uint16_t port() const { return port_; }

private:
    void accept_loop();
    void worker_loop();
    void serve(int fd);
    // false: the connection ends; keep: the reply allowed another request.
    bool serve_one(int fd, std::string& buf, bool last, bool* keep);
    bool wait_next(int fd, const std::string& buf);

    std::string host_;
    uint16_t port_;
    BodyLimit limit_;
    HttpHandler handler_;
    size_t threads_;
    KeepAlive keep_alive_;
    std::atomic<size_t> waiting_{0};
    int listen_fd_ = -1;
    std::atomic<bool> stopping_{false};
    std::thread acceptor_;
    std::vector<std::thread> workers_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::queue<int> pending_;
};

inline constexpr size_t kMaxPendingConnections = 64;

// 127.0.0.0/8 or "localhost".
bool is_loopback_host(const std::string& host);

// Host header: 127.0.0.1 or localhost, any port or none.
bool is_local_host_header(const std::string& value);

std::string json_error(const std::string& message);

}  // namespace zilk::rollup
