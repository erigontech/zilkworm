// SPDX-License-Identifier: Apache-2.0
// Few-worker keep-alive node stand-in (W1).
#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <functional>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

namespace zilk::rollup::testnode {

class KeepAliveNode {
public:
    // handler: request body to JSON reply body.
    KeepAliveNode(std::function<std::string(const std::string&)> handler, size_t workers, int idle_s, uint16_t port = 0,
                  int poster_ms = 0)
        : handler_(std::move(handler)), idle_s_(idle_s) {
        fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        const int one = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ok_ = ::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0 && ::listen(fd_, 64) == 0;
        socklen_t len = sizeof a;
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &len);
        port_ = ntohs(a.sin_port);
        if (!ok_) return;
        threads_.emplace_back([this] { accept_loop(); });
        for (size_t i = 0; i < workers; ++i) threads_.emplace_back([this] { worker(); });
        // A txfeed-like client: one keep-alive connection, a post every poster_ms.
        if (poster_ms > 0) threads_.emplace_back([this, poster_ms] { poster(poster_ms); });
    }
    ~KeepAliveNode() {
        {
            std::lock_guard lock(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : threads_) t.join();
        ::close(fd_);
        while (!pending_.empty()) {
            ::close(pending_.front());
            pending_.pop();
        }
    }
    bool ok() const { return ok_; }
    uint16_t port() const { return port_; }
    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }
    std::atomic<unsigned> requests{0}, connections{0};

private:
    void accept_loop() {
        while (!stop_) {
            pollfd p{fd_, POLLIN, 0};
            if (::poll(&p, 1, 50) <= 0) continue;
            const int c = ::accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (c < 0) continue;
            ++connections;
            std::lock_guard lock(mu_);
            pending_.push(c);
            cv_.notify_one();
        }
    }
    void worker() {
        for (;;) {
            int c = -1;
            {
                std::unique_lock lock(mu_);
                cv_.wait(lock, [&] { return stop_ || !pending_.empty(); });
                if (stop_) return;
                c = pending_.front();
                pending_.pop();
            }
            serve(c);
            ::close(c);
        }
    }
    // Ends on client close, idle_s without a request, or stop.
    void serve(int c) {
        std::string buf;
        auto idle_until = std::chrono::steady_clock::now() + std::chrono::seconds(idle_s_);
        while (!stop_) {
            const auto he = buf.find("\r\n\r\n");
            if (he != std::string::npos) {
                size_t len = 0;
                for (const char* k : {"Content-Length: ", "content-length: "})
                    if (const auto cl = buf.find(k); cl != std::string::npos && cl < he) len = std::strtoull(buf.c_str() + cl + 16, nullptr, 10);
                if (buf.size() >= he + 4 + len) {
                    const std::string body = buf.substr(he + 4, len);
                    buf.erase(0, he + 4 + len);
                    ++requests;
                    const std::string reply = handler_(body);
                    const std::string http = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                                             std::to_string(reply.size()) + "\r\nConnection: keep-alive\r\n\r\n" + reply;
                    for (size_t off = 0; off < http.size();) {
                        const ssize_t n = ::send(c, http.data() + off, http.size() - off, MSG_NOSIGNAL);
                        if (n <= 0) return;
                        off += static_cast<size_t>(n);
                    }
                    idle_until = std::chrono::steady_clock::now() + std::chrono::seconds(idle_s_);
                    continue;
                }
            }
            if (std::chrono::steady_clock::now() >= idle_until) return;
            pollfd p{c, POLLIN, 0};
            if (::poll(&p, 1, 50) <= 0) continue;
            char tmp[65536];
            const ssize_t n = ::recv(c, tmp, sizeof tmp, 0);
            if (n <= 0) return;
            buf.append(tmp, static_cast<size_t>(n));
        }
    }
    void poster(int every_ms) {
        int c = -1;
        while (!stop_) {
            if (c < 0) {
                c = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
                sockaddr_in a{};
                a.sin_family = AF_INET;
                a.sin_port = htons(port_);
                a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                if (::connect(c, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
                    ::close(c);
                    c = -1;
                }
            }
            if (c >= 0) {
                const std::string body = R"({"jsonrpc":"2.0","method":"z6m_txfeed","params":[],"id":1})";
                const std::string req = "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: " +
                                        std::to_string(body.size()) + "\r\nConnection: keep-alive\r\n\r\n" + body;
                if (::send(c, req.data(), req.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(req.size())) {
                    ::close(c);
                    c = -1;
                } else {
                    // Drain the reply without blocking the loop for long.
                    char tmp[4096];
                    pollfd p{c, POLLIN, 0};
                    if (::poll(&p, 1, every_ms) > 0 && ::recv(c, tmp, sizeof tmp, 0) <= 0) {
                        ::close(c);
                        c = -1;
                    }
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(every_ms));
        }
        if (c >= 0) ::close(c);
    }

    std::function<std::string(const std::string&)> handler_;
    int idle_s_;
    int fd_ = -1;
    uint16_t port_ = 0;
    bool ok_ = false;
    std::atomic<bool> stop_{false};
    std::mutex mu_;
    std::condition_variable cv_;
    std::queue<int> pending_;
    std::vector<std::thread> threads_;
};

}  // namespace zilk::rollup::testnode
