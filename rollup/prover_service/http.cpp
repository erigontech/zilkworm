// SPDX-License-Identifier: Apache-2.0
#include "http.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <deque>
#include <new>

#include <nlohmann/json.hpp>

namespace zilk::rollup {
namespace {

using Steady = std::chrono::steady_clock;

constexpr size_t kMaxHeader = 64 * 1024;
constexpr auto kHeaderDeadline = std::chrono::seconds(10);
constexpr auto kBodyFloor = std::chrono::seconds(30);
constexpr size_t kBodyRate = 1 << 20;  // per second, after the floor
constexpr size_t kMinBodyRate = 256 * 1024;
constexpr int64_t kMinRateGraceMs = 10000;
constexpr size_t kMaxReserve = 64u << 20;

const char* reason(int status) {
    switch (status) {
        case 100: return "Continue";
        case 200: return "OK";
        case 202: return "Accepted";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 408: return "Request Timeout";
        case 409: return "Conflict";
        case 411: return "Length Required";
        case 413: return "Content Too Large";
        case 415: return "Unsupported Media Type";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 503: return "Service Unavailable";
        default: return "Status";
    }
}

bool send_all(int fd, std::string_view data) {
    while (!data.empty()) {
        const ssize_t n = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        data.remove_prefix(static_cast<size_t>(n));
    }
    return true;
}

bool respond(int fd, const HttpResponse& r, const KeepAlive* keep = nullptr) {
    std::string head = "HTTP/1.1 " + std::to_string(r.status) + " " + reason(r.status) + "\r\n";
    head += "Content-Type: " + r.content_type + "\r\n";
    head += "Content-Length: " + std::to_string(r.body.size()) + "\r\n";
    if (keep)
        head += "Connection: keep-alive\r\nKeep-Alive: timeout=" + std::to_string(keep->idle.count() / 1000) + ", max=" +
                std::to_string(keep->max_requests) + "\r\n\r\n";
    else
        head += "Connection: close\r\n\r\n";
    return send_all(fd, head) && send_all(fd, r.body);
}

HttpResponse error_response(int status, const std::string& m) { return {status, "application/json", json_error(m)}; }

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
    return std::string(s);
}

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string url_decode(std::string_view s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size() && hex_digit(s[i + 1]) >= 0 && hex_digit(s[i + 2]) >= 0) {
            out.push_back(static_cast<char>(hex_digit(s[i + 1]) * 16 + hex_digit(s[i + 2])));
            i += 2;
        } else {
            out.push_back(s[i] == '+' ? ' ' : s[i]);
        }
    }
    return out;
}

enum class Recv { ok, closed, timeout, stopped };

Recv recv_some(int fd, char* buf, size_t cap, Steady::time_point deadline, const std::atomic<bool>& stopping, size_t* got) {
    for (;;) {
        if (stopping) return Recv::stopped;
        const auto now = Steady::now();
        if (now >= deadline) return Recv::timeout;
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        pollfd p{fd, POLLIN, 0};
        const int r = ::poll(&p, 1, static_cast<int>(std::min<long long>(left, 100)));
        if (r < 0 && errno != EINTR) return Recv::closed;
        if (r <= 0) continue;
        const ssize_t n = ::recv(fd, buf, cap, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) return Recv::closed;
        *got = static_cast<size_t>(n);
        return Recv::ok;
    }
}

}  // namespace

std::string json_error(const std::string& message) {
    return nlohmann::json{{"error", message}}.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace) + "\n";
}

bool is_loopback_host(const std::string& host) {
    if (host == "localhost") return true;
    in_addr a{};
    if (inet_pton(AF_INET, host.c_str(), &a) != 1) return false;
    return (ntohl(a.s_addr) >> 24) == 127;
}

bool is_local_host_header(const std::string& value) {
    const std::string v = lower(value);
    std::string_view host = v;
    if (const auto colon = host.find(':'); colon != std::string_view::npos) {
        const std::string_view port = host.substr(colon + 1);
        if (port.empty() || port.size() > 5 || !std::all_of(port.begin(), port.end(), [](char c) { return c >= '0' && c <= '9'; }))
            return false;
        host = host.substr(0, colon);
    }
    return host == "127.0.0.1" || host == "localhost";
}

HttpServer::HttpServer(std::string host, uint16_t port, BodyLimit limit, HttpHandler handler, size_t threads, KeepAlive keep_alive)
    : host_(std::move(host)), port_(port), limit_(std::move(limit)), handler_(std::move(handler)), threads_(threads),
      keep_alive_(keep_alive) {}

HttpServer::~HttpServer() { stop(); }

Result<void> HttpServer::start() {
    if (!is_loopback_host(host_)) return fail("refusing to listen on non-loopback address '" + host_ + "'");
    const std::string ip = host_ == "localhost" ? "127.0.0.1" : host_;
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) return fail(std::string("socket: ") + std::strerror(errno));
    const int one = 1;
    setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port_);
    inet_pton(AF_INET, ip.c_str(), &addr.sin_addr);
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || ::listen(listen_fd_, 64) != 0) {
        const std::string e = std::strerror(errno);
        ::close(listen_fd_);
        listen_fd_ = -1;
        return fail("cannot listen on " + ip + ":" + std::to_string(port_) + ": " + e);
    }
    socklen_t len = sizeof addr;
    getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len);
    port_ = ntohs(addr.sin_port);
    for (size_t i = 0; i < threads_; ++i) workers_.emplace_back([this] { worker_loop(); });
    acceptor_ = std::thread([this] { accept_loop(); });
    return {};
}

void HttpServer::stop() {
    {
        std::lock_guard lock(mu_);
        if (stopping_.exchange(true)) return;
    }
    cv_.notify_all();
    if (acceptor_.joinable()) acceptor_.join();
    if (listen_fd_ >= 0) ::close(listen_fd_);
    listen_fd_ = -1;
    for (auto& w : workers_)
        if (w.joinable()) w.join();
    while (!pending_.empty()) {
        ::close(pending_.front());
        pending_.pop();
    }
}

void HttpServer::accept_loop() {
    while (!stopping_) {
        pollfd p{listen_fd_, POLLIN, 0};
        if (::poll(&p, 1, 100) <= 0) continue;
        const int fd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) continue;
        timeval tv{10, 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        bool queued = false;
        {
            std::lock_guard lock(mu_);
            if (pending_.size() < kMaxPendingConnections) {
                pending_.push(fd);
                waiting_.store(pending_.size());
                queued = true;
            }
        }
        if (queued) {
            cv_.notify_one();
        } else {
            respond(fd, error_response(503, "too many pending connections"));
            ::close(fd);
        }
    }
}

void HttpServer::worker_loop() {
    for (;;) {
        int fd = -1;
        {
            std::unique_lock lock(mu_);
            cv_.wait(lock, [&] { return stopping_ || !pending_.empty(); });
            if (stopping_ || pending_.empty()) return;
            fd = pending_.front();
            pending_.pop();
            waiting_.store(pending_.size());
        }
        try {
            serve(fd);
        } catch (const std::bad_alloc&) {
            respond(fd, error_response(503, "out of memory"));
        } catch (const std::exception& e) {
            respond(fd, error_response(500, std::string("internal error: ") + e.what()));
        } catch (...) {
            respond(fd, error_response(500, "internal error"));
        }
        ::close(fd);
    }
}

bool HttpServer::wait_next(int fd, const std::string& buf) {
    if (!buf.empty()) return true;
    const auto deadline = Steady::now() + keep_alive_.idle;
    while (!stopping_) {
        const auto now = Steady::now();
        if (now >= deadline) return false;
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        const bool others = waiting_.load() > 0;
        pollfd p{fd, POLLIN, 0};
        const int r = ::poll(&p, 1, others ? 0 : static_cast<int>(std::min<long long>(left, 50)));
        if (r < 0 && errno != EINTR) return false;
        if (r > 0) return true;
        // Yield only an idle connection.
        if (others) return false;
    }
    return false;
}

void HttpServer::serve(int fd) {
    std::string buf;
    for (unsigned n = 1;; ++n) {
        if (n > 1 && !wait_next(fd, buf)) return;
        bool keep = false;
        if (!serve_one(fd, buf, n >= keep_alive_.max_requests, &keep) || !keep) return;
    }
}

bool HttpServer::serve_one(int fd, std::string& buf, bool last, bool* keep) {
    *keep = false;
    size_t header_end = std::string::npos;
    char chunk[65536];
    auto close_with = [&](int status, const std::string& m) {
        respond(fd, error_response(status, m));
        return false;
    };
    const auto header_deadline = Steady::now() + kHeaderDeadline;
    while ((header_end = buf.find("\r\n\r\n")) == std::string::npos) {
        if (buf.size() > kMaxHeader) return close_with(413, "request header too large");
        size_t n = 0;
        const Recv r = recv_some(fd, chunk, sizeof chunk, header_deadline, stopping_, &n);
        if (r == Recv::timeout) return close_with(408, "request header not received in time");
        if (r == Recv::stopped) return close_with(503, "server is stopping");
        if (r != Recv::ok) return false;
        buf.append(chunk, n);
    }
    if (header_end > kMaxHeader) return close_with(413, "request header too large");
    HttpRequest req;
    const std::string_view head(buf.data(), header_end);
    const size_t line_end = head.find("\r\n");
    const std::string_view line = head.substr(0, line_end);
    const size_t sp1 = line.find(' '), sp2 = line.rfind(' ');
    if (sp1 == std::string_view::npos || sp2 == sp1 || !line.substr(sp2 + 1).starts_with("HTTP/1."))
        return close_with(400, "malformed request line");
    const bool http11 = line.substr(sp2 + 1) == "HTTP/1.1";
    req.method = std::string(line.substr(0, sp1));
    const std::string_view target = line.substr(sp1 + 1, sp2 - sp1 - 1);
    const size_t q = target.find('?');
    req.path = url_decode(target.substr(0, q));
    if (q != std::string_view::npos) {
        std::string_view rest = target.substr(q + 1);
        while (!rest.empty()) {
            const size_t amp = rest.find('&');
            const std::string_view kv = rest.substr(0, amp);
            const size_t eq = kv.find('=');
            if (!kv.empty()) req.query[url_decode(kv.substr(0, eq))] = eq == std::string_view::npos ? "" : url_decode(kv.substr(eq + 1));
            if (amp == std::string_view::npos) break;
            rest.remove_prefix(amp + 1);
        }
    }
    std::string_view rest = line_end == std::string_view::npos ? std::string_view() : head.substr(line_end + 2);
    while (!rest.empty()) {
        const size_t e = rest.find("\r\n");
        const std::string_view h = rest.substr(0, e);
        const size_t colon = h.find(':');
        if (colon != std::string_view::npos) {
            const std::string name = lower(std::string(h.substr(0, colon)));
            if ((name == "content-length" || name == "host") && req.headers.contains(name))
                return close_with(400, "repeated " + name + " header");
            req.headers[name] = trim(h.substr(colon + 1));
        }
        if (e == std::string_view::npos) break;
        rest.remove_prefix(e + 2);
    }
    auto it_host = req.headers.find("host");
    if (it_host == req.headers.end() || !is_local_host_header(it_host->second))
        return close_with(400, "Host must be 127.0.0.1 or localhost");
    if (req.headers.contains("transfer-encoding")) return close_with(501, "chunked bodies are not supported");
    size_t length = 0;
    if (auto it = req.headers.find("content-length"); it != req.headers.end()) {
        const std::string& v = it->second;
        if (v.empty() || v.size() > 15 || !std::all_of(v.begin(), v.end(), [](unsigned char c) { return std::isdigit(c); }))
            return close_with(400, "bad Content-Length");
        length = std::stoull(v);
    } else if (req.method == "POST" || req.method == "PUT") {
        return close_with(411, req.method + " needs Content-Length");
    }
    const size_t limit = limit_ ? limit_(req.path) : 0;
    if (length > limit)
        return close_with(413, "body of " + std::to_string(length) + " bytes exceeds the limit of " + std::to_string(limit) + " for " +
                                   req.path);
    if (auto it = req.headers.find("expect"); it != req.headers.end() && lower(it->second) == "100-continue")
        if (!send_all(fd, "HTTP/1.1 100 Continue\r\n\r\n")) return false;
    const std::string conn = req.headers.contains("connection") ? lower(req.headers.at("connection")) : "";
    const bool wants_keep = http11 ? conn.find("close") == std::string::npos : conn.find("keep-alive") != std::string::npos;
    std::string after = buf.substr(header_end + 4);
    if (after.size() > length) {
        req.body = after.substr(0, length);
        buf = after.substr(length);
    } else {
        req.body = std::move(after);
        buf.clear();
    }
    req.body.reserve(std::min<size_t>(length, kMaxReserve));
    const auto body_t0 = Steady::now();
    const auto body_deadline = body_t0 + kBodyFloor + std::chrono::seconds(length / kBodyRate);
    std::deque<std::pair<Steady::time_point, size_t>> marks{{body_t0, req.body.size()}};
    const auto window = std::chrono::milliseconds(kMinRateGraceMs);
    while (req.body.size() < length) {
        size_t n = 0;
        const auto now = Steady::now();
        while (marks.size() > 1 && now - marks[1].first >= window) marks.pop_front();
        if (now - marks.front().first >= window) {
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - marks.front().first).count();
            if ((req.body.size() - marks.front().second) * 1000 / static_cast<size_t>(ms) < kMinBodyRate)
                return close_with(408, "request body arrives slower than 256 KiB/s");
        }
        marks.emplace_back(now, req.body.size());
        const auto slice = std::min(body_deadline, now + std::chrono::seconds(1));
        const Recv r = recv_some(fd, chunk, std::min(sizeof chunk, length - req.body.size()), slice, stopping_, &n);
        if (r == Recv::timeout && Steady::now() < body_deadline) continue;
        if (r == Recv::timeout) return close_with(408, "request body not received in time");
        if (r == Recv::stopped) return close_with(503, "server is stopping");
        if (r != Recv::ok) return false;
        req.body.append(chunk, n);
    }
    req.body_ms = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Steady::now() - body_t0).count());
    const HttpResponse resp = handler_(req);
    *keep = wants_keep && !last && !stopping_;
    return respond(fd, resp, *keep ? &keep_alive_ : nullptr);
}

}  // namespace zilk::rollup
