// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "http_server.hpp"

#ifdef HOST_EXEC

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>

#include <zilk_core/node/cl_stamps.hpp>
#include <zilk_core/node/prewake.hpp>
#include <zilk_core/node/thread_pool.hpp>  // cpus::startup
#include <zilk_core/node/jwt.hpp>

namespace zilkworm::host {

namespace {

    constexpr size_t kMaxHeaderBytes = 16 * 1024;
    constexpr size_t kMaxHeaderLines = 64;

    std::string lower(std::string_view s) {
        std::string o{s};
        std::transform(o.begin(), o.end(), o.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return o;
    }

    void set_timeout(int fd, int opt, uint32_t seconds) {
        timeval tv{};
        tv.tv_sec = static_cast<time_t>(seconds);
        ::setsockopt(fd, SOL_SOCKET, opt, &tv, sizeof tv);
    }

    bool write_all(int fd, std::string_view s) {
        size_t sent = 0;
        while (sent < s.size()) {
            const ssize_t n = ::send(fd, s.data() + sent, s.size() - sent, MSG_NOSIGNAL);
            if (n <= 0) return false;
            sent += static_cast<size_t>(n);
        }
        return true;
    }

    std::string response(int code, std::string_view reason, std::string_view body,
                         std::string_view ctype = "application/json") {
        std::string out;
        out.reserve(body.size() + 160);
        out += "HTTP/1.1 ";
        out += std::to_string(code);
        out += ' ';
        out += reason;
        out += "\r\nContent-Type: ";
        out += ctype;
        out += "\r\nContent-Length: ";
        out += std::to_string(body.size());
        out += "\r\nConnection: keep-alive\r\n\r\n";
        out += body;
        return out;
    }

    //! The reason phrase for the statuses a GET route can answer with.
    const char* reason_of(int status) noexcept {
        switch (status) {
            case 200: return "OK";
            case 400: return "Bad Request";
            case 404: return "Not Found";
            case 416: return "Range Not Satisfiable";
            case 501: return "Not Implemented";
            case 503: return "Service Unavailable";
            default: return "Error";
        }
    }

    struct Headers {
        std::string method;
        std::string target;
        //! nullopt => absent; the error cases (duplicate, unparseable, too big)
        //! are reported separately so they cannot be confused with absent.
        std::optional<uint64_t> content_length;
        bool duplicate_length{false};
        bool bad_length{false};
        bool chunked{false};
        std::string authorization;
        bool keep_alive{true};
    };

    bool parse_headers(std::string_view block, Headers& h) {
        size_t pos = block.find("\r\n");
        if (pos == std::string_view::npos) return false;
        const auto request_line = block.substr(0, pos);
        const size_t sp1 = request_line.find(' ');
        if (sp1 == std::string_view::npos) return false;
        const size_t sp2 = request_line.find(' ', sp1 + 1);
        if (sp2 == std::string_view::npos) return false;
        h.method = std::string{request_line.substr(0, sp1)};
        h.target = std::string{request_line.substr(sp1 + 1, sp2 - sp1 - 1)};

        size_t lines = 0;
        pos += 2;
        while (pos < block.size()) {
            const size_t eol = block.find("\r\n", pos);
            if (eol == std::string_view::npos) break;
            if (eol == pos) break;  // end of headers
            if (++lines > kMaxHeaderLines) return false;
            const auto line = block.substr(pos, eol - pos);
            const size_t colon = line.find(':');
            if (colon == std::string_view::npos) return false;
            const auto name = lower(line.substr(0, colon));
            auto value = line.substr(colon + 1);
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) {
                value.remove_prefix(1);
            }

            if (name == "content-length") {
                if (h.content_length.has_value()) {
                    // Last-wins here is a request-smuggling primitive; refuse.
                    h.duplicate_length = true;
                } else {
                    uint64_t v = 0;
                    if (value.empty()) {
                        h.bad_length = true;
                    } else {
                        for (char c : value) {
                            if (c < '0' || c > '9') {
                                h.bad_length = true;
                                break;
                            }
                            if (v > (UINT64_MAX - 9) / 10) {
                                h.bad_length = true;
                                break;
                            }
                            v = v * 10 + static_cast<uint64_t>(c - '0');
                        }
                    }
                    h.content_length = v;
                }
            } else if (name == "transfer-encoding") {
                if (lower(value).find("chunked") != std::string::npos) h.chunked = true;
            } else if (name == "authorization") {
                h.authorization = std::string{value};
            } else if (name == "connection") {
                if (lower(value).find("close") != std::string::npos) h.keep_alive = false;
            }
            pos = eol + 2;
        }
        return true;
    }

    int64_t now_unix() {
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

}  // namespace

HttpServer::HttpServer(ServerConfig cfg, BodyHandler handler)
    : cfg_{std::move(cfg)}, handler_{std::move(handler)} {
    if (cfg_.jwt_secret.has_value()) jwt_key_.emplace(*cfg_.jwt_secret);
}

HttpServer::~HttpServer() { stop(); }

Result<void> HttpServer::start() {
#ifdef __linux__
    // --engine-pin-first-byte's restore target, read here before any of our threads has pinned itself
    // (cpus::startup takes its snapshot at the first caller; a later call may be a pinned thread).
    (void)cpus::startup();
#endif
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return std::unexpected(Error::kUpstream);
    int one = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(cfg_.port);
    if (::inet_pton(AF_INET, cfg_.host.c_str(), &a.sin_addr) != 1) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        return std::unexpected(Error::kUpstream);
    }
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 ||
        ::listen(listen_fd_, 64) != 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        return std::unexpected(Error::kUpstream);
    }
    sockaddr_in bound{};
    socklen_t blen = sizeof bound;
    if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
        bound_port_ = ntohs(bound.sin_port);
    }

    for (size_t i = 0; i < std::max<size_t>(1, cfg_.workers); ++i) {
        workers_.emplace_back([this] { worker_loop(); });
    }
    acceptor_ = std::thread([this] { accept_loop(); });
    return {};
}

void HttpServer::stop() noexcept {
    if (stopping_.exchange(true)) return;
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    cv_.notify_all();
    if (acceptor_.joinable()) acceptor_.join();
    for (auto& w : workers_) {
        if (w.joinable()) w.join();
    }
    workers_.clear();
    std::lock_guard lk{mu_};
    while (!pending_.empty()) {
        ::close(pending_.front());
        pending_.pop();
    }
}

void HttpServer::accept_loop() {
    while (!stopping_.load()) {
        const int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) {
            if (stopping_.load()) return;
            continue;
        }
        {
            std::lock_guard lk{mu_};
            pending_.push(fd);
        }
        cv_.notify_one();
    }
}

void HttpServer::worker_loop() {
    while (true) {
        int fd = -1;
        {
            std::unique_lock lk{mu_};
            cv_.wait(lk, [this] { return stopping_.load() || !pending_.empty(); });
            if (stopping_.load() && pending_.empty()) return;
            if (pending_.empty()) continue;
            fd = pending_.front();
            pending_.pop();
        }
        serve(fd);
        ::close(fd);
    }
}

void HttpServer::serve(int fd) {
    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    // Without a receive timeout a client that announces a body and then stalls
    // pins a worker for good; with four workers that is the whole server.
    set_timeout(fd, SO_RCVTIMEO, cfg_.io_timeout_s);
    set_timeout(fd, SO_SNDTIMEO, cfg_.io_timeout_s);

    std::string buf;                 // the request: headers, then the body
    std::string wire;                // the reply, headers and body, built once and sent once
    auto& stamps = cl_stamps;
#ifdef __linux__
    // --engine-pin-first-byte: the pin a request took, given back once its reply is out. It lives across
    // the connection's requests: a restore that fails keeps `on`, is retried at the next request and in
    // the destructor. The target is the process's startup mask, never one read at pin time: a restore
    // that failed at the last teardown would make that read mask the pinned one, for good.
    struct FirstBytePin {
        bool on{false};
        void give_back() noexcept {
            if (!on) return;
            const cpu_set_t& startup = cpus::startup();
            if (CPU_COUNT(&startup) > 0 && sched_setaffinity(0, sizeof(startup), &startup) == 0) on = false;
        }
        ~FirstBytePin() { give_back(); }
    } first_byte_pin;
    const bool pin_knob_on = cfg_.pin_first_byte != Knob::Off;
    bool pin_decided{false};  // the request's arm and pin: once, at the head bytes that name a newPayload
    const auto pin_request = [&] {
        if (!pin_knob_on || pin_decided) return;
        pin_decided = true;
        const bool arm = cfg_.pin_first_byte == Knob::On ||
                         pin_first_byte_arm(pin_draws_.fetch_add(1, std::memory_order_relaxed));
        if (cfg_.pin_first_byte == Knob::Random) stamps.pin_draw = arm ? 1 : 0;
        if (!arm || cfg_.pin_engine_cpu < 0) return;
        if (first_byte_pin.on) {
            stamps.pin_on = 1;  // a restore that failed left the thread pinned: it is in place
            return;
        }
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(static_cast<size_t>(cfg_.pin_engine_cpu), &set);
        const auto t_pin = ClStamps::clock::now();
        first_byte_pin.on = sched_setaffinity(0, sizeof(set), &set) == 0;
        if (first_byte_pin.on) {
            stamps.pin_on = 1;
            stamps.pin_us = cl_us_between(t_pin, ClStamps::clock::now());
        }
    };
#else
    constexpr bool pin_knob_on = false;
    const auto pin_request = [] {};
#endif
    while (!stopping_.load()) {
#ifdef __linux__
        pin_decided = false;
        first_byte_pin.give_back();  // a restore that failed after the last reply
#endif
        // ---- headers ----
        stamps.first_byte = {};
        stamps.block = 0;                // a reply that never got written leaves no claim
        stamps.pin_draw = 2;
        stamps.pin_on = 0;
        stamps.pin_us = 0;
        bool have_first = !buf.empty();  // a previous request's recv already carried these bytes
        if (have_first) stamps.first_byte = ClStamps::clock::now();
        size_t hdr_end = std::string::npos;
        while (true) {
            hdr_end = buf.find("\r\n\r\n");
            if (hdr_end != std::string::npos) break;
            if (buf.size() > kMaxHeaderBytes) {
                write_all(fd, response(431, "Request Header Fields Too Large", "{}"));
                return;
            }
            char chunk[8192];
            const ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
            if (n <= 0) return;
            if (!have_first) {
                stamps.first_byte = ClStamps::clock::now();
                have_first = true;
            }
            buf.append(chunk, static_cast<size_t>(n));
        }

        Headers h{};
        if (!parse_headers(std::string_view{buf}.substr(0, hdr_end + 2), h)) {
            write_all(fd, response(400, "Bad Request", R"({"error":"malformed request"})"));
            return;
        }
        buf.erase(0, hdr_end + 4);

        if (h.method == "OPTIONS") {
            write_all(fd, response(204, "No Content", ""));
            if (!h.keep_alive) return;
            continue;
        }
        if (h.method == "GET") {
            if (h.target == "/health") {
                write_all(fd, response(200, "OK", R"({"ok":true})"));
            } else if (auto reply = get_handler_ ? get_handler_(h.target)
                                                 : std::optional<GetReply>{};
                       reply) {
                write_all(fd, response(reply->status, reason_of(reply->status), reply->body,
                                       reply->content_type));
            } else {
                write_all(fd, response(404, "Not Found", R"({"error":"not found"})"));
            }
            if (!h.keep_alive) return;
            continue;
        }
        if (h.method != "POST") {
            write_all(fd, response(405, "Method Not Allowed", R"({"error":"use POST"})"));
            return;
        }
        if (h.chunked) {
            // Deliberately unsupported rather than half-supported: a CL never
            // sends one, and a partial dechunker is a smuggling surface.
            write_all(fd, response(411, "Length Required",
                                   R"({"error":"chunked request bodies unsupported"})"));
            return;
        }
        if (h.duplicate_length || h.bad_length) {
            write_all(fd, response(400, "Bad Request", R"({"error":"bad content-length"})"));
            return;
        }
        if (!h.content_length.has_value()) {
            write_all(fd, response(411, "Length Required", R"({"error":"content-length required"})"));
            return;
        }
        // Checked before reserving, so a bogus length cannot make us allocate.
        if (*h.content_length > cfg_.max_body) {
            write_all(fd, response(413, "Payload Too Large", R"({"error":"body too large"})"));
            return;
        }

        // ---- auth ----
        // Headers only: the JWT arrives before the body, so an unauthenticated request
        // never wakes a pool and never gets a body byte read.
        if (jwt_key_.has_value()) {
            std::string_view tok{h.authorization};
            const bool has_bearer = tok.starts_with("Bearer ") || tok.starts_with("bearer ");
            bool ok = false;
            if (has_bearer) {
                tok.remove_prefix(7);
                while (!tok.empty() && tok.front() == ' ') tok.remove_prefix(1);
                ok = jwt_verify(tok, *jwt_key_, now_unix()).has_value();
            }
            if (!ok) {
                auth_failures_.fetch_add(1);
                // No detail in the body: which check failed is information an
                // attacker can use and an operator can get from the log.
                write_all(fd, response(401, "Unauthorized", R"({"error":"unauthorized"})"));
                return;
            }
        }
        stamps.jwt_done = ClStamps::clock::now();

        // --engine-pin-first-byte: the pin is taken in maybe_method, at the body's head bytes that name
        // a newPayload, so its setaffinity hides under the body's receive. Only such a request pins:
        // a getBlobs pool hit hex-encodes megabytes in its handler, beside a running newPayload.
        // Past the head the method is known only after the parse, where the pin hides nothing; such
        // a request runs as without the flag (execute() takes its own pin) and its VALID line has
        // no pin_fb; pin_late counts them, so a CL that moves "method" behind params shows up.
        const size_t want = static_cast<size_t>(*h.content_length);
        buf.reserve(want);
        // --prewake: the first body bytes that name a newPayload, before the body is
        // read and only after the request is authenticated. One wake per request; the
        // header recv often carries the method already. Only the body's head is searched,
        // each byte once (a 16-byte overlap so a needle split across two recvs is still
        // found); an escaped method name (not the CL's) is simply not matched, and params
        // before the method do not prewake.
        constexpr std::string_view kWakeMethod{"engine_newPayloadV"};
        const bool prewake_on = static_cast<bool>(cfg_.on_new_payload_start);
        const bool scan_head = prewake_on || pin_knob_on;
        bool method_seen = false;
        size_t wake_scanned = 0;  // the head's bytes searched so far
        if (prewake_on) prewake_stamp = {};
        //! The literal as the value of "method": a capability list or another member that names it is
        //! not a newPayload request, and must not wake or pin (or burn the random arm's draw).
        const auto names_method = [](std::string_view head, size_t at) {
            constexpr std::string_view kKey{"\"method\""};
            size_t p = at;
            if (p == 0 || head[p - 1] != '"') return false;
            --p;  // the value's opening quote
            const auto skip_ws = [&](size_t& i) {
                while (i > 0 && (head[i - 1] == ' ' || head[i - 1] == '\t' || head[i - 1] == '\r' ||
                                   head[i - 1] == '\n')) {
                    --i;
                }
            };
            skip_ws(p);
            if (p == 0 || head[p - 1] != ':') return false;
            --p;
            skip_ws(p);
            return p >= kKey.size() && head.substr(p - kKey.size(), kKey.size()) == kKey;
        };
        const auto maybe_method = [&] {
            if (!scan_head || method_seen || wake_scanned >= kPrewakeMethodBytes) return;
            // The current request's body only: a pipelined next request's method is not this one's.
            const std::string_view head{buf.data(), std::min({buf.size(), want, kPrewakeMethodBytes})};
            if (wake_scanned >= head.size()) return;
            const size_t from = wake_scanned > kWakeMethod.size() ? wake_scanned - kWakeMethod.size() : 0;
            size_t at = head.find(kWakeMethod, from);
            while (at != std::string_view::npos && !names_method(head, at)) {
                at = head.find(kWakeMethod, at + 1);
            }
            wake_scanned = head.size();
            if (at == std::string_view::npos) return;
            method_seen = true;
            if (prewake_on) cfg_.on_new_payload_start();
            pin_request();  // after the wake: the pin's syscall must not delay it
        };
        maybe_method();
        while (buf.size() < want) {
            char chunk[65536];
            const ssize_t n = ::recv(fd, chunk, sizeof chunk, 0);
            if (n <= 0) return;
            buf.append(chunk, static_cast<size_t>(n));
            maybe_method();
        }
        stamps.body_done = ClStamps::clock::now();
        const size_t extra = buf.size() - want;  // a pipelined next request: normally none
        const std::string_view body{buf.data(), want};
        // --engine-pin-first-byte: a request whose "method" lies past the head (params first, say).
        // It runs unpinned and its line has no pin_fb; counted by pin_late, so a CL switch shows.
        if (pin_knob_on && !method_seen) {
            for (size_t at = body.find(kWakeMethod); at != std::string_view::npos;
                 at = body.find(kWakeMethod, at + 1)) {
                if (names_method(body, at)) {
                    pin_late_.fetch_add(1, std::memory_order_relaxed);
                    break;
                }
            }
        }

        requests_.fetch_add(1);
        std::string out;
        try {
            out = handler_(body);
        } catch (...) {
            // A handler must never take the server down; a malformed request is
            // the CL's problem, an exception here is ours.
            out = R"({"jsonrpc":"2.0","id":null,"error":{"code":-32603,)"
                  R"("message":"internal error"}})";
        }
        const auto t_result = ClStamps::clock::now();  // result ready
        if (extra == 0) {
            buf.clear();
        } else {
            buf.erase(0, want);
        }
        wire.clear();
        wire.reserve(out.size() + 160);
        wire += "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ";
        wire += std::to_string(out.size());
        wire += "\r\nConnection: keep-alive\r\n\r\n";
        wire += out;
        if (!write_all(fd, wire)) return;
        stamps.reply_done = ClStamps::clock::now();
#ifdef __linux__
        // --engine-pin-first-byte: the reply is out; the mask goes back here, off the reply path. A
        // failed restore keeps `on` and is retried at the next request and in the destructor.
        first_byte_pin.give_back();
#endif
        if (stamps.block != 0) {
            // The line asked for this reply: hand its leg to the next request's line.
            stamps.prev_reply_us = cl_us_between(t_result, stamps.reply_done);
            stamps.prev_reply_block = stamps.block;
            stamps.block = 0;
        }
        if (!h.keep_alive) return;
    }
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
