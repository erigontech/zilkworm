// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// HTTP server parser and auth gate (impl unit 10 §10.2, §10.4). Every case here
// is one of the hazards that plan lists.

#include <catch2/catch_test_macros.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/http_server.hpp>
#include <zilk_core/node/jwt.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

//! Send raw bytes, read whatever comes back. Raw on purpose: the point is to
//! send malformed HTTP that no client library would let through.
std::string raw_exchange(uint16_t port, std::string_view request) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    timeval tv{};
    tv.tv_sec = 5;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
        ::close(fd);
        return {};
    }
    size_t sent = 0;
    while (sent < request.size()) {
        const ssize_t n = ::send(fd, request.data() + sent, request.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) break;
        sent += static_cast<size_t>(n);
    }
    std::string out;
    char buf[8192];
    while (true) {
        const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
        if (out.find("\r\n\r\n") != std::string::npos) {
            // Stop once the declared body has arrived.
            const size_t cl = out.find("Content-Length: ");
            if (cl == std::string::npos) break;
            const size_t body = out.find("\r\n\r\n") + 4;
            const size_t want = std::stoul(out.substr(cl + 16));
            if (out.size() - body >= want) break;
        }
    }
    ::close(fd);
    return out;
}

std::string post(std::string_view body, std::string_view extra_headers = {}) {
    std::string r = "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: ";
    r += std::to_string(body.size());
    r += "\r\n";
    r += extra_headers;
    r += "\r\n";
    r += body;
    return r;
}

int status_of(std::string_view resp) {
    if (resp.size() < 12 || !resp.starts_with("HTTP/1.1 ")) return -1;
    return std::stoi(std::string{resp.substr(9, 3)});
}

Bytes make_secret() {
    Bytes s(32, 0);
    for (size_t i = 0; i < 32; ++i) s[i] = static_cast<uint8_t>(i + 3);
    return s;
}

std::string b64url(ByteView in) {
    static constexpr char kAlpha[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    uint32_t acc = 0;
    int bits = 0;
    for (uint8_t c : in) {
        acc = (acc << 8) | c;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out.push_back(kAlpha[(acc >> bits) & 0x3F]);
        }
    }
    if (bits > 0) out.push_back(kAlpha[(acc << (6 - bits)) & 0x3F]);
    return out;
}

std::string bearer(ByteView key) {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    const std::string hdr = R"({"alg":"HS256","typ":"JWT"})";
    const std::string pay = "{\"iat\":" + std::to_string(now) + "}";
    const std::string signing =
        b64url(ByteView{reinterpret_cast<const uint8_t*>(hdr.data()), hdr.size()}) + "." +
        b64url(ByteView{reinterpret_cast<const uint8_t*>(pay.data()), pay.size()});
    uint8_t mac[32];
    hmac_sha256(key, ByteView{reinterpret_cast<const uint8_t*>(signing.data()), signing.size()},
                mac);
    return "Authorization: Bearer " + signing + "." + b64url(ByteView{mac, 32}) + "\r\n";
}

}  // namespace

TEST_CASE("HttpServer rejects the parser hazards", "[node][http]") {
    ServerConfig cfg{};
    cfg.port = 0;  // ephemeral, so parallel test runs cannot collide
    cfg.workers = 2;
    cfg.max_body = 1024;
    HttpServer s{cfg, [](std::string_view b) { return std::string{"{\"echo\":"} +
                                                      std::to_string(b.size()) + "}"; }};
    REQUIRE(s.start().has_value());
    const uint16_t p = s.port();
    REQUIRE(p != 0);

    CHECK(status_of(raw_exchange(p, post("{}"))) == 200);
    CHECK(status_of(raw_exchange(p, "GET /health HTTP/1.1\r\nHost: x\r\n\r\n")) == 200);
    CHECK(status_of(raw_exchange(p, "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n")) == 404);

    // No Content-Length at all.
    CHECK(status_of(raw_exchange(p, "POST / HTTP/1.1\r\nHost: x\r\n\r\n")) == 411);

    // Chunked bodies are refused outright rather than half-parsed: a partial
    // dechunker is a request-smuggling surface.
    CHECK(status_of(raw_exchange(
              p, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")) ==
          411);

    // Two Content-Length headers must be an error, never last-wins.
    CHECK(status_of(raw_exchange(
              p, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}")) ==
          400);

    // Non-numeric and overflowing lengths.
    CHECK(status_of(raw_exchange(
              p, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n")) == 400);
    CHECK(status_of(raw_exchange(
              p, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999999999999\r\n\r\n")) ==
          400);

    // Over max_body must be refused *before* the body is read, so the check
    // cannot be turned into an allocation lever.
    CHECK(status_of(raw_exchange(
              p, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n")) == 413);

    // Header names are case-insensitive.
    CHECK(status_of(raw_exchange(p, "POST / HTTP/1.1\r\nhost: x\r\ncOnTeNt-LeNgTh: 2\r\n\r\n{}")) ==
          200);

    CHECK(status_of(raw_exchange(p, "PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")) ==
          405);

    // A header block that never terminates must be capped, not buffered forever.
    std::string flood = "POST / HTTP/1.1\r\n";
    for (int i = 0; i < 400; ++i) flood += "X-Pad-" + std::to_string(i) + ": aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n";
    const int fl = status_of(raw_exchange(p, flood));
    CHECK((fl == 431 || fl == 400));

    s.stop();
}

TEST_CASE("HttpServer requires a valid bearer token when a secret is set", "[node][http][jwt]") {
    const auto key = make_secret();
    ServerConfig cfg{};
    cfg.port = 0;
    cfg.workers = 2;
    cfg.jwt_secret = key;
    HttpServer s{cfg, [](std::string_view) { return std::string{R"({"ok":true})"}; }};
    REQUIRE(s.start().has_value());
    const uint16_t p = s.port();

    // No header, wrong scheme, garbage token: all 401, and none reach the handler.
    CHECK(status_of(raw_exchange(p, post("{}"))) == 401);
    CHECK(status_of(raw_exchange(p, post("{}", "Authorization: Basic abc\r\n"))) == 401);
    CHECK(status_of(raw_exchange(p, post("{}", "Authorization: Bearer not.a.token\r\n"))) == 401);

    auto wrong = make_secret();
    wrong[0] ^= 0xFF;
    CHECK(status_of(raw_exchange(
              p, post("{}", bearer(ByteView{wrong.data(), wrong.size()})))) == 401);

    CHECK(status_of(raw_exchange(p, post("{}", bearer(ByteView{key.data(), key.size()})))) == 200);

    CHECK(s.auth_failures() == 4);
    CHECK(s.requests() == 1);  // only the authorised one reached the handler
    s.stop();
}

TEST_CASE("HttpServer survives a handler that throws", "[node][http]") {
    ServerConfig cfg{};
    cfg.port = 0;
    cfg.workers = 1;
    HttpServer s{cfg, [](std::string_view) -> std::string { throw std::runtime_error("boom"); }};
    REQUIRE(s.start().has_value());
    const uint16_t p = s.port();
    // A throwing handler must become a JSON-RPC internal error, not a dead
    // worker: with one worker, losing it is losing the server.
    const auto r1 = raw_exchange(p, post("{}"));
    CHECK(status_of(r1) == 200);
    CHECK(r1.find("-32603") != std::string::npos);
    const auto r2 = raw_exchange(p, post("{}"));
    CHECK(status_of(r2) == 200);
    s.stop();
}

TEST_CASE("HttpServer answers a GET route with the status the reply names", "[node][http]") {
    ServerConfig cfg{};
    cfg.port = 0;
    cfg.workers = 1;
    HttpServer s{cfg, [](std::string_view) { return std::string{"{}"}; }};
    // The target reaches the handler whole, query string included: the
    // checkpoint routes parse it themselves.
    s.set_get_handler([](std::string_view target) -> std::optional<GetReply> {
        if (target == "/ok") return GetReply{"application/octet-stream", "abc"};
        if (target == "/range?from=0") return GetReply{"application/json", R"({"error":"x"})", 416};
        if (target == "/bad") return GetReply{"application/json", "{}", 400};
        return std::nullopt;
    });
    REQUIRE(s.start().has_value());
    const uint16_t p = s.port();

    const auto ok = raw_exchange(p, "GET /ok HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(status_of(ok) == 200);  // the default, as before
    CHECK(ok.find("Content-Type: application/octet-stream") != std::string::npos);
    CHECK(ok.ends_with("abc"));
    const auto r416 = raw_exchange(p, "GET /range?from=0 HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(status_of(r416) == 416);
    CHECK(r416.starts_with("HTTP/1.1 416 Range Not Satisfiable\r\n"));
    CHECK(r416.find("Content-Type: application/json") != std::string::npos);
    CHECK(status_of(raw_exchange(p, "GET /bad HTTP/1.1\r\nHost: x\r\n\r\n")) == 400);
    CHECK(status_of(raw_exchange(p, "GET /range HTTP/1.1\r\nHost: x\r\n\r\n")) == 404);  // nullopt, as before
    s.stop();
}

namespace {

int open_conn(uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    timeval tv{};
    tv.tv_sec = 5;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    REQUIRE(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
    return fd;
}

//! One request on a kept-alive connection; the response's status, -1 if closed.
int exchange_on(int fd, std::string_view request) {
    if (::send(fd, request.data(), request.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(request.size())) return -1;
    std::string out;
    char buf[4096];
    while (true) {
        const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
        if (n <= 0) return -1;
        out.append(buf, static_cast<size_t>(n));
        const size_t end = out.find("\r\n\r\n");
        if (end == std::string::npos) continue;
        const size_t cl = out.find("Content-Length: ");
        if (cl == std::string::npos || out.size() - end - 4 >= std::stoul(out.substr(cl + 16))) break;
    }
    return status_of(out);
}

}  // namespace

TEST_CASE("HttpServer: idle keep-alive clients do not starve a new one", "[node][http][keepalive]") {
    ServerConfig cfg{};
    cfg.port = 0;
    cfg.workers = 2;
    cfg.idle_timeout_ms = 2000;
    HttpServer s{cfg, [](std::string_view) { return std::string{"{}"}; }};
    s.set_get_handler([](std::string_view) -> std::optional<GetReply> { return GetReply{"application/octet-stream", "w"}; });
    REQUIRE(s.start().has_value());
    const uint16_t p = s.port();
    const std::string get = "GET /witness/1 HTTP/1.1\r\nHost: x\r\n\r\n";

    // A feeder posting on one connection keeps it: every request is answered on it.
    const int feeder = open_conn(p);
    for (int i = 0; i < 5; ++i) {
        CHECK(exchange_on(feeder, post(R"({"jsonrpc":"2.0","id":1,"method":"x"})")) == 200);
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    ::close(feeder);

    // Four parked keep-alive clients, twice the workers.
    std::vector<int> parked;
    for (int i = 0; i < 4; ++i) {
        const int fd = open_conn(p);
        parked.push_back(fd);
        const auto t = std::chrono::steady_clock::now();
        CHECK(exchange_on(fd, get) == 200);  // the third and fourth wait for a parked one to yield
        CHECK(std::chrono::steady_clock::now() - t < std::chrono::milliseconds{1000});
    }
    const auto t0 = std::chrono::steady_clock::now();
    CHECK(status_of(raw_exchange(p, get)) == 200);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(ms < 1000);  // was the 30 s I/O timeout

    // An idle connection is closed after the idle timeout even with no one waiting.
    const int idle = open_conn(p);
    CHECK(exchange_on(idle, get) == 200);
    std::this_thread::sleep_for(std::chrono::milliseconds{2500});
    char c;
    CHECK(::recv(idle, &c, 1, 0) == 0);
    ::close(idle);
    for (const int fd : parked) ::close(fd);
    s.stop();
}
