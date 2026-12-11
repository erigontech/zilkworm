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
#ifdef __linux__
#include <sched.h>
#endif

#include <chrono>
#include <mutex>
#include <string>
#include <thread>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/cl_stamps.hpp>
#include <zilk_core/node/prewake.hpp>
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

TEST_CASE("HttpServer wakes once, before the handler, at a newPayload request's first bytes",
          "[node][http][prewake]") {
    std::atomic<int> wakes{0};
    PrewakeStamp seen{};
    int handler_calls = 0;
    bool woke_before_handler = false;
    ServerConfig cfg{};
    cfg.port = 0;
    cfg.workers = 1;  // one connection, one worker: the stamp is that thread's
    cfg.on_new_payload_start = [&wakes] {
        ++wakes;
        prewake_stamp = {1, 1, 7, std::chrono::steady_clock::now()};  // what Prewake::request_start leaves
    };
    HttpServer s{cfg, [&](std::string_view) {
        if (handler_calls++ == 0) {
            woke_before_handler = wakes.load() == 1;
            seen = prewake_stamp;
        }
        return std::string{"{}"};
    }};
    REQUIRE(s.start().has_value());
    const std::string body{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV4","params":[]})"};
    CHECK(status_of(raw_exchange(s.port(), post(body))) == 200);
    CHECK(wakes.load() == 1);
    CHECK(status_of(raw_exchange(
              s.port(), post(R"({"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]})"))) == 200);
    CHECK(wakes.load() == 1);  // another method does not wake
    s.stop();
    CHECK(woke_before_handler);
    CHECK(seen.mode == 1);
    CHECK(seen.on == 1);
    CHECK(seen.woken == 7);
}

TEST_CASE("HttpServer wakes no pool for an unauthenticated newPayload request", "[node][http][prewake][jwt]") {
    std::atomic<int> wakes{0};
    const auto key = make_secret();
    ServerConfig cfg{};
    cfg.port = 0;
    cfg.workers = 1;
    cfg.jwt_secret = key;
    cfg.on_new_payload_start = [&wakes] { ++wakes; };
    HttpServer s{cfg, [](std::string_view) { return std::string{"{}"}; }};
    REQUIRE(s.start().has_value());
    const std::string body{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV4","params":[]})"};
    CHECK(status_of(raw_exchange(s.port(), post(body))) == 401);
    CHECK(wakes.load() == 0);  // the headers say who is calling: no body, no wake
    CHECK(status_of(raw_exchange(s.port(), post(body, bearer(ByteView{key.data(), key.size()})))) == 200);
    CHECK(wakes.load() == 1);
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

TEST_CASE("HttpServer stamps the request's legs and hands the reply leg to the next line",
          "[node][http]") {
    struct Seen {
        int calls{0};
        bool stamped{false}, ordered{false}, jwt_seen{false};
        uint64_t reply_block{0};
        uint32_t reply_us{0};
    } seen;
    std::mutex mu;  // the handler runs on the worker, the checks here
    const auto key = make_secret();
    ServerConfig cfg{};
    cfg.port = 0;
    cfg.workers = 1;  // one connection, one worker: the stamps are that thread's
    cfg.jwt_secret = key;
    HttpServer s{cfg, [&seen, &mu](std::string_view) {
        auto& st = cl_stamps;
        const std::lock_guard lk{mu};
        if (seen.calls++ == 0) {
            seen.stamped = st.first_byte != ClStamps::clock::time_point{};
            // The JWT is checked from the headers: its stamp precedes the body's read.
            seen.ordered = st.first_byte <= st.jwt_done && st.jwt_done <= st.body_done;
            seen.jwt_seen = st.jwt_done > st.first_byte;
            st.block = 7;  // this reply is block 7's
        } else {
            seen.reply_block = st.prev_reply_block;
            seen.reply_us = st.prev_reply_us;
        }
        return std::string{"{}"};
    }};
    REQUIRE(s.start().has_value());

    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(s.port());
    ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    timeval tv{};
    tv.tv_sec = 5;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    REQUIRE(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
    const auto exchange = [fd](const std::string& req) {
        size_t sent = 0;
        while (sent < req.size()) {
            const ssize_t n = ::send(fd, req.data() + sent, req.size() - sent, MSG_NOSIGNAL);
            if (n <= 0) return std::string{};
            sent += static_cast<size_t>(n);
        }
        std::string out;
        char buf[4096];
        while (true) {
            const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
            if (n <= 0) break;
            out.append(buf, static_cast<size_t>(n));
            if (const size_t hdr = out.find("\r\n\r\n"); hdr != std::string::npos) {
                const size_t cl = out.find("Content-Length: ");
                if (cl == std::string::npos) break;
                if (out.size() - (hdr + 4) >= std::stoul(out.substr(cl + 16))) break;
            }
        }
        return out;
    };
    const auto req = post("{}", bearer(ByteView{key.data(), key.size()}));
    CHECK(status_of(exchange(req)) == 200);
    CHECK(status_of(exchange(req)) == 200);  // same connection: the same worker, the next line
    ::close(fd);

    {
        const std::lock_guard lk{mu};
        CHECK(seen.calls == 2);
        CHECK(seen.stamped);
        CHECK(seen.ordered);
        CHECK(seen.jwt_seen);
        CHECK(seen.reply_block == 7);
        CHECK(seen.reply_us < 1'000'000);
    }
    s.stop();
}

TEST_CASE("HttpServer pins the worker at the request's first body byte and gives the mask back after the reply",
          "[node][http]") {
#ifndef __linux__
    SUCCEED("no CPU affinity off Linux");
#else
    cpu_set_t startup;
    REQUIRE(sched_getaffinity(0, sizeof(startup), &startup) == 0);
    if (CPU_COUNT(&startup) < 2) {
        SUCCEED("one CPU: nothing to pin away from");
        return;
    }
    int engine_cpu = -1;
    for (int c = 0; c < CPU_SETSIZE && engine_cpu < 0; ++c) {
        if (CPU_ISSET(static_cast<size_t>(c), &startup)) engine_cpu = c;
    }
    // The cases that need a real pin are skipped where this process cannot take one.
    cpu_set_t one;
    CPU_ZERO(&one);
    CPU_SET(static_cast<size_t>(engine_cpu), &one);
    cpu_set_t saved;
    REQUIRE(sched_getaffinity(0, sizeof(saved), &saved) == 0);
    if (sched_setaffinity(0, sizeof(one), &one) != 0) {
        SUCCEED("this process cannot be pinned");
        return;
    }
    (void)sched_setaffinity(0, sizeof(saved), &saved);

    struct Seen {
        int calls{0}, pinned{0}, unpinned{0}, bad{0}, coin_bad{0}, threw{0}, other{0}, other_ok{0};
        int caps{0}, caps_ok{0}, late{0}, late_ok{0};
    } seen;
    // One worker, one connection: the mask a request leaves is the next request's entry. The handler
    // reads the mask it was called under and the arm the server drew (cl_stamps), and throws once on a
    // pinned request: the reply is the internal-error one and the mask must still come back.
    ServerConfig cfg{};
    cfg.port = 0;
    cfg.workers = 1;
    cfg.pin_first_byte = Knob::Random;
    cfg.pin_engine_cpu = engine_cpu;
    HttpServer s{cfg, [&seen, &startup, engine_cpu](std::string_view body) {
        cpu_set_t mask;
        const bool got = sched_getaffinity(0, sizeof(mask), &mask) == 0;
        const size_t method_at = body.find("engine_newPayloadV");
        if (body.find("engine_exchangeCapabilities") != std::string_view::npos) {
            // A capability list that names engine_newPayloadV4 is not a newPayload request: no draw,
            // no pin -- the head scan matches "method"'s value, not the literal.
            ++seen.caps;
            if (cl_stamps.pin_draw == 2 && got && CPU_COUNT(&mask) == CPU_COUNT(&startup)) ++seen.caps_ok;
            return std::string{"{}"};
        }
        if (method_at == std::string_view::npos) {
            // Another method: no draw and the worker's own mask -- a getBlobs pool hit must not
            // hex-encode its megabytes on the engine's CPU.
            ++seen.other;
            if (cl_stamps.pin_draw == 2 && got && CPU_COUNT(&mask) == CPU_COUNT(&startup)) ++seen.other_ok;
            return std::string{"{}"};
        }
        if (method_at > 4096) {
            // "method" past the head (params first): unpinned, no draw, and pin_late counts it.
            ++seen.late;
            if (cl_stamps.pin_draw == 2 && got && CPU_COUNT(&mask) == CPU_COUNT(&startup)) ++seen.late_ok;
            return std::string{"{}"};
        }
        const int call = seen.calls++;
        if (cl_stamps.pin_draw != (pin_first_byte_arm(static_cast<uint64_t>(call)) ? 1 : 0)) {
            ++seen.coin_bad;  // the arm the handler sees is this POST's own draw
        }
        if (cl_stamps.pin_draw == 1) {
            if (got && CPU_COUNT(&mask) == 1 && CPU_ISSET(static_cast<size_t>(engine_cpu), &mask)) {
                ++seen.pinned;  // the pin is live inside the handler
            }
            if (seen.threw == 0) {
                ++seen.threw;
                throw std::runtime_error{"after the pin"};  // the first pinned request: the server answers an internal error
            }
        } else if (cl_stamps.pin_draw == 0) {
            if (got && CPU_COUNT(&mask) == CPU_COUNT(&startup)) {
                ++seen.unpinned;  // the previous request's pin was given back after its reply
            } else {
                ++seen.bad;
            }
        }
        return std::string{"{}"};
    }};
    REQUIRE(s.start().has_value());

    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(fd >= 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(s.port());
    ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    timeval tv{};
    tv.tv_sec = 5;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    REQUIRE(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
    const auto exchange = [&](std::string_view body) {
        const auto req = post(body);
        size_t sent = 0;
        while (sent < req.size()) {
            const ssize_t n = ::send(fd, req.data() + sent, req.size() - sent, MSG_NOSIGNAL);
            REQUIRE(n > 0);
            sent += static_cast<size_t>(n);
        }
        std::string out;
        char buf[4096];
        while (true) {
            const ssize_t n = ::recv(fd, buf, sizeof buf, 0);
            if (n <= 0) break;
            out.append(buf, static_cast<size_t>(n));
            if (const size_t hdr = out.find("\r\n\r\n"); hdr != std::string::npos) {
                const size_t cl = out.find("Content-Length: ");
                if (cl == std::string::npos) break;
                if (out.size() - (hdr + 4) >= std::stoul(out.substr(cl + 16))) break;
            }
        }
        return out;
    };
    constexpr std::string_view kNpBody{R"({"jsonrpc":"2.0","id":1,"method":"engine_newPayloadV4","params":[]})"};
    for (int call = 0; call < 8; ++call) {
        const auto out = exchange(kNpBody);
        REQUIRE(status_of(out) == 200);
        if (call == 2) REQUIRE(out.find("internal error") != std::string::npos);  // the throw after the pin
    }
    constexpr std::string_view kBlobsBody{R"({"jsonrpc":"2.0","id":2,"method":"engine_getBlobsV1","params":[[]]})"};
    REQUIRE(status_of(exchange(kBlobsBody)) == 200);
    constexpr std::string_view kCapsBody{
        R"({"jsonrpc":"2.0","id":3,"method":"engine_exchangeCapabilities","params":[["engine_newPayloadV4","engine_getBlobsV1"]]})"};
    REQUIRE(status_of(exchange(kCapsBody)) == 200);
    std::string kLateBody{R"({"jsonrpc":"2.0","id":4,"params":[["x)"};
    kLateBody.append(5000, 'x');  // pushes "method" past the 4 KB head
    kLateBody.append(R"("]],"method":"engine_newPayloadV4"})");
    REQUIRE(status_of(exchange(kLateBody)) == 200);
    ::close(fd);
    CHECK(seen.pinned > 0);    // both arms of the draw appear in eight requests
    CHECK(seen.unpinned > 0);
    CHECK(seen.bad == 0);      // an unpinned request always saw the full mask, a throw included
    CHECK(seen.coin_bad == 0);  // the logged arm is the request's own POST's draw
    CHECK(seen.threw == 1);
    CHECK(seen.other == 1);
    CHECK(seen.other_ok == 1);  // a getBlobs request takes no draw and no pin
    CHECK(seen.caps == 1);
    CHECK(seen.caps_ok == 1);   // a capability list naming engine_newPayloadV4 neither draws nor pins
    CHECK(seen.late == 1);
    CHECK(seen.late_ok == 1);   // "method" past the head: unpinned, no draw
    CHECK(s.pin_late() == 1);   // and counted, so a CL switch shows
    s.stop();
#endif
}
