// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Blocking HTTP/1.1 server, enough to host the Engine API and eth JSON-RPC.
// See docs/host-exec/impl/10.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <queue>
#include <string>
#include <thread>
#include <vector>

#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/jwt.hpp>

namespace zilkworm::host {

struct ServerConfig {
    std::string host{"127.0.0.1"};  //!< loopback by default; there is no TLS here
    uint16_t port{8551};
    size_t workers{4};
    size_t max_body{64ull << 20};  //!< a witness response is large
    uint32_t io_timeout_s{30};
    //! --engine-pin-first-byte: pin the worker to this CPU at the body's head bytes that name an
    //! engine_newPayload request, so the pin's setaffinity hides under the body's receive, and give
    //! the mask back once the reply is written. The mode is the flag's (random: the line carries the
    //! arm). pin_engine_cpu < 0: no pin.
    Knob pin_first_byte{Knob::Off};
    int pin_engine_cpu{-1};
    //! Present => every request must carry a valid bearer token. Absent => open,
    //! which is only ever right for a non-authrpc port on loopback.
    std::optional<Bytes> jwt_secret;
    //! --prewake: called once, at the first body bytes that name an
    //! engine_newPayload request (before the body is read). Null: off.
    std::function<void()> on_new_payload_start;
};

//! Takes a request body, returns a response body. Called on a worker thread;
//! implementations must be thread-safe or serialise internally.
using BodyHandler = std::function<std::string(std::string_view body)>;

//! A GET route's answer: its media type, its body and its status. 200 unless
//! the route says otherwise (a malformed query is a 400, a block outside the
//! retention window a 416): a handler that can only answer 200-or-404 has to
//! lie about one of those, and a client that cannot tell "bad request" from
//! "not found" retries the wrong thing.
struct GetReply {
    std::string content_type;
    std::string body;
    int status{200};
};

//! Answers GET for a target other than /health. nullopt is a 404.
using GetHandler = std::function<std::optional<GetReply>(std::string_view target)>;

class HttpServer {
  public:
    HttpServer(ServerConfig cfg, BodyHandler handler);
    ~HttpServer();

    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    Result<void> start();
    void stop() noexcept;

    //! Actual bound port. Differs from cfg.port only when that was 0, which is
    //! how tests get a free port without racing.
    uint16_t port() const noexcept { return bound_port_; }

    //! Set before start(). The engine server leaves it unset: GET is answered
    //! before the JWT check, so a route is only safe on a port meant to be open.
    void set_get_handler(GetHandler h) { get_handler_ = std::move(h); }

    uint64_t requests() const noexcept { return requests_.load(); }
    uint64_t auth_failures() const noexcept { return auth_failures_.load(); }
    //! newPayload requests whose "method" lay past the head: unpinned, no pin_fb on their line.
    uint64_t pin_late() const noexcept { return pin_late_.load(); }

  private:
    void accept_loop();
    void worker_loop();
    void serve(int fd);

    ServerConfig cfg_;
    BodyHandler handler_;
    GetHandler get_handler_;
    std::optional<JwtKey> jwt_key_;  //!< cfg_.jwt_secret's pads, prepared once
    int listen_fd_{-1};
    uint16_t bound_port_{0};
    std::atomic<bool> stopping_{false};
    std::thread acceptor_;
    std::vector<std::thread> workers_;

    std::mutex mu_;
    std::condition_variable cv_;
    std::queue<int> pending_;

    std::atomic<uint64_t> requests_{0};
    std::atomic<uint64_t> auth_failures_{0};
    std::atomic<uint64_t> pin_draws_{0};  //!< --engine-pin-first-byte random: one draw per newPayload request
    std::atomic<uint64_t> pin_late_{0};  //!< newPayload requests whose "method" was past the head
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
