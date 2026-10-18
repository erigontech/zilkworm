// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Minimal blocking HTTP/1.1 client, enough to talk JSON-RPC to a local
// execution client. See docs/host-exec/impl/13-el-fetch.md §13.3.
//
// No TLS on purpose: the intended endpoint is another EL on the same host. A
// remote provider goes behind a local terminator rather than growing an OpenSSL
// dependency here.

#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

class HttpClient {
  public:
    struct Options {
        std::string host{"127.0.0.1"};
        uint16_t port{8545};
        uint32_t connect_timeout_s{10};
        //! Generous by default: a mainnet execution witness takes Erigon a
        //! while to assemble and runs to tens of megabytes.
        uint32_t io_timeout_s{300};
    };

    explicit HttpClient(Options o) : opts_{std::move(o)} {}
    ~HttpClient();

    HttpClient(const HttpClient&) = delete;
    HttpClient& operator=(const HttpClient&) = delete;

    //! POST `body` to "/" as application/json and return the response body.
    //! Reconnects once on a dropped keep-alive, since an idle socket closed by
    //! the peer is indistinguishable from a real failure until the first write.
    //! When `bearer` is non-empty it is sent as `Authorization: Bearer ...`,
    //! which is how z6m reaches another node's authenticated Engine API (the
    //! getBlobs passthrough to Erigon).
    Result<std::string> post_json(std::string_view body, std::string_view bearer = {});

    //! GET `path` and return the response body. Same connection handling and
    //! same one-shot reconnect as post_json.
    Result<std::string> get(std::string_view path);

    void close() noexcept;

    //! HTTP status of the last request's response, or 0 if none was read (the connection failed, or the response never
    //! came): reset at the start of every request, so that it is never the status of an earlier one.
    //!
    //! Every non-200 used to collapse into one error, and a caller then had to
    //! guess which. The beacon API makes that guess expensive: a 404 is an empty
    //! slot, which is ordinary and means "step forward", while a 500 is the CL
    //! saying it cannot rebuild that payload, which means "stop, this will never
    //! work". Treating the second as the first walks a slot at a time to the end
    //! of the probe budget and then reports being at the chain head.
    int last_status() const noexcept { return last_status_; }

  private:
    Result<void> ensure_connected();
    Result<void> write_all(std::string_view);
    //! Shared by post_json and get: everything except how the request line and
    //! body are built is identical, and duplicating it is how the two drift on
    //! keep-alive handling.
    Result<std::string> request(std::string_view head, std::string_view body);
    //! Reads up to and including the header terminator, leaving anything past
    //! it in `buf_` for the body reader.
    Result<std::string> read_headers();
    Result<std::string> read_body_content_length(size_t n);
    Result<std::string> read_body_chunked();
    Result<size_t> fill();  //!< one recv into buf_; 0 means peer closed

    Options opts_;
    int fd_{-1};
    std::string buf_;  //!< bytes read but not yet consumed
    int last_status_{0};
};

}  // namespace zilkworm::host
