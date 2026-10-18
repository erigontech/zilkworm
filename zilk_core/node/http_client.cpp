// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "http_client.hpp"

#include <cstdlib>

#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

namespace zilkworm::host {

namespace {

    constexpr size_t kMaxHeaders = 64 * 1024;
    constexpr size_t kMaxBody = 512ull * 1024 * 1024;
    constexpr size_t kRecvChunk = 256 * 1024;

    //! Case-insensitive search for a header value in an already-split block.
    std::string header_value(std::string_view headers, std::string_view name) {
        std::string lower{headers};
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        std::string key{name};
        std::transform(key.begin(), key.end(), key.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        size_t pos = 0;
        while ((pos = lower.find(key, pos)) != std::string::npos) {
            // Must sit at the start of a line and be followed by ':'.
            const bool line_start = pos == 0 || lower[pos - 1] == '\n';
            const size_t after = pos + key.size();
            if (line_start && after < lower.size() && lower[after] == ':') {
                size_t vs = after + 1;
                while (vs < headers.size() && (headers[vs] == ' ' || headers[vs] == '\t')) ++vs;
                size_t ve = headers.find('\r', vs);
                if (ve == std::string_view::npos) ve = headers.size();
                return std::string{headers.substr(vs, ve - vs)};
            }
            pos = after;
        }
        return {};
    }

    bool set_timeout(int fd, int opt, uint32_t seconds) {
        timeval tv{};
        tv.tv_sec = static_cast<time_t>(seconds);
        return ::setsockopt(fd, SOL_SOCKET, opt, &tv, sizeof tv) == 0;
    }

}  // namespace

HttpClient::~HttpClient() { close(); }

void HttpClient::close() noexcept {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    buf_.clear();
}

Result<void> HttpClient::ensure_connected() {
    if (fd_ >= 0) return {};

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string port = std::to_string(opts_.port);
    if (::getaddrinfo(opts_.host.c_str(), port.c_str(), &hints, &res) != 0 || res == nullptr) {
        return std::unexpected(Error::kUpstream);
    }
    int fd = -1;
    for (addrinfo* a = res; a != nullptr; a = a->ai_next) {
        fd = ::socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        set_timeout(fd, SO_SNDTIMEO, opts_.connect_timeout_s);
        set_timeout(fd, SO_RCVTIMEO, opts_.connect_timeout_s);
        if (::connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    if (fd < 0) return std::unexpected(Error::kUpstream);

    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    set_timeout(fd, SO_SNDTIMEO, opts_.io_timeout_s);
    set_timeout(fd, SO_RCVTIMEO, opts_.io_timeout_s);
    fd_ = fd;
    buf_.clear();
    return {};
}

Result<void> HttpClient::write_all(std::string_view data) {
    size_t sent = 0;
    while (sent < data.size()) {
        const ssize_t n = ::send(fd_, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) return std::unexpected(Error::kUpstream);
        sent += static_cast<size_t>(n);
    }
    return {};
}

Result<size_t> HttpClient::fill() {
    const size_t before = buf_.size();
    buf_.resize(before + kRecvChunk);
    const ssize_t n = ::recv(fd_, buf_.data() + before, kRecvChunk, 0);
    if (n < 0) {
        buf_.resize(before);
        return std::unexpected(Error::kUpstream);
    }
    buf_.resize(before + static_cast<size_t>(n));
    return static_cast<size_t>(n);
}

Result<std::string> HttpClient::read_headers() {
    size_t search_from = 0;
    while (true) {
        const size_t end = buf_.find("\r\n\r\n", search_from);
        if (end != std::string::npos) {
            std::string headers = buf_.substr(0, end + 4);
            buf_.erase(0, end + 4);
            return headers;
        }
        if (buf_.size() > kMaxHeaders) return std::unexpected(Error::kUpstream);
        // Overlap by 3 so a terminator split across reads is still found.
        search_from = buf_.size() > 3 ? buf_.size() - 3 : 0;
        auto got = fill();
        if (!got) return std::unexpected(got.error());
        if (*got == 0) return std::unexpected(Error::kUpstream);
    }
}

Result<std::string> HttpClient::read_body_content_length(size_t n) {
    if (n > kMaxBody) return std::unexpected(Error::kUpstream);
    while (buf_.size() < n) {
        auto got = fill();
        if (!got) return std::unexpected(got.error());
        if (*got == 0) return std::unexpected(Error::kUpstream);
    }
    std::string body = buf_.substr(0, n);
    buf_.erase(0, n);
    return body;
}

Result<std::string> HttpClient::read_body_chunked() {
    // Erigon returns chunked for anything large -- a mainnet execution witness
    // arrives this way, so this path is the common one, not the exception.
    std::string body;
    while (true) {
        size_t line_end = buf_.find("\r\n");
        while (line_end == std::string::npos) {
            auto got = fill();
            if (!got) return std::unexpected(got.error());
            if (*got == 0) return std::unexpected(Error::kUpstream);
            line_end = buf_.find("\r\n");
        }
        // Chunk size is hex, optionally followed by ';'-separated extensions.
        const std::string size_line = buf_.substr(0, line_end);
        buf_.erase(0, line_end + 2);
        size_t size = 0;
        for (char c : size_line) {
            int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
            else break;  // extension or trailing whitespace
            size = size * 16 + static_cast<size_t>(d);
            if (size > kMaxBody) return std::unexpected(Error::kUpstream);
        }
        if (size == 0) {
            // Trailer section, then the final CRLF.
            while (true) {
                const size_t t = buf_.find("\r\n");
                if (t == std::string::npos) {
                    auto got = fill();
                    if (!got) return std::unexpected(got.error());
                    if (*got == 0) break;  // peer closed after the last chunk
                    continue;
                }
                const bool empty_line = t == 0;
                buf_.erase(0, t + 2);
                if (empty_line) break;
            }
            if (body.size() > kMaxBody) return std::unexpected(Error::kUpstream);
            return body;
        }
        while (buf_.size() < size + 2) {  // chunk plus its trailing CRLF
            auto got = fill();
            if (!got) return std::unexpected(got.error());
            if (*got == 0) return std::unexpected(Error::kUpstream);
        }
        body.append(buf_, 0, size);
        buf_.erase(0, size + 2);
    }
}

Result<std::string> HttpClient::request(std::string_view head, std::string_view body) {
    // The status of THIS request: a connection that is refused, or a response that never comes, has none. Left from the
    // request before it, a 404 (an empty slot) was taken for the answer of a consensus client that had gone away.
    last_status_ = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (auto r = ensure_connected(); !r) return std::unexpected(r.error());

        std::string req{head};
        req += body;

        auto wrote = write_all(req);
        if (!wrote) {
            // A keep-alive socket the peer closed while idle fails on the first
            // write and is indistinguishable from a real fault until then.
            close();
            if (attempt == 0) continue;
            return std::unexpected(wrote.error());
        }

        auto headers = read_headers();
        if (!headers) {
            close();
            if (attempt == 0) continue;
            return std::unexpected(headers.error());
        }
        // "HTTP/1.1 <code> <reason>" -- the code starts after the first space.
        last_status_ = 0;
        if (const auto sp = headers->find(' '); sp != std::string::npos) {
            last_status_ = std::atoi(headers->c_str() + sp + 1);
        }
        if (last_status_ != 200) {
            close();
            return std::unexpected(Error::kUpstream);
        }

        const bool chunked =
            header_value(*headers, "Transfer-Encoding").find("chunked") != std::string::npos;
        const std::string cl = header_value(*headers, "Content-Length");

        Result<std::string> out =
            chunked ? read_body_chunked()
                    : (cl.empty() ? Result<std::string>{std::unexpected(Error::kUpstream)}
                                  : read_body_content_length(std::stoull(cl)));
        if (!out) {
            close();
            return std::unexpected(out.error());
        }
        if (header_value(*headers, "Connection") == "close") close();
        return out;
    }
    return std::unexpected(Error::kUpstream);
}

Result<std::string> HttpClient::post_json(std::string_view json, std::string_view bearer) {
    std::string head;
    head.reserve(320);
    head += "POST / HTTP/1.1\r\nHost: ";
    head += opts_.host;
    head += ':';
    head += std::to_string(opts_.port);
    head += "\r\nContent-Type: application/json\r\nAccept: application/json\r\n";
    if (!bearer.empty()) {
        head += "Authorization: Bearer ";
        head += bearer;
        head += "\r\n";
    }
    head += "Connection: keep-alive\r\nContent-Length: ";
    head += std::to_string(json.size());
    head += "\r\n\r\n";
    return request(head, json);
}

Result<std::string> HttpClient::get(std::string_view path) {
    std::string head;
    head.reserve(256);
    head += "GET ";
    head += path;
    head += " HTTP/1.1\r\nHost: ";
    head += opts_.host;
    head += ':';
    head += std::to_string(opts_.port);
    head += "\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n";
    return request(head, {});
}

}  // namespace zilkworm::host
