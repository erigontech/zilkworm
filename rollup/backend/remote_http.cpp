// SPDX-License-Identifier: Apache-2.0
#include "remote_http.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <optional>

namespace zilk::rollup {
namespace {

using Clock = std::chrono::steady_clock;
constexpr size_t kMaxHead = 64 * 1024;
constexpr int kSliceMs = 250;

struct Fd {
    int fd = -1;
    ~Fd() {
        if (fd >= 0) ::close(fd);
    }
};

std::string lower(std::string_view s) {
    std::string o(s);
    std::transform(o.begin(), o.end(), o.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return o;
}

std::unexpected<HttpFailure> io_fail(std::string m) { return std::unexpected(HttpFailure{false, false, std::move(m)}); }
std::unexpected<HttpFailure> connect_fail(std::string m) { return std::unexpected(HttpFailure{true, false, std::move(m)}); }

bool parse_size(std::string_view s, size_t& out) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
    const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
    return !s.empty() && ec == std::errc{} && p == s.data() + s.size();
}

enum class Wait { ready, timeout, stopped, error };

Wait wait_fd(int fd, short events, Clock::time_point deadline, const HttpLimits& l, short* revents) {
    for (;;) {
        if (l.stop && l.stop()) return Wait::stopped;
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (left <= 0) return Wait::timeout;
        pollfd p{fd, events, 0};
        const int pr = ::poll(&p, 1, static_cast<int>(std::min<long long>(left, kSliceMs)));
        if (pr < 0 && errno != EINTR) return Wait::error;
        if (pr > 0) {
            *revents = p.revents;
            return Wait::ready;
        }
    }
}

std::unexpected<HttpFailure> wait_fail(Wait w, const std::string& what) {
    if (w == Wait::stopped) return std::unexpected(HttpFailure{false, true, what + " stopped"});
    if (w == Wait::timeout) return io_fail(what + " timed out");
    return io_fail(what + ": poll: " + std::strerror(errno));
}

}  // namespace

bool is_loopback_host(std::string_view host) {
    if (host == "localhost" || host == "::1" || host == "[::1]") return true;
    in_addr a{};
    const std::string h(host);
    return inet_pton(AF_INET, h.c_str(), &a) == 1 && (ntohl(a.s_addr) >> 24) == 127;
}

Result<HttpUrl> parse_prover_url(std::string_view url) {
    constexpr std::string_view scheme = "http://";
    if (!url.starts_with(scheme)) return fail("prover URL must start with http:// (no TLS; use the SSH tunnel): " + std::string(url));
    url.remove_prefix(scheme.size());
    if (!url.empty() && url.back() == '/') url.remove_suffix(1);
    if (url.empty() || url.find_first_of("/?#@ ") != std::string_view::npos)
        return fail("prover URL must be http://HOST[:PORT] with no path or credentials");
    HttpUrl u;
    std::string_view host = url, port;
    if (url.front() == '[') {
        const auto close = url.find(']');
        if (close == std::string_view::npos) return fail("bad IPv6 host in prover URL");
        host = url.substr(1, close - 1);
        const auto rest = url.substr(close + 1);
        if (!rest.empty()) {
            if (rest.front() != ':') return fail("bad prover URL");
            port = rest.substr(1);
        }
    } else if (const auto colon = url.find(':'); colon != std::string_view::npos) {
        host = url.substr(0, colon);
        port = url.substr(colon + 1);
        if (port.find(':') != std::string_view::npos) return fail("bad prover URL: more than one ':'");
    }
    if (host.empty()) return fail("prover URL has no host");
    u.host = std::string(host);
    if (!port.empty() || url.back() == ':') {
        size_t p = 0;
        if (!parse_size(port, p) || p == 0 || p > 65535) return fail("bad port in prover URL");
        u.port = static_cast<uint16_t>(p);
    }
    return u;
}

std::string host_header(const HttpUrl& url) {
    return (url.host == "localhost" ? "localhost:" : "127.0.0.1:") + std::to_string(url.port);
}

Result<HttpUrl> check_prover_url(std::string_view url, bool allow_remote) {
    auto u = parse_prover_url(url);
    if (!u) return u;
    if (!allow_remote && !is_loopback_host(u->host))
        return fail("prover URL host " + u->host +
                    " is not loopback; reach the GPU box through rollup/scripts/prover_tunnel.sh, or pass --prover-url-allow-remote");
    return u;
}

namespace {

uint64_t ms_since(Clock::time_point t0) {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
}

std::string where_of(const HttpUrl& url) {
    const bool v6 = url.host.find(':') != std::string::npos;
    return (v6 ? "[" + url.host + "]" : url.host) + ":" + std::to_string(url.port);
}

std::expected<int, HttpFailure> open_connection(const HttpUrl& url, Clock::time_point deadline, const HttpLimits& limits) {
    const std::string where = where_of(url);
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    addrinfo* res = nullptr;
    const std::string port = std::to_string(url.port);
    if (const int rc = getaddrinfo(url.host.c_str(), port.c_str(), &hints, &res); rc != 0)
        return connect_fail("cannot resolve " + url.host + ": " + gai_strerror(rc));
    Fd s;
    std::string why = "no address";
    bool stopped = false;
    for (addrinfo* ai = res; ai != nullptr && !stopped; ai = ai->ai_next) {
        Fd c;
        c.fd = ::socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, ai->ai_protocol);
        if (c.fd < 0) continue;
        if (::connect(c.fd, ai->ai_addr, ai->ai_addrlen) != 0) {
            if (errno != EINPROGRESS && errno != EINTR) {
                why = std::strerror(errno);
                continue;
            }
            short rev = 0;
            const Wait w = wait_fd(c.fd, POLLOUT, deadline, limits, &rev);
            if (w != Wait::ready) {
                stopped = w == Wait::stopped;
                why = stopped ? "stopped" : "connect timed out";
                continue;
            }
            int err = 0;
            socklen_t len = sizeof err;
            ::getsockopt(c.fd, SOL_SOCKET, SO_ERROR, &err, &len);
            if (err != 0) {
                why = std::strerror(err);
                continue;
            }
        }
        std::swap(s.fd, c.fd);
        break;
    }
    freeaddrinfo(res);
    if (stopped) return std::unexpected(HttpFailure{false, true, "connect to " + where + " stopped"});
    if (s.fd < 0) return connect_fail("cannot connect to " + where + ": " + why);
    const int fd = s.fd;
    s.fd = -1;
    return fd;
}

// fresh: no reply byte yet.
std::expected<HttpReply, HttpFailure> exchange(int fd, const HttpUrl& url, std::string_view method, std::string_view target,
                                               std::string_view content_type, std::string_view body, const HttpLimits& limits,
                                               const HttpHeaders& extra, bool keep_alive, Clock::time_point t0,
                                               Clock::time_point deadline, HttpTiming* timing, bool* fresh) {
    const std::string where = where_of(url);
    *fresh = true;
    std::string req = std::string(method) + " " + std::string(target) + " HTTP/1.1\r\nHost: " + host_header(url) +
                      (keep_alive ? "\r\nConnection: keep-alive" : "\r\nConnection: close") + "\r\nAccept: */*\r\n";
    if (method == "POST" || method == "PUT" || !body.empty())
        req += "Content-Type: " + std::string(content_type) + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
    for (const auto& [k, v] : extra) req += k + ": " + v + "\r\n";
    req += "\r\n";
    // Server may reply 4xx mid-upload.
    bool early = false;
    for (std::string_view part : {std::string_view(req), body}) {
        size_t done = 0;
        while (done < part.size() && !early) {
            const ssize_t n = ::send(fd, part.data() + done, part.size() - done, MSG_NOSIGNAL);
            if (n > 0) {
                done += static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && (errno == EPIPE || errno == ECONNRESET)) {
                early = true;
                break;
            }
            if (n < 0 && errno != EAGAIN && errno != EINTR) return io_fail("send to " + where + ": " + std::strerror(errno));
            short rev = 0;
            const Wait w = wait_fd(fd, POLLOUT | POLLIN, deadline, limits, &rev);
            if (w != Wait::ready) return wait_fail(w, "send to " + where);
            if (rev & (POLLIN | POLLHUP | POLLERR)) early = true;
        }
        if (timing) timing->sent_bytes += done;
    }
    if (timing) timing->sent_ms = ms_since(t0);

    std::string head;
    HttpReply reply;
    size_t got = 0;
    std::optional<size_t> length;
    bool in_body = false;
    auto done_reply = [&]() -> std::expected<HttpReply, HttpFailure> {
        if (timing) {
            timing->total_ms = ms_since(t0);
            timing->received_bytes = got;
        }
        return std::move(reply);
    };
    // Dead before any reply byte: the request was not served.
    auto lost = [&](const std::string& what) {
        auto f = io_fail(what);
        f.error().conn_lost = *fresh;
        return f;
    };
    for (;;) {
        if (in_body && length && got == *length) return done_reply();
        char tmp[65536];
        char* dst = tmp;
        size_t cap = sizeof tmp;
        if (in_body) {
            const size_t want = length ? *length - got : limits.max_body + 1 - got;
            if (reply.body.size() < got + std::min(want, sizeof tmp)) reply.body.resize(got + std::min(want, sizeof tmp));
            dst = reply.body.data() + got;
            cap = std::min(want, reply.body.size() - got);
        }
        const ssize_t n = ::recv(fd, dst, cap, 0);
        if (n < 0) {
            if (errno == ECONNRESET && early && !in_body) return lost("connection to " + where + " reset during upload");
            if (errno == ECONNRESET) return lost("recv from " + where + ": " + std::strerror(errno));
            if (errno != EAGAIN && errno != EINTR) return io_fail("recv from " + where + ": " + std::strerror(errno));
            short rev = 0;
            const Wait w = wait_fd(fd, POLLIN, deadline, limits, &rev);
            if (w != Wait::ready) return wait_fail(w, "reply from " + where);
            continue;
        }
        if (n == 0) {
            if (in_body && !length) {
                reply.body.resize(got);
                return done_reply();
            }
            return lost("connection to " + where + " closed before a complete reply");
        }
        if (*fresh && timing) timing->first_byte_ms = ms_since(t0);
        *fresh = false;
        if (in_body) {
            got += static_cast<size_t>(n);
            if (!length && got > limits.max_body)
                return io_fail("reply from " + where + " exceeds the cap of " + std::to_string(limits.max_body) + " bytes");
            continue;
        }
        head.append(tmp, static_cast<size_t>(n));
        const size_t e = head.find("\r\n\r\n");
        if (e == std::string::npos) {
            if (head.size() > kMaxHead) return io_fail("reply headers from " + where + " exceed 64 KiB");
            continue;
        }
        if (e > kMaxHead) return io_fail("reply headers from " + where + " exceed 64 KiB");
        const std::string_view h = std::string_view(head).substr(0, e);
        const size_t eol = h.find("\r\n");
        const std::string_view status_line = h.substr(0, eol);
        const auto digit = [&](size_t i) { return std::isdigit(static_cast<unsigned char>(status_line[i])) != 0; };
        if (!status_line.starts_with("HTTP/1.") || status_line.size() < 13 || status_line[8] != ' ' || !digit(9) ||
            !digit(10) || !digit(11) || status_line[12] != ' ')
            return io_fail("bad status line from " + where);
        reply.status = (status_line[9] - '0') * 100 + (status_line[10] - '0') * 10 + (status_line[11] - '0');
        reply.server_close = !status_line.starts_with("HTTP/1.1");
        size_t pos = eol == std::string_view::npos ? h.size() : eol + 2;
        while (pos < h.size()) {
            size_t next = h.find("\r\n", pos);
            if (next == std::string_view::npos) next = h.size();
            const std::string_view line = h.substr(pos, next - pos);
            pos = next + 2;
            const auto colon = line.find(':');
            if (colon == std::string_view::npos) continue;
            const std::string name = lower(line.substr(0, colon));
            if (name == "transfer-encoding") return io_fail("reply from " + where + " uses Transfer-Encoding; not supported");
            if (name == "connection" && lower(line.substr(colon + 1)).find("close") != std::string::npos) reply.server_close = true;
            if (name != "content-length") continue;
            size_t n2 = 0;
            if (length || !parse_size(line.substr(colon + 1), n2)) return io_fail("bad Content-Length from " + where);
            if (n2 > limits.max_body)
                return io_fail("reply from " + where + " of " + std::to_string(n2) + " bytes exceeds the cap of " +
                               std::to_string(limits.max_body) + " bytes");
            length = n2;
        }
        if (!length) reply.server_close = true;
        in_body = true;
        const std::string_view rest = std::string_view(head).substr(e + 4);
        if (length && rest.size() > *length) return io_fail("reply from " + where + " is longer than its Content-Length");
        if (!length && rest.size() > limits.max_body)
            return io_fail("reply from " + where + " exceeds the cap of " + std::to_string(limits.max_body) + " bytes");
        reply.body.reserve(length ? *length : std::min(limits.max_body, sizeof tmp));
        reply.body.assign(rest);
        got = rest.size();
        head.clear();
        head.shrink_to_fit();
    }
}

}  // namespace

std::expected<HttpReply, HttpFailure> http_request(const HttpUrl& url, std::string_view method, std::string_view target,
                                                   std::string_view content_type, std::string_view body,
                                                   const HttpLimits& limits, const HttpHeaders& extra, HttpTiming* timing) {
    const auto t0 = Clock::now();
    const auto deadline = t0 + limits.timeout;
    auto fd = open_connection(url, deadline, limits);
    if (!fd) return std::unexpected(fd.error());
    Fd s{*fd};
    if (timing) timing->connect_ms = ms_since(t0);
    bool fresh = true;
    return exchange(s.fd, url, method, target, content_type, body, limits, extra, false, t0, deadline, timing, &fresh);
}

struct HttpSessionPool::Conn {
    Fd fd;
    Clock::time_point last_used;
};

HttpSessionPool::HttpSessionPool(HttpUrl url, size_t max_idle, std::chrono::milliseconds max_idle_age)
    : url_(std::move(url)), max_idle_(max_idle), max_age_(max_idle_age) {}

HttpSessionPool::~HttpSessionPool() = default;

void HttpSessionPool::close_idle() {
    std::lock_guard lock(mu_);
    idle_.clear();
}

uint64_t HttpSessionPool::connects() const {
    std::lock_guard lock(mu_);
    return connects_;
}

std::expected<HttpReply, HttpFailure> HttpSessionPool::request(std::string_view method, std::string_view target,
                                                               std::string_view content_type, std::string_view body,
                                                               const HttpLimits& limits, const HttpHeaders& extra,
                                                               HttpTiming* timing) {
    const auto t0 = Clock::now();
    const auto deadline = t0 + limits.timeout;
    for (int attempt = 0;; ++attempt) {
        std::unique_ptr<Conn> c;
        if (attempt == 0) {
            std::lock_guard lock(mu_);
            while (!idle_.empty() && !c) {
                c = std::move(idle_.back());
                idle_.pop_back();
                // Older than the server's idle timeout: likely closed already.
                if (Clock::now() - c->last_used > max_age_) c.reset();
            }
        }
        const bool reused = c != nullptr;
        if (!c) {
            auto fd = open_connection(url_, deadline, limits);
            if (!fd) return std::unexpected(fd.error());
            c = std::make_unique<Conn>();
            c->fd.fd = *fd;
            std::lock_guard lock(mu_);
            ++connects_;
        }
        HttpTiming t;
        t.reused = reused;
        if (!reused) t.connect_ms = ms_since(t0);
        bool fresh = true;
        auto r = exchange(c->fd.fd, url_, method, target, content_type, body, limits, extra, true, t0, deadline, &t, &fresh);
        if (timing) *timing = t;
        if (!r) {
            if (reused && r.error().conn_lost) continue;  // never a timeout
            return r;
        }
        if (!r->server_close) {
            c->last_used = Clock::now();
            std::lock_guard lock(mu_);
            if (idle_.size() < max_idle_) idle_.push_back(std::move(c));
        }
        return r;
    }
}

}  // namespace zilk::rollup
