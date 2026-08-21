# 10 — Transport: HTTP, JSON-RPC, JWT

`zilk_core/node/http_server.{hpp,cpp}`, `json_rpc.{hpp,cpp}`, `jwt.{hpp,cpp}` · no deps ·
consumed by 11, 12

Deliberately small and boring. Silkworm's `rpc/` is the shape reference
(`rpc/http/server.hpp`, `rpc/json_rpc/request_handler.cpp`, `rpc/json_rpc/specification.json`),
but none of its code transfers: it is boost::asio + coroutines + gRPC and this is ~600 lines of
POSIX sockets.

## 10.1 Server model

Blocking accept on the listener thread; a fixed worker pool (default `min(8, ncpu)`) handles
connections. No async, no coroutines. Justified by the traffic: one CL issuing a handful of
Engine API calls per slot, plus occasional witness fetches. Connection count is single digits.

```cpp
struct ServerConfig {
    std::string endpoint;                       // "127.0.0.1:8551"
    size_t      workers        = 8;
    size_t      max_body       = 64u << 20;     // a witness response is large
    uint32_t    idle_timeout_s = 120;
    std::optional<Bytes> jwt_secret;            // set => auth required on every request
    std::vector<std::string> cors_origins;
};
```

Bind to loopback by default. No TLS: an operator who needs it puts nginx in front. Say so in
`--help` rather than growing an OpenSSL dependency.

## 10.2 HTTP/1.1 subset

Supported: `POST` with `Content-Length`, `Connection: keep-alive`, `OPTIONS` for CORS preflight,
`GET /health`. Not supported: chunked request bodies (411), pipelining beyond one in-flight
request per connection, compression (a witness is mostly high-entropy hashes; gzip buys little
for the CPU).

Parser hazards, each a test:

- Header size cap (16 KB) and count cap (64) before allocating.
- `Content-Length` parsed as `uint64` with an explicit `max_body` check *before* reserving.
- Case-insensitive header names; duplicate `Content-Length` is a 400, not a last-wins.
- A read timeout on the body, or a client that sends a length and then nothing pins a worker.

## 10.3 JSON-RPC dispatch

```cpp
using Handler = std::function<void(const json& params, json& result)>;
class Dispatcher {
    void add(std::string_view method, Handler, bool auth_required);
    json handle(const json& request);           // single or batch
};
```

Errors follow JSON-RPC 2.0: `-32700` parse, `-32600` invalid request, `-32601` method not found,
`-32602` invalid params, `-32603` internal. Engine API adds its own: `-38001` unknown payload,
`-38002` invalid forkchoice state, `-38003` invalid payload attributes, `-38005` unsupported
fork. Handlers throw a small `RpcError{code, message, data}` and the dispatcher converts; that
keeps handler bodies readable.

Batch requests: supported (Lighthouse does not use them, but `eth_` clients do). Cap at 64
elements. A batch of notifications returns 204.

Method table entries carry `auth_required`, and the two ports share one `Dispatcher` with
different tables — `engine_*` registered only on the auth port, `eth_`/`debug_` only on the
public one. Do not register `engine_*` on the public port even unauthenticated-by-accident: it is
a chain-control surface.

## 10.4 JWT

Engine API auth is HS256 over `base64url(header) ‖ "." ‖ base64url(payload)` with a 32-byte
hex secret from `--jwt-secret <file>`.

```
verify(token, secret, now):
  1 split into 3 dot-separated parts        else 401
  2 base64url-decode header; require {"alg":"HS256","typ":"JWT"}
      - reject alg "none" and any alg != HS256 explicitly       # the classic CVE
  3 mac = HMAC_SHA256(secret, part0 + "." + part1)
  4 constant_time_eq(mac, base64url_decode(part2))              else 401
  5 payload.iat must exist and |now - iat| <= 60                else 401
```

HMAC-SHA256 needs only SHA-256, which `silkworm::precompile::sha256_run` already provides
(`core/execution/precompile.hpp:27`). HMAC is ~30 lines:

```
HMAC(K, m):
    if |K| > 64: K = SHA256(K)
    K = K padded to 64 bytes
    return SHA256((K ^ opad) ‖ SHA256((K ^ ipad) ‖ m))
```

Three things that must be right, all of them classic auth bugs:

- **Reject `alg` outright** rather than dispatching on it. An `alg: none` token that verifies is
  full chain control.
- **Constant-time compare.** A byte-at-a-time `memcmp` on the MAC is a forgery oracle over a
  local socket.
- **`iat` skew of 60 s** is what the Engine API spec mandates; without it a captured token is
  replayable forever.

## 10.5 Logging and metrics

One line per RPC at debug, one per Engine API call at info with the method, block number and
outcome. Counters worth having from day one: requests by method, latency histogram, 4xx/5xx
counts, and the DB reader age from unit 01 §1.3. Expose as plain text on `GET /metrics`; a real
Prometheus client is not worth the dependency.

## 10.6 Tests

- **unit** — request parser: short reads, split headers across TCP segments, oversized body,
  duplicate `Content-Length`, missing `Content-Length`, chunked (411).
- **unit** — JWT: valid token; `alg: none`; `alg: HS512`; tampered payload; `iat` 61 s in the
  past and in the future; missing `iat`; malformed base64.
- **unit** — constant-time compare is actually constant-time (compare instruction counts under a
  harness, or at minimum assert the implementation has no early return).
- **unit** — dispatcher: unknown method, bad params, batch, notification, `auth_required`
  enforcement per port.
- **integration** — 200 sequential keep-alive requests on one connection; a client that opens and
  abandons connections does not exhaust the worker pool.
