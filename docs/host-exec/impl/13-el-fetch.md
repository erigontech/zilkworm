# 13 — EL block source (`--el-http` / `--el-ws`)

`zilk_core/node/el_fetch.{hpp,cpp}` · depends on 08

Drives the chain from another execution client instead of from a CL. This is how the node
backfills after a snapshot import (unit 11 §11.4: a CL cannot walk us forward), and how CI
reproduces a specific block range without standing up a beacon node.

## 13.1 Modes

```
--el-http <url>              poll eth_blockNumber every --poll-interval (default 1s)
--el-ws <url>                subscribe newHeads; fall back to polling on disconnect
--from <n> --to <n>          bounded backfill, then exit — the CI mode
```

Both fetch bodies over HTTP. WS only carries the notification; `newHeads` payloads are headers
and we want the full block anyway.

## 13.2 Fetch and drive

```
loop:
    target = ws_head or poll(eth_blockNumber)
    while pipeline.head().number < target:
        n = head + 1
        raw = fetch_block(n)
        block = rlp::decode(raw)
        assert block.header.parent_hash == pipeline.head().hash    else reorg_backoff()  # §13.4
        pipeline.execute(move(block))
```

`fetch_block` prefers `debug_getRawBlock(n)` — it returns the canonical RLP directly, so there is
no JSON→types→RLP re-encode and no risk of a field being dropped in translation. Fall back to
`eth_getBlockByNumber(n, true)` and reconstruct, which requires care with typed transactions,
withdrawals, blob fields and requests. Probe `debug_getRawBlock` once at startup and log which
path is in use; the prover's fetcher already does exactly this dance
(`prover/common/src/fetcher.rs`) and is the reference.

Prefetch: fetch block `n+1..n+k` (default k=4) on a background thread while `n` executes. Block
fetch is network-bound and execution is CPU-bound; without this the node runs at the round-trip
latency, which on a remote endpoint dominates.

## 13.3 HTTP client

A minimal client, not a dependency: `connect` / `POST` / read `Content-Length` body, keep-alive,
one connection per fetch thread. Reuses the parser from unit 10 for responses.

TLS is the awkward part — public endpoints are `https`. Options, in order of preference:

1. Require a plaintext local endpoint (the common case: the other EL is on the same host).
2. Document `--el-http http://localhost:PORT` behind a `socat`/nginx TLS terminator.
3. Link OpenSSL behind `ZILK_NODE_TLS=ON`, off by default.

Take (1)+(2) first and add (3) only when someone actually needs a remote provider. Do not grow
a mandatory TLS dependency for a convenience feature.

## 13.4 Reorgs from an EL source

Polling can observe a reorg as a parent-hash mismatch. Response:

```
reorg_backoff():
    walk back from head: for i in 1..retention:
        remote = fetch_header(head.number - i)
        if remote.hash == our canonical hash at that number:
            pipeline.set_head(that hash, ...)   # unwind via unit 08 §8.5
            return
    fatal: "reorg deeper than retention; reimport a snapshot"
```

Rate-limit the walk-back (it is one RPC per step) and log every unwind with both hashes.

## 13.5 WebSocket client

RFC 6455, client side only, ~300 lines and no library:

- Handshake: `GET /` with `Upgrade: websocket`, `Sec-WebSocket-Key` = base64 of 16 random bytes,
  verify `Sec-WebSocket-Accept` = base64(SHA1(key ‖ GUID)). SHA-1 is the one primitive not
  already in the tree — ~60 lines, and it is used only for this handshake check.
- Frames: text and binary, `FIN`/opcode/mask/length. **Client frames must be masked**; servers
  reject unmasked ones. Handle continuation frames — a large `newHeads` payload can be split.
- Control: reply to `ping` with `pong`, handle `close`.
- Reconnect with exponential backoff (1s → 30s), falling back to polling while disconnected so a
  flapping socket never stalls the chain.

Land WS **after** the HTTP path is working. It shares fetch, decode and drive; only the wake-up
signal differs, and polling at 1 s is perfectly adequate for a 12 s slot time.

## 13.6 Interaction with the Engine API

Both sources can be enabled, but only one may drive at a time. Rule: **the CL wins.** If an
Engine API `newPayload` arrives, the EL fetcher pauses; it resumes if no Engine API call is seen
for `--el-takeover-idle` (default 60 s). Log every transition. Two writers racing on
`pipeline.execute` is prevented by unit 11 §11.5's mutex, but two *drivers* disagreeing about the
head produces a confusing unwind loop, so the arbitration is explicit rather than incidental.

## 13.7 Tests

- **unit** — RLP decode of a raw block from each fork (Shanghai, Cancun, Prague) from a stored
  fixture response.
- **unit** — WS frame parser: fragmented text frame, masked/unmasked, ping mid-stream, close.
- **unit** — the `eth_getBlockByNumber` reconstruction path re-encodes to RLP byte-identical to
  `debug_getRawBlock` for the same block. This is the test that catches a dropped field.
- **integration** — backfill 100 blocks from a local geth/Erigon in CI, assert every state root
  matches. This is also the cheapest end-to-end check of units 03–08.
- **integration** — simulated reorg: point at a fixture server that serves chain A then chain B,
  assert the walk-back finds the common ancestor and re-executes.
