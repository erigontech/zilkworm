# txfeed setup (as run beside the live node)

How the pending-transaction feed is deployed next to a z6m node. Design and pool behaviour: [txpool.md](txpool.md). Feeder source and flags: [tools/txfeed](../../tools/txfeed/README.md).

## Pieces

| piece | what | where | ports |
|---|---|---|---|
| sentry | Erigon's stock standalone `sentry` (Go), unmodified; p2p only, no execution client | `<ops-dir>/bin/sentry`, built from an Erigon 3.7.x checkout (`make sentry`, a Makefile command target) | p2p 30304 (tcp+udp), gRPC 127.0.0.1:9091 |
| z6m-txfeed | plays the execution-client side of the sentry protocol; forwards txs to the node | `<ops-dir>/bin/z6m-txfeed`, built by `ERIGON_SRC=<erigon checkout> OUT=<ops-dir>/bin/z6m-txfeed tools/txfeed/make.sh build` | client only |
| beacon node | gives txfeed the head (SetStatus to the sentry) | Lighthouse, HTTP API 127.0.0.1:5053 | 5053 |
| z6m node | pool: `z6m_pendingTransactions` on the diff port | `--txpool` on by default | 8571 |

Data path: p2p gossip → sentry → (gRPC) → txfeed → (JSON-RPC POST) → node TxPool.

## Containers

Both run as `ubuntu:24.04` with the binary bind-mounted read-only, host networking, uid 1000, `--restart unless-stopped` (back after a crash or reboot), logs appended to `<ops-dir>/logs/`.

```
docs/host-exec/run-sentry-docker.sh   # container z6m-sentry; data in <ops-dir>/data/sentry-mainnet
docs/host-exec/run-txfeed-docker.sh   # container z6m-txfeed
```

Copy both into `<ops-dir>` (they resolve paths from their own directory) and run them once. Re-running one replaces its container (`docker rm -f` first). The non-docker `run-sentry.sh` / `run-txfeed.sh` start the same binaries under `setsid nohup` instead.

Sentry flags in use: `--sentry.api.addr=127.0.0.1:9091 --port=30304 --maxpeers=100 --nat=none`, mainnet DNS discovery (`enrtree://AKA3AM6L…@all.mainnet.ethdisco.net`) plus two static peers, `--log.console.verbosity=info`. Port 30304 keeps clear of an Erigon node's own 30303.

txfeed flags in use: `-sentry 127.0.0.1:9091 -cl http://127.0.0.1:5053 -z6m http://127.0.0.1:8571` (`-node` is the current name of `-z6m`). Defaults: 90 s / 20k txs / 64 MiB blob buffer while the node is down, 2 s post timeout, re-request after 5 s from another announcer.

## Start order and restarts

1. Beacon node (5053) and the z6m node (8571) up.
2. `run-sentry-docker.sh`: it idles until txfeed sets its status.
3. `run-txfeed-docker.sh`.

Order is not strict: txfeed retries the sentry and the node, and buffers posts during a node outage (one log line per outage). A node swap or restart needs no feeder restart; the pool refills from gossip within a few heads.

## Node stops and failures leave these states

| Event | What the node does | Operator action |
|---|---|---|
| A steady sync (`mdbx_env_sync`, at a commit or at close) fails | Writes a `SYNC_FAILED` marker beside the store file; every later writable open is refused with `{"db":"sync_failed_marker",...}`. Read-only and no-commit (`never_commit`) opens still work | Fix the cause, verify the store (state-root check), then delete the marker by hand |
| Clean stop (SIGTERM, SIGINT, `docker stop`) with batched catch-up commits | Lands the pending catch-up blocks for about 60 s (`kStopDrainBound`; the chunk in flight still commits), drops the rest and their staged witnesses. Log: `cl-catchup-commit: stop drain landed <n> blocks in <ms> ms, dropped <k>` | None: the dropped blocks re-execute from the database head at the next start. Until then `z6m_getWitness` answers null for them |
| Chain before Amsterdam (Chiado, Gnosis) | Records no block access list by default, so `/diff/block/<n>` answers 416 (`no access list recorded for this block`) | Start with `--bal` to record it on every block executed from then on |

## Checks

- `docker ps --filter name=z6m-` shows both `Up`.
- `logs/txfeed.log`: counters every 30 s (received, requested, posted, accepted, dropped, buffered, outages); `posted` and `accepted` rising = gossip flows and the node takes it.
- `logs/sentry.log`: start-up and errors only at info level; txfeed's `received` is the practical sign that peers deliver.
- Node side: `txpool_status` on the diff port; the VALID line's `txs` / `pool_hits` / `pool_warmed`.

## Upgrades

- txfeed: rebuild with `make.sh build`, keep the old binary as a `.bak`, then `docker restart z6m-txfeed`.
- sentry: rebuild from the Erigon checkout, then `docker restart z6m-sentry` (its peer data stays in `data/sentry-mainnet`).

## Gnosis chains (Chiado 10200, Gnosis 100)

`z6m-txfeed` and the sentry are mainnet-only. On Gnosis chains the node is fed from the local execution client's txpool by `tools/txfeed/rpc_feed.py` ([README](../../tools/txfeed/README.md#rpc-poller-for-gnosis-chains)).

| Piece | Chiado | Gnosis 100 |
|---|---|---|
| Source | Erigon `--chain=chiado` HTTP RPC with `txpool` in `--http.api` | Erigon `--chain=gnosis`, same flags |
| Feeder | `python3 -I tools/txfeed/rpc_feed.py --el <erigon-rpc> --node http://127.0.0.1:<diff-port>` | Same command, other ports |
| Node | Pool and pre-execution on by default; needs `--diff-port`; `--no-txpool` turns both off | Same; needs a chain-100 entry in `kKnownChainConfigs` |
| Start order | Node, then feeder (the feeder retries the node) | Same |
| Check | Feeder status line `posted` and `accepted` rising; VALID line `pool_hits` / `pool_warmed` above 0 on blocks with txs | Same |
