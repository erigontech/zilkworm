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

## Gnosis chains (Gnosis 100, Chiado 10200)

Two feeds work; pick one per node.

| Feed | Pending txs from | Needs |
|---|---|---|
| `z6m-txfeed -chain gnosis` plus a standalone sentry | Gnosis p2p gossip (public peers) | Sentry and txfeed built from an Erigon 3.7.x checkout; the head from the beacon API of the CL driving the node (`-cl`, Lighthouse on Gnosis) or an EL RPC (`-el`) |
| `tools/txfeed/rpc_feed.py` ([README](../../tools/txfeed/README.md#rpc-poller-for-gnosis-chains)) | The local Erigon's own txpool over HTTP RPC | Erigon `--http.api` with `txpool` and `eth` |

### Go feeder: per-chain values

| Item | mainnet (1) | Gnosis (100) | Chiado (10200) |
|---|---|---|---|
| txfeed `-chain` | `mainnet` (default) | `gnosis` | `chiado` |
| Head | `-cl` beacon API | `-cl` beacon API of Lighthouse (`-el` EL RPC when only an Erigon/Caplin node with no beacon API is at hand) | `-el` EL RPC |
| Sentry peers | Mainnet DNS list plus static peers (above) | `--discovery.dns=` and Erigon's Gnosis bootnodes as `--staticpeers` (they listen on TCP 30303; `execution/chain/spec/bootnodes.go` `gnosisBootnodes`) | `--discovery.dns=` and a Chiado EL enode with a TCP port as `--staticpeers`: the built-in Chiado bootnodes are discovery-only (`:0?discport=30303`) |
| Sentry protocol | eth/69 (default `--p2p.protocol`) | eth/69 | eth/69 |

`-chain chiado` exists, but Chiado's built-in bootnodes are discovery-only, so its sentry needs `--staticpeers` with an EL enode that has a TCP port.

The standalone sentry has no `--chain` and no `--bootnodes`: it learns genesis, network id and fork ids from txfeed's SetStatus, and peers only from `--staticpeers` / `--discovery.dns`.

### Go feeder on Gnosis: commands

Ports: sentry p2p 30334 (tcp+udp; the Gnosis Erigon uses 30323), sentry gRPC 127.0.0.1:29091, Lighthouse beacon API 127.0.0.1:25052, node diff port 127.0.0.1:28572. `GNOSIS_PEERS` is the comma-joined `gnosisBootnodes` list.

```
# build (Go 1.26, Erigon v3.7.1 checkout)
cd <erigon-v3.7.1> && go build -o <ops-dir>/bin/sentry ./cmd/sentry
ERIGON_SRC=<erigon-v3.7.1> OUT=<ops-dir>/bin/z6m-txfeed tools/txfeed/make.sh build

# 1. sentry (idles until txfeed sets its status)
setsid nohup <ops-dir>/bin/sentry --datadir=<ops-dir>/data/sentry-gnosis \
  --sentry.api.addr=127.0.0.1:29091 --port=30334 --maxpeers=50 --nat=none \
  --discovery.dns= --staticpeers=$GNOSIS_PEERS --log.console.verbosity=info \
  >> <ops-dir>/logs/sentry-gnosis.log 2>&1 < /dev/null &

# 2. txfeed
setsid nohup <ops-dir>/bin/z6m-txfeed -chain gnosis -sentry 127.0.0.1:29091 \
  -cl http://127.0.0.1:25052 -node http://127.0.0.1:28572 \
  >> <ops-dir>/logs/txfeed-gnosis.log 2>&1 < /dev/null &
```

| Step | Check |
|---|---|
| Start order | Erigon and node up, then sentry, then txfeed. Not strict: txfeed retries the sentry, the EL and the node, and buffers posts while the node is down |
| txfeed log | `status set; listening`, then counters every 30 s: `received` and `requested` rising means peers accept the Gnosis status and gossip; `posted` and `accepted` rising means the node takes them |
| Wrong chain | Peers drop the sentry: `received` stays 0 |
| Node | `txpool_status` on the diff port; VALID line `pool_hits` / `pool_warmed` on blocks with txs |
| Off | SIGTERM txfeed, then the sentry (by recorded pid) |

### Poller on Gnosis

| Piece | Gnosis 100 |
|---|---|
| Source | Erigon `--chain=gnosis` HTTP RPC with `txpool` in `--http.api` |
| Feeder | `python3 -I tools/txfeed/rpc_feed.py --el http://127.0.0.1:28545 --node http://127.0.0.1:28572` |
| Node | Pool and pre-execution on by default; needs `--diff-port`; `--no-txpool` turns both off; needs a chain-100 entry in `kKnownChainConfigs` |
| Start order | Node, then feeder (the feeder retries the node) |
| Check | Feeder status line `posted` and `accepted` rising; VALID line `pool_hits` / `pool_warmed` above 0 on blocks with txs |
