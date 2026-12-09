# Node dashboard

Read-only dashboard for a zilkworm-node. It tails the node log and never contacts the node's RPC or engine ports.

Shows:
- throughput (Mgas/s), block time percentiles, block delay, gas and txs per block, per-stage timings, from the `"newPayload":"VALID"` JSON log lines Every graph's head label is its plotted value at the head (throughput: the 20-block rolling value); a reference label too close to it yields.
- error detection (`INVALID`, root mismatch, crash lines seen live in the last 30 minutes)
- a Logs tab (node log plus extra sources) with level filter, search and pause
- storage: one stacked bar per filesystem: zilkworm's files (database vs exports) plus the filesystem's free space, so the bar total = zilkworm + free; labelled with the disk model (sysfs `/sys/block`, else the mount source and statvfs size). Path size = its contents (allocated bytes, walked on a thread every 2 min); disk fill only as an ≥80% alert. Units and containers feed the terminal view and node status, not web lists
- node CPU (100% = one core busy; 60 s average plus a 5 min graph of 2 s samples, with the host CPU model and core count) and node memory (cgroup `memory.current` vs its limit; process vs page cache)
- Status strip under the Overview header: sync status, error count, valid/invalid totals; red on errors, and a Recent errors card opens under the main card
- Main card: throughput with block time mean · p50 · p95 (p99) under it; last block processed (number, sync badge, then ms, delay, Mgas, txs) with gas and txs per block
- Layout (≥1100 px): main card on top; left column Recent blocks charts + Processing stages; right column System (CPU, memory, storage) over Txfeed. One column below 1100 px; the sidebar becomes a top bar below 860 px
- Txfeed: share of block txs the pool held and had pre-executed (`pool_hits`, `pool_warmed` on VALID lines), the current set from the node's `txpool pending=...` status line, and gossip rates from the txfeed log (`logs.txfeed`)
- Theme: toggle in the sidebar (stored), or `?theme=light|dark` in the URL for one load

Missing optional sources (logs, containers, units, paths) are hidden.

## Run

    tools/dashboard/node_dashboard.py --node-log PATH --web                  # http://127.0.0.1:8590/
    tools/dashboard/node_dashboard.py --config config.json --web
    tools/dashboard/node_dashboard.py --config config.json                   # terminal view
    tools/dashboard/node_dashboard.py --config config.json --once            # one JSON snapshot

Python 3 stdlib only; the page loads nothing external. It binds to 127.0.0.1 by default; use an SSH tunnel to reach it remotely.

## Config

JSON, see `config.example.json`. Flags override it (`--node-log`, `--log NAME=PATH`, `--container`, `--unit`, `--disk NAME=PATH`, `--network`, `--bind`, `--port`, `--allowed-host`).

| key | meaning |
|---|---|
| `node_log` | node log file (required) |
| `network` | label in the header, default `mainnet` |
| `bind`, `port` | web address, default `127.0.0.1:8590` |
| `allowed_hosts` | extra `Host` header values accepted (name or IP); `127.0.0.1`, `localhost`, `[::1]` and `bind` always are, others get 403 (DNS-rebinding guard). Set it when serving on a LAN address |
| `logs` | name to path, extra sources for the Logs tab |
| `node_container` | docker container running the node; adds its status and image to the header |
| `build_tag_file` | optional: file holding the running build tag (written at each swap); shown under the logo with time since the swap |
| `containers` | docker containers listed as services |
| `container_logs` | inside the node's container (no docker CLI): container -> log name; a container shows running while its log moves |
| `units` | systemd user units listed as services |
| `disks` | name to path; the storage panel shows the size of zilkworm's files under each path plus the filesystem's free space, labelled with the disk model (no default) |

Run inside the node's container: the runner starts the copy shipped with the build (`node-<tag>/dashboard`) and restarts it at each swap; memory and uptime come from the container's own cgroup and `/proc`, other containers from `container_logs`.
