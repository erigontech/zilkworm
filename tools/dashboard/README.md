# Node dashboard

Read-only dashboard for a zilkworm-node. It tails the node log and never contacts the node's RPC or engine ports.

Shows:
- throughput (Mgas/s), block time percentiles, block delay, gas and txs per block, per-stage timings, from the `"newPayload":"VALID"` JSON log lines
- error detection (`INVALID`, root mismatch, crash lines seen live in the last 30 minutes)
- a Logs tab (node log plus extra sources) with level filter, search and pause
- systemd user units and disk usage of configured paths (containers feed the node status, not a list)
- node CPU (100% = one core busy) and memory (cgroup `memory.current` vs its limit; process vs page cache), host CPU and memory: sampled every 2 s, shown as a 10 s average
- Main card: throughput; last block processed (number, ms, Mgas, txs, delay); block time mean · p50 · p95, gas and txs per block. Error count and valid/invalid totals sit under the sync status, bottom left
- Txfeed: share of block txs the pool held and had pre-executed (`pool_hits`, `pool_warmed` on VALID lines), the current set from the node's `txpool pending=...` status line, and gossip rates from the txfeed log (`logs.txfeed`)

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
| `containers` | docker containers listed as services |
| `units` | systemd user units listed as services |
| `disks` | name to path, disk usage panel (default: `System` = `/`) |
