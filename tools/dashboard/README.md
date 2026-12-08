# Node dashboard

Read-only dashboard for a zilkworm-node. It tails the node log and never contacts the node's RPC or engine ports.

Shows:
- throughput (Mgas/s), block time percentiles, block delay, gas and txs per block, per-stage timings, from the `"newPayload":"VALID"` JSON log lines
- error detection (`INVALID`, root mismatch, crash lines seen live in the last 30 minutes)
- a Logs tab (node log plus extra sources) with level filter, search and pause
- storage: one stacked bar per filesystem (configured paths as segments, other used, free); path size = its contents (allocated bytes, walked on a thread every 2 min; a mount point counts as its filesystem's used space) vs free space. Units and containers feed the terminal view and node status, not web lists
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
| `units` | systemd user units listed as services |
| `disks` | name to path, disk usage panel (default: `System` = `/`) |
| `node_pid_file` | pid file of a node run as a plain process; CPU and memory come from `/proc` when there is no container |
| `views` | Python files adding pages to the web view (`--view PATH`); each defines `view(cfg, feed, status)` returning an object with `nav` (top bar links: `href`, `label`, `icon` as an SVG path) and `get(path, qs)` giving `(body, content_type)` or `None` |
| `view_opts` | options for those pages (`--view-opt NAME=VALUE`) |

## Proving and settlement view

`proving_view.py` adds Blocks, Proving and Settlement tabs to the top bar, beside Overview and Logs:

    tools/dashboard/node_dashboard.py --node-log PATH --web --view tools/dashboard/proving_view.py --view-opt tracker=http://127.0.0.1:8592

It reads the gno-proofs tracker API (`gnoproofs/server.py`) every 15 s and the node head from the node log. `/proving` answers three questions on one screen: how far proving is behind the node head and whether it is running, the last settlement on a public chain, and what each prover proved (time per block over the blocks it proved, multi-block proofs drawn wide, gaps between runs collapsed), with the recent range proofs beside it (click a row for its blocks). MOCK emulator runs are kept out of the proving numbers and named once. `/proving/proofs` lists every proof; `/proving/block/N` shows one block. `/blocks` lists the newest blocks live, one row per block with a chip per proof and a bracket per range carrying its range proofs and settlement; hover or click a chip for its details. `/settlement` lists recent settlements with both range proofs, the 2 of 2 result and the transaction. Data endpoints: `/api/proving?window=24h|7d|30d|all`, `/api/proving/blocks?from=&to=`, `/api/proving/proofs?prover=&offset=&limit=`, `/api/proving/block/N`, `/api/proving/membership?filter=all|pending|open&limit=&before=`, `/api/proving/settlement`.

`redirect.py` keeps an old address answering by redirecting it, e.g. `redirect.py --bind 127.0.0.1 --port 8591 --to-port 8590 --to-path /proving`.

`eez_view.py` adds an EEZ tab (`--view tools/dashboard/eez_view.py --view-opt eez_shadow=<b1 shadow jsonl> --view-opt eez_onchain=<real-proof batches jsonl>`): shadow totals and the batches settled with real proofs.

Tests: `python3 -m unittest test_proving_view` in `tools/dashboard`.

## Metrics

`GET /metrics` serves Prometheus text built from the same data as the pages; sources that are not configured are omitted. Alert rules and a Grafana dashboard are in `telemetry/`; see `docs/rollup/telemetry.md`. Tests: `python3 -m unittest test_prom_metrics` in `tools/dashboard`.
