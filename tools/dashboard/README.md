# Node dashboard

Read-only dashboard for a zilkworm-node. It tails the node log and never contacts the node's RPC or engine ports.

Shows:
- throughput (Mgas/s), block time percentiles, block delay, gas and txs per block, per-stage timings, from the `"newPayload":"VALID"` JSON log lines
- error detection (`INVALID`, root mismatch, crash lines seen live in the last 30 minutes)
- a Logs tab (node log plus extra sources) with level filter, search and pause
- storage: one stacked bar per filesystem (configured paths as segments, other used, free); path size = its contents (allocated bytes, walked on a thread every 2 min; a mount point counts as its filesystem's used space) vs free space. Units and containers feed the terminal view and node status, not web lists
- node CPU (100% = one core busy; 60 s average plus a 5 min graph of 2 s samples, with the host CPU model and core count) and node memory (cgroup `memory.current` vs its limit; process vs page cache)
- Status strip under the Node header: sync status, error count, valid/invalid totals; red on errors, and a Recent errors card opens under the main card
- Main card: throughput with block time mean · p50 · p95 (p99) under it; last block processed (number, sync badge, then ms, delay, Mgas, txs) with gas and txs per block
- Layout (≥1100 px): main card on top; left column Performance charts + Processing stages; right column System (CPU, memory, storage) over Txfeed. One column below 1100 px; the sidebar becomes a top bar below 860 px
- Txfeed: share of block txs the pool held and had pre-executed (`pool_hits`, `pool_warmed` on VALID lines), the current set from the node's `txpool pending=...` status line, and gossip rates from the txfeed log (`logs.txfeed`)
- Theme: toggle in the sidebar (stored), or `?theme=light|dark` in the URL for one load

Fonts are vendored OFL woff2 under `fonts/` (licences in `fonts/LICENSES`), served at `/fonts/<name>.woff2`. Design previews live under `design/<a|b|c>/` at `/design/<d>/<page>`, shared files in `design/shared/`.

Missing optional sources (logs, containers, units, paths) are hidden.

## Run

    tools/dashboard/node_dashboard.py --node-log PATH --web                  # http://127.0.0.1:8590/
    tools/dashboard/node_dashboard.py --config config.json --web
    tools/dashboard/node_dashboard.py --config config.json                   # terminal view
    tools/dashboard/node_dashboard.py --config config.json --once            # one JSON snapshot

Python 3 stdlib only; the page loads nothing external. It binds to 127.0.0.1 by default; use an SSH tunnel to reach it remotely.

## Config

JSON, see `config.example.json`. Flags override it (`--node-log`, `--log NAME=PATH`, `--container`, `--unit`, `--disk NAME=PATH`, `--network`, `--bind`, `--port`, `--allowed-host`, `--prover-url`, `--loop-status-file`, `--block-times`).

| key | meaning |
|---|---|
| `node_log` | node log file (required) |
| `block_times` | optional: JSONL of `{"block", "unix_ms"}` per block, e.g. the node's witness `index.jsonl` (`--block-times PATH`); gives node log lines their UTC time |
| `network` | label in the header, default `mainnet` |
| `bind`, `port` | web address, default `127.0.0.1:8590` |
| `allowed_hosts` | extra `Host` header values accepted (name or IP); `127.0.0.1`, `localhost`, `[::1]` and `bind` always are, others get 403 (DNS-rebinding guard). Set it when serving on a LAN address |
| `logs` | name to path, extra sources for the Logs tab |
| `node_container` | docker container running the node; adds its status and image to the header |
| `prover_url` | optional: prove server base URL; `/metrics` gets its GPU series from `<prover_url>/v1/health`, and the Proofs page's Cost panel lists each GPU's memory, temperature and power |
| `loop_status_file` | optional: the loop's `status.json`; its counters (jumps, reorgs, failed and abandoned settlements) go to `/metrics` |
| `build_tag_file` | optional: file holding the running build tag (written at each swap); shown under the logo with time since the swap |
| `containers` | docker containers listed as services |
| `units` | systemd user units listed as services |
| `disks` | name to path, disk usage panel (default: `System` = `/`) |
| `node_pid_file` | pid file of a node run as a plain process; CPU and memory come from `/proc` when there is no container |
| `views` | Python files adding pages to the web view (`--view PATH`); each defines `view(cfg, feed, status)` returning an object with `nav` (top bar links: `href`, `label`, `icon` as an SVG path) and `get(path, qs)` giving `(body, content_type)` or `None` |
| `view_opts` | options for those pages (`--view-opt NAME=VALUE`) |
| `public` | public mode (`--public`): read only, log lines redacted, scrubbed of machine and network details; `public_rate`, `public_burst` set the per-client limit ([run.md](../../docs/rollup/run.md#public-instance)) |

## Proofs view

`proving_view.py` adds one Proofs tab to the top bar, beside Node and Logs:

    tools/dashboard/node_dashboard.py --node-log PATH --web --view tools/dashboard/proving_view.py --view-opt tracker=http://127.0.0.1:8592

`/proofs` (`proofs_view.html`) reads the gno-proofs tracker (`gnoproofs/server.py`, `/api/ranges`) every 5 s and the node head from the node log.

| Part of the page | Answers |
|---|---|
| State beside the title | Is the chain being proved and settled right now |
| Six figures | Head, proved through, settled through (each with blocks behind), age of the last settlement, ranges verified 2 of 2 in the window, gas per settlement |
| Three charts (window 1 h, 6 h, 24 h) | Seconds from a range's last block to both range proofs and to settlement; range proof time of ZisK and of Airbender; share of blocks in a settled range per interval |
| Incidents | Failures and jumps of the last 24 hours, collapsed; older open incidents are counted, not listed |
| Ranges table | One line per range, newest first: ZisK range proof, Airbender range proof, the 2 of 2 result, time from the last block to settlement, gas, transaction. Ranges in flight sit on top; blocks between ranges that were never proved are one line with the reason |
| An opened line | The range's blocks (age, gas, transactions) with each proof drawn across the blocks it covers: ZisK block proofs, Airbender block proofs or the one-pass range proof, an optional single-block proof. A block is marked only when no proof covers it or a proof failed. Beside them: range proof steps, sizes, public values check, the settlement |

`/proofs?block=N` opens the range that holds block N. The old pages (`/blocks`, `/proving`, `/proving/proofs`, `/proving/block/N`, `/settlement`) redirect to `/proofs`. Data endpoints: `/api/proofs?window=1h|6h|24h&limit=&before=`, `/api/proofs/range/<first>-<last>`, `/api/proofs/block/N`, `/api/proofs/contracts?limit=&before=` (every settlement contract, from the tracker's `/api/contracts`; the Contracts panel, opened from the contract line).

`redirect.py` keeps an old address answering by redirecting it, e.g. `redirect.py --bind 127.0.0.1 --port 8591 --to-port 8590 --to-path /proofs`.

## EEZ view

`eez_view.py` adds an EEZ tab (`--view tools/dashboard/eez_view.py --view-opt tracker=http://127.0.0.1:8592`). `/eez` (`eez_view.html`) shows the registry step of the Proofs ranges from the tracker's `/api/eez_gnosis`: accepted through, the figures and two charts, a two-sentence explainer, one line per accepted range, the About notes, and last the flow diagram with the collapsed "Exactly what the registry checks".

| Text on both pages | Where it comes from |
|---|---|
| About paragraph, note titles and one-line answers, Terms (words, then columns) | The page. One constant per column feeds the header hover and Terms; "settled" wording follows `settlement_source` of `/api/proofs` |
| Proof systems table (Proofs) | The tracker, `gnoproofs/about.py`, as `proof_systems` of `/api/ranges` |
| Guest program, ZisK and Airbender sentences; links to GIP-153 and to the docs at the running commit | The tracker, `/api/sources` (`docs`) |
| A note opened from a link | `/proofs#psys` and the like open and scroll to that note |

Copy rules and the inventory behind the wording: notes are numbered in reading order, each with a one-line answer; very little prose; what leaves a page has a home in `docs/rollup` or `docs/eez/gnosis.md`.

Tests: `python3 -m unittest test_proving_view` in `tools/dashboard`.

## Metrics

`GET /metrics` serves Prometheus text built from the same data as the pages; sources that are not configured are omitted. Alert rules and a Grafana dashboard are in `telemetry/`; see `docs/rollup/telemetry.md`. Tests: `python3 -m unittest test_prom_metrics` in `tools/dashboard`.
