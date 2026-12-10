# Running the 2 of 2 proving loop from the tree

`rollup/ops/` starts, stops and reports the proving stack on a host with a remote GPU box: the box prove server (ZisK and Airbender in one process), the SSH tunnel to it, and the live loop under a restart supervisor. Every machine value comes from one env file.

| Item | Value |
|---|---|
| Scripts | `rollup/ops/{start,stop,status,supervise_loop,deploy}.sh`, `box/run_server.sh`, `check_health.py`, `render_config.py` |
| Machine settings | `rollup/ops/ops.env` (copy of the tracked `ops.env.example`, ignored by git), or any file named by `Z6M_OPS_ENV` |
| Loop config | `config.example.json` rendered into `LOOP_CONFIG`: test mode, 2 of 2 (`legs zisk,airbender`), range 10, Airbender batches of 5 joined in-proof, `range_align 10`, Sepolia with a reuse map |
| Pid files | `OPS_HOME/run/loop.pid` (supervisor), `tunnel.pid`, `anvil.pid`; box `BOX_D/server.pid` |
| Logs | `OPS_HOME/logs/loop.log`, `tunnel.log`, `tunnel.out`; box `BOX_LOGS/BOX_LOG_NAME` (rotated at 200 MB, 2 kept) |
| Not covered | Node, Lighthouse, sentry, txfeed, tracker, dashboards: they have their own start scripts on the host |

## Files

| File | Does |
|---|---|
| `env.sh` | Sourced by every script: loads the env file, checks the required values, sets `TMPDIR=OPS_HOME/run/tmp`, the SSH command and the pid helpers |
| `start.sh` | Uploads the guest program (when its sha256 differs), the keys and `box/run_server.sh` (as `BOX_SERVER_FILE`, new inode) to the box; starts the box server unless one from the same file runs; starts the tunnel; checks `/v1/health` against `KEYS_JSON`, `GUEST_ELF_SHA256`, `AB_GUEST_SHA256`; starts anvil only if the config names `anvil_rpc`; starts `supervise_loop.sh`. Skips every part that runs |
| `supervise_loop.sh` | Runs `LOOP_SRC/rollup/live/z6m_live.py --config LOOP_CONFIG`, restarts it 5 s after it exits, forwards TERM |
| `stop.sh` | TERM to the process groups of loop, anvil and tunnel (30 s each), then the box server. `--keep-box` leaves the box server running |
| `status.sh` | Read only. Per component: path, commit marker, sha256 (config, `z6m_live.py`, driver, guest script, guest ELF against its pin, keys, ziskemu); tunnel and supervisor pids; prove server health; loop `status.json`; box (server pid, commit markers, sha256 of server, Airbender prover, ZisK host, ELF, Airbender guest; GPUs; disk). `--no-box` skips SSH |
| `deploy.sh` | Exports a commit into `DEPLOY_ROOT/<sha9>` with a `DEPLOYED` marker; `--driver` also archives the submodules and builds `z6m_rollup` (Release, `ZILK_ROLLUP_BACKEND=ON`, `Z6M_EEZ=ON`, `cxx23.cmake`, 12 jobs) |
| `box/run_server.sh` | The box prove server: `--prover zisk:0 --prover airbender:1 --gpu-pool --gpus 0,1`, adaptive range batching (min 5), ZisK resident (idle 3600 s), Airbender range guest (max 20 blocks), retention 12 GB and 32 programs; log rotation and Airbender run trimming every 5 min; restarts the server 5 s after exit |

## First setup

| Step | Command |
|---|---|
| 1 | `cp rollup/ops/ops.env.example rollup/ops/ops.env` and fill every value |
| 2 | Render the config: `bash -c '. rollup/ops/env.sh && python3 -I rollup/ops/render_config.py > "$LOOP_CONFIG.new" && mv "$LOOP_CONFIG.new" "$LOOP_CONFIG"'` |
| 3 | Deploy the loop and driver trees: `rollup/ops/deploy.sh <commit> --driver`, then set `LOOP_SRC` and `DRIVER_SRC` to the printed directory and render the config again (step 2) |
| 4 | Box side, once per generation: server, Airbender prover and calldata tool under `BOX_AB/bin`, Airbender rollup guest at `BOX_AB_GUEST.{bin,text}`, ZisK host prover under `BOX_ZISK_SRC`, circuits tree at `BOX_SRC`, ZisK keys installed (`rollup/scripts/zisk_keys.sh`). Write a `DEPLOYED` file holding the commit into each tree so `status.sh` can name it |

## Start order of the whole host

| Order | Component | Started by |
|---|---|---|
| 1 | Node (`z6m_node`) | host node script |
| 2 | Lighthouse | host script; refuses without the node |
| 3 | Sentry, then txfeed | host scripts |
| 4 | Proving stack | `rollup/ops/start.sh` |
| 5 | Tracker (`gnoproofs/server.py`) | host tracker script ([telemetry.md](telemetry.md)) |
| 6 | Dashboards, then the port redirect | host dashboard scripts ([telemetry.md](telemetry.md)) |

Stop in reverse order. `rollup/ops/stop.sh` touches only order 4.

## Status

`rollup/ops/status.sh` (add `--no-box` without SSH). A component without a `DEPLOYED` or `.commit` marker and outside a git checkout prints `no marker`. The prove server health carries guest program hashes and tool versions but no binary hash; the box section reads the server binary sha256 over SSH.

## Deploy from a named commit

| Step | Command |
|---|---|
| 1 | `rollup/ops/deploy.sh <commit>` (loop only) or `deploy.sh <commit> --driver` (loop and driver); it prints the generation now running |
| 2 | Note the current `LOOP_SRC` and `DRIVER_SRC` in the env file: that is the rollback generation |
| 3 | Set `LOOP_SRC` (and `DRIVER_SRC`) to the new directory; render `LOOP_CONFIG` again (first setup step 2) |
| 4 | `rollup/ops/stop.sh --keep-box && rollup/ops/start.sh` |
| 5 | `rollup/ops/status.sh`: the new commit, the driver sha256, `keys and guest programs match`; then watch `provenLag` fall in the loop line |

A new guest program also needs the box generation (step 4 of first setup), new pins in the env file and settlement contracts that accept its keys ([settlement_deployments.md](settlement_deployments.md)).

## Roll back to the previous generation

| Step | Command |
|---|---|
| 1 | Set `LOOP_SRC` and `DRIVER_SRC` back to the previous `DEPLOY_ROOT/<sha9>`; render `LOOP_CONFIG` again (first setup step 2) |
| 2 | `rollup/ops/stop.sh --keep-box && rollup/ops/start.sh` |
| 3 | `rollup/ops/status.sh` shows the previous commit |

Keep the current and the previous generation in `DEPLOY_ROOT`; delete older ones. The loop's run directory is shared by both generations, so a rollback across a store format change is not supported.

## Display start

The tracker config key `display` sets where the pages begin; nothing is deleted from the database and removing the key shows everything again. It applies to every dashboard that reads the tracker, the public one included.

| Key | Current value | Effect |
|---|---|---|
| `display.from_block` | `49718611` | First Gnosis block shown: the block after the anchor (49,718,610) of the settlement contract in use since the 15:20 UTC restart on 2026-12-10, from which every range settled 2 of 2 on Sepolia with no failure or jump. Ranges, gap lines, settlements, contracts (by anchor), incidents, chart series and every count and percentile start there; windows longer than that history show what exists |
| `display.eez_run` | `0x25a5cc106eea7138` (the Sepolia run) | EEZ shows that run only: accepted and reverted batches and proved batches no accepted batch replaced; devnet runs, their notes and shape table leave the page |
| `display.eez` | `"off"` | Gnosis not yet in the EEZ registry: the EEZ page keeps its full layout with empty states and the Sepolia registry facts, and no earlier rollup rows. Remove the key once the Gnosis feed is in |

The In flight section on Proofs has three panels, each on its own clock: Blocks (the range being collected), Proving (ZisK and Airbender, one lane each) and Settled (the range being posted and the last one settled). It polls `/api/inflight` every `inflight_poll_s` (1 s) on the private dashboard and every `public_inflight_poll_s` (3 s) on the public one. Answers carry `Cache-Control: public, max-age=1`, so a forwarder may cache that path for 1 s.

The earlier runs stay in [eez_two_of_two.md](eez_two_of_two.md) and [settlement_deployments.md](settlement_deployments.md).

## Public instance

A second dashboard with `--public` (config `public: true`) is the one to show outside the machine. The private instance is unchanged. Bind it to `127.0.0.1` on port 8600 and reach it only through an outbound tunnel.

| Public mode | Effect |
|---|---|
| Pages | Node, Logs, Proofs and EEZ; no `/metrics` or `/design` previews (404) |
| Logs | Every line, on the Logs tabs and in Recent errors, is redacted first: IP addresses with or without port, host:port pairs, URLs whose host is not sepolia.etherscan.io, etherscan.io, gnosisscan.io or github.com, file paths, libp2p peer ids, multiaddrs, enode and ENR records, process ids, `.ts.net`, tunnel and local names become `[redacted]`. A line still matching a private pattern is dropped and counted in the server's own log. The text filter runs on redacted lines; at most 500 lines per request |
| Node page | No services, devices or mounts |
| Answers | Strings are scrubbed of private and tailnet addresses, home and mount paths, enode and ENR records, `localhost` URLs and this machine's names; process ids and listen addresses are dropped. CPU, cores, memory and disk sizes stay |
| Methods | GET and HEAD; anything else 405 |
| Load | Per-client limit of 240 requests a minute (bursts of 120; `public_rate`, `public_burst`), keyed on `CF-Connecting-IP` when the peer is loopback; API answers shared for 3 s with `Cache-Control: public, max-age=3`; 4 MiB and 20 s caps; 32 requests at once |
| Headers | The private instance's CSP and `nosniff`, plus `X-Robots-Tag: noindex`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`; `/robots.txt` disallows all |

`DASH_PUBLIC_URL=http://127.0.0.1:8600 python3 -m unittest tools/dashboard/test_public.py` scans a running public instance for private details.

A Cloudflare quick tunnel gives it a public address without opening a router port:

| Step | Action |
|---|---|
| 1 | Download the `cloudflared` binary for the platform from its official GitHub releases into a user directory and make it executable; no root is needed |
| 2 | `cloudflared tunnel --url http://127.0.0.1:8600` |
| 3 | Read the random `https://<words>.trycloudflare.com` address it prints and share that |
| 4 | Stop it with Ctrl-C, or by its PID |

The address changes on every start. A fixed custom domain needs a named tunnel and a domain on a Cloudflare account. The tunnel is an outbound connection: no inbound port is opened and visitors see Cloudflare's addresses, not the machine's.

## Boot units (proposal, not installed)

Nothing here starts at boot. Installing units needs the owner's decision. Proposed user units, with `loginctl enable-linger`:

| Unit | Type | Runs | Order |
|---|---|---|---|
| `z6m-node.service` | simple, `Restart=on-failure` | node, flags as the host script | first |
| `z6m-lighthouse.service` | simple, `Restart=on-failure` | Lighthouse | `After=z6m-node` |
| `z6m-sentry.service`, `z6m-txfeed.service` | simple | sentry, txfeed | `After=z6m-node` |
| `z6m-proving.service` | oneshot, `RemainAfterExit=yes` | `ExecStart=rollup/ops/start.sh`, `ExecStop=rollup/ops/stop.sh` | `After=network-online.target z6m-node` |
| `z6m-tracker.service`, `z6m-dashboard.service` | simple | tracker, dashboards | `After=z6m-proving` |

The supervisor and the box server already restart their children; units would add start at boot and restart of the node and Lighthouse.
