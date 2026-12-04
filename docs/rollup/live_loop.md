# The live loop proves every block at the tip and settles on a local anvil

`rollup/live/z6m_live.py` leaf-proves each block of a chain as soon as `z6m_node` has it, and settles short ranges of proven blocks on `GnosisRangeVerifier` on a local anvil (chain 31337). Only settlement waits. Settlement never goes anywhere but that anvil. The driver is described in `driver.md`; the contract in `settlement.md`.

| Source chain | `chain` | `chain_id` | Erigon RPC | `z6m_node` | Role |
|---|---|---|---|---|---|
| Gnosis mainnet | `gnosis` | 100 | `127.0.0.1:28545` | `127.0.0.1:28572` | Primary configuration (`config.example.json`) |
| Chiado | `chiado` | 10200 | `127.0.0.1:18545` | `127.0.0.1:18572` | Still accepted |

Both chains run on the one rollup leaf ELF; the guest takes the chain from its input, and the leaf checks the chain id in the stream it commits.

## One block job per block, one range job per settlement

| Step | What happens | Who does it |
|---|---|---|
| Block job | `z6m_rollup --from n --to n` on the shared store `<run>/stores/tip` as soon as `/checkpoint` head is at least `n`: witness, leaf, and the single-block wrap and calldata | `z6m_rollup` |
| Proven | `facts.json` of the block gives hash, parentHash, timestamp, gas and txs; a `block proven` event is written | Supervisor |
| Settlement range | Range `[f, t]` with `f = terminalNumber() + 1`, every block proven, `t <= tip - settle-depth`, `t - f + 1 <= range-size` | Supervisor |
| Range job | `z6m_rollup --from f --to t` on the same store: leaves come back `skipped`, then fold, wrap, calldata | `z6m_rollup` |
| Settle | `cast send ... submitRange(bytes,bytes,bool)`, the proof as one `0x` hex string | Supervisor |
| Resume | `nextFrom = terminalNumber() + 1`, read from the contract at start, after each settle and every 15 s | Supervisor |

One driver runs at a time because the store has one lock; a block proves in about 1.2 s against 5 s blocks. Block jobs have priority over range jobs. A partial range (fewer than `range-size` blocks, all deep enough) settles once its oldest block has waited `settle-max-wait-s`; a full range settles at once. The range stage durations `witness` and `leaf` are the sums of the block jobs' own times, since the range job skips them.

## Which parts are not C++ and why

| Part | Language | Why |
|---|---|---|
| `z6m_live.py` | Python 3, standard library only | Thin process supervisor: polls files and HTTP, spawns `z6m_rollup` and Foundry's `cast`. All proving work is in the C++ driver |
| Deployment and settlement | Foundry (`forge`, `cast`) | The contracts are Solidity; `e2e_anvil.sh` uses the same calls |

## Where each fact comes from

| Fact | Source (`--witness-source node`) | Source (`rpc` fallback) | Source (`dir` dry run) |
|---|---|---|---|
| Chain tip, head hash, head state root | `z6m_node` `GET /checkpoint` (`head`, `block_hash`, `state_root`) | Erigon `eth_getBlockByNumber latest` | `<dir>/<n>/block.json`, one block per `chain-block-time-s` (default 5 s) |
| Witness | `z6m_getWitness` through the driver | Erigon `debug_executionWitness` | Files in `<dir>/<n>/` through the driver `--witness-dir` |
| Block hash, parentHash, timestamp, gas, txs | `facts.json` in the store | same | same |
| Deployment anchor | `/checkpoint` head seen `settle-depth` blocks earlier | Erigon head, same rule | `--dir-from` |
| Chain block time | Timestamps of the last 64 proven blocks | same | `--chain-block-time-s` |

`status.json` `sources` names the origin of each item (`node`, `erigon`, `store`, `anvil`). Under `node`, Erigon is not read at all. The anchor is the head seen `settle-depth` blocks before deployment; if it is replaced the settlement halt below triggers and `reset_anchor.sh` recovers.

## Every chain-specific value is a flag or a config key

`--config FILE` is a JSON object whose keys are flag names with underscores (`config.example.json`). Flags override it. `--chain` and `--chain-id` have no defaults. The loop refuses to start (exit 2) when `chain` is not `chiado` or `gnosis`, when `chain_id` is not the id of that chain, or when `elf_sha256` is missing (allowed only with the `dir` source) or the ELF differs.

| Flag | Default | Meaning |
|---|---|---|
| `--run-dir` | required | The run root (`live/`, `anvil/`, `stores/`, `logs/`, `tmp/`) |
| `--chain`, `--chain-id` | required | `gnosis` 100 or `chiado` 10200; passed to the driver (`--chain`), which passes the id to the leaf (`--chain-id`); store paths and the deployment use the id |
| `--witness-source` | `node` | `node`, `rpc` or `dir` |
| `--node-url` | per chain (table above) | `z6m_node`: `/checkpoint` and the driver's node source |
| `--erigon-rpc` | per chain (table above) | Used only with `--witness-source rpc` |
| `--witness-dir`, `--dir-from`, `--dir-to` | none | `dir` source: sample directory, anchor block, last block replayed |
| `--elf-sha256` | required unless `dir` | Pin: the loop refuses to start unless the ELF has this sha256, and passes it to the leaf as `Z6M_ZISK_ELF_SHA256` |
| `--anvil-rpc` | `http://127.0.0.1:18595` | Settlement chain; must be loopback and chain id 31337 |
| `--settle-depth` | 2 | A block settles only when it is at least this far below the tip |
| `--range-size` | 4 | Maximum blocks per settlement range |
| `--settle-max-wait-s` | 60 | Wait before a partial range settles |
| `--parallel` | 1 | Only 1 is supported (one driver per store) |
| `--backend` | `mock` | Passed to the driver; `zisk` needs `--verifier-address` for the deployment |
| `--driver`, `--leaf-cmd`, `--elf`, `--ziskemu` | build paths | Driver binary, leaf command, rollup ELF (sha256 pinned per run), emulator |
| `--contracts-dir`, `--vectors` | repo paths | Foundry project and the shared vectors that hold the example keys |
| `--leaf-vk`, `--root-c`, `--recurser-vk` | from the vectors | Keys passed to the driver |
| `--witness-generator` | none | Circom fold witness generator for the driver cross-check |
| `--rpc-concurrency` | 2 | Erigon fallback only |
| `--chain-block-time-s` | measured | Override of the measured block time |

## Deployment anchors at the head minus the settle depth

| Rule | Detail |
|---|---|
| Trigger | `<run>/live/deployment.json` is absent |
| Anchor | The head seen `settle-depth` blocks earlier (number, hash, state root from `/checkpoint`); the loop waits for that history before deploying |
| Deploy | `contracts/script/DeployAndSubmit.s.sol` with the mock verifier, then `terminalNumber()` is checked against the anchor |
| Refusal | The supervisor refuses to deploy or send unless `cast chain-id` of the settlement RPC is 31337 and its host is loopback; `MockZiskVerifier` keeps its own chain check |
| Existing file | A `deployment.json` for another `chain` or `sourceChainId` than the config, or whose contract has no code on anvil, stops the loop in state `error` until `reset_anchor.sh` |

## Reorgs are detected from node data only

| Check | Rule | Action |
|---|---|---|
| Head hash | Each tick the `/checkpoint` head hash is compared with the cached `facts.json` hash at that height | `block reorged` event, the height's job dir `<store>/<chainId>/jobs/block/<n>/` is deleted, the height is re-proven |
| Parent chain | When block `n` is proven, its `parentHash` must equal the cached hash of `n-1`, and the cached `n+1` must name the hash of `n` as parent | The block that does not chain is dropped the same way; reproving it repeats the check, so the walk continues down or up as far as the cache disagrees |
| Cached witnesses | The node source does not re-check cached witnesses (`tracks_canonical_chain()` is false), so the loop deletes the stale job dir itself. Leaves and proof-store entries validate by content hash on load and are redone | |

`reorged` events carry `block`, `oldHash` and the new `hash` when known. `status.json` `reorgs` counts them since the loop started.

## A range settles only on a verified chain

| Check | Rule |
|---|---|
| Start | A range job starts only when every block from the range end up to the tip is cached, they chain by `parentHash`, and the tip block has the `/checkpoint` head hash |
| Before send | The chain head is read again: node `/checkpoint` under the node source, Erigon `latest` under `rpc`. If that re-read fails, nothing is sent and the finished range stays pending. The range end must be at or below the tip and chain to the re-read head. While the new tip is not proven yet the range stays pending silently; it is retried after block proving, which keeps priority, when the tip, head hash or proven head changes, or every 3 s. Terminal cases: a contract terminal at or above the range end means already settled (`settle done` with message "already settled"); any other terminal that is not `from - 1` drops the range. A range is also dropped (`loop warning`, retry state reset, attempt count kept so logs are not overwritten) if settlement is halted or any block of the range is missing or changed since the job started. A calldata terminal hash that differs from the proven block's hash is a settle failure: `settle failed`, `range failed`, retried with backoff |

## Disk use is bounded on a timer

Every 60 s with no job running: job dirs, proof entries and ranges more than 64 blocks below the terminal are pruned; files in the store `work/` older than 10 minutes are removed; the store `events.jsonl` is cut to its last 20 MB once it passes 40 MB; `<run>/logs/` keeps its newest 500 files; cached block records at or below the terminal are dropped. With 2000 unsettled blocks cached (settlement halted) block proving pauses with a `loop warning`.

## Settlement halts when a settled block is replaced

| Rule | Detail |
|---|---|
| Check | Each tick the first proven block above the contract terminal must name the contract `terminalHash` as its parent |
| On mismatch | State `settle_halted`, `settleHalted` true with `settleHaltReason`, a `loop warning` event. Tip proving continues; no range job starts |
| Recovery | `reset_anchor.sh`, then `start_live.sh` (redeploys at the current head). Nothing automatic |

## The run directory holds these files

| Path | Writer | Content |
|---|---|---|
| `<run>/live/events.jsonl` | supervisor | Loop events, one JSON object per line; past 50 MB it is replaced atomically by its last 20 MB |
| `<run>/live/status.json` | supervisor | Heartbeat every 1.5 s from its own thread, independent of node polls, written atomically |
| `<run>/live/deployment.json` | supervisor | Contract addresses and anchor |
| `<run>/stores/tip/` | driver | The shared driver store (`driver.md`); job dirs, proof entries and ranges older than 64 blocks below the terminal are pruned after each settle |
| `<run>/logs/` | supervisor | `block.<n>-<n>.attempt<k>.log`, `range.<f>-<t>.attempt<k>.log`, `<f>-<t>.settle.attempt<k>.{json,err}`, `deploy.log` |
| `<run>/anvil/` | anvil | State file and log |

## Events and status follow schema version 1

Event fields (version 1): `v`, `ts`, `stage`, `status`, `backend`. Range lines add `range`, `from`, `to`, `attempt`. Stages `witness`, `leaf`, `fold`, `wrap`, `calldata`, `settle` take `running`, `done`, `failed` and belong to settlement ranges; `range` takes `done`, `failed`; `loop` takes `started`, `stopped`, `deployed`, `retrying`, `warning`.

| Stage and status | Extra fields |
|---|---|
| `block` `running` | `block`, `attempt` |
| `block` `proven` | `block`, `hash`, `txs`, `gasUsed`, `steps`, `durationMs`, `attempt` |
| `block` `failed` | `block`, `error`, `durationMs`, `attempt` |
| `block` `reorged` | `block`, `oldHash`, `hash` |
| `witness` done | `durationMs`, `blocks`, `txs`, `gasUsed`, `witnessBytes` (MFBD bytes under the node source) |
| `leaf` done | `durationMs`, `blocks`, `stepsTotal`, `stepsPerBlock` |
| `fold`, `wrap`, `calldata` done | `durationMs`, plus `folds`, `wrapper`, `calldataBytes` |
| `settle` done | `durationMs`, `txHash`, `settleGas`, `settledTerminal`, `terminalHash` |
| `range` done | `blocks`, `txs`, `gasUsed`, `stepsTotal`, `durations`, `totalMs` (first block start to settle), `txHash` |

`status.json` fields: `state` (`starting`, `proving`, `waiting_for_tip`, `retrying`, `settle_halted`, `error`), `chain`, `chainId`, `elfSha256` (first 16 hex), `witnessSource`, `witnessUrl` (host and port), `sources`, `rangeSize`, `depth` (equals `settleDepth`), `settleDepth`, `parallel`, `chainTip`, `chainTipTimestamp`, `nodeHead`, `provenHead`, `provenLag`, `settledLag`, `settledTerminal`, `settledTerminalHash`, `nextFrom`, `inFlight`, `pending` (the finished range waiting to settle, or null), `reorgs`, `settleHalted`, `settleHaltReason`, `rangeVerifier`, `perBlockMs` (leaf time), `chainBlockTimeS`, `behind`, `behindReason`, `lastError`.

`provenHead` is the highest block such that every block from `settledTerminal + 1` up to it is proven. `provenLag` is `chainTip - provenHead`; `settledLag` is `chainTip - settledTerminal`.

## Failures retry the same job

| Case | Behaviour |
|---|---|
| Block job fails (including a witness not yet available) | `block failed`, retry after 2 s, 5 s, then 10 s |
| Range job or settle fails | `<stage> failed` and `range failed`, retry after 10 s, 30 s, then 60 s (counted per range start block); the store keeps finished jobs, so a rerun skips them. A range is never skipped |
| Node, Erigon or anvil unreachable | `state` is `retrying`, a `loop retrying` event per outage (repeated at most every 5 minutes), polling continues. After 120 s of anvil being unreachable `z6m_live.py` exits with code 3 so the supervisor script restarts anvil; on reconnect a missing contract halts settlement and names `reset_anchor.sh` |
| Driver hangs | A watchdog kills the process group after `max(120 s, 10 x measured block job time x blocks)` and the job fails; `--leaf-timeout-s` (default 100) is passed to the driver |
| Internal error | Logged with a traceback to the supervisor log, a rate-limited `loop warning`, the loop continues |
| Contract terminal already at `to` | `settle done` with `txHash` null and message "already settled" |
| Witness window passed | `loop warning` naming `reset_anchor.sh` |
| SIGTERM or SIGINT | The driver is terminated, `loop stopped` is written, exit 0 |

## Behind means the lag is large or growing

| Signal | Rule |
|---|---|
| Proven lag | Behind above 6 blocks, or growing: the minimum over the newer half of the last 10 minutes exceeds the older half by 2 or more (needs 5 minutes of samples) |
| Settled lag | Behind above `settle-depth + 4 * range-size + settle-max-wait-s / blockTime`, unless settlement is halted |
| Report | `behind` and `behindReason` in `status.json`; a `loop warning` on the transition and every 5 minutes while behind, with the measured block job time against the block time |

## Scripts outside git start, stop and reset the loop

The scripts that start anvil and the loop live outside git in the run tree (`start_anvil.sh`, `start_live.sh`, `live_supervisor.sh`, `stop.sh`, `status.sh`, `reset_anchor.sh`). The supervisor script restarts `z6m_live.py` 5 s after it exits and starts anvil when it is down.

| Task | How |
|---|---|
| Restart | `stop.sh live`, then `start_live.sh`; the loop resumes from the contract terminal, proving from `terminal + 1` |
| Reset anchor (settlement halted, fell out of the witness window, or switching chains) | `reset_anchor.sh`: moves `deployment.json`, `anvil/state.json`, `stores`, `events.jsonl` and `status.json` to `old-<ts>/`, restarts anvil; then `start_live.sh` redeploys at the current head |
| Switch chain | Point `start_live.sh` at a config for the new chain (`LIVE_CONFIG`), then `reset_anchor.sh` (next section) |

## Switching the loop to Gnosis mainnet

### Config diff from Chiado

| Key | Chiado | Gnosis mainnet |
|---|---|---|
| `chain` | `chiado` | `gnosis` |
| `chain_id` | 10200 | 100 |
| `node_url` | `http://127.0.0.1:18572` | `http://127.0.0.1:28572` |
| `erigon_rpc` | `http://127.0.0.1:18545` | `http://127.0.0.1:28545` |
| `elf` | rollup ELF (`make z6m_guest_zisk_rollup`) | same file |
| `elf_sha256` | sha256 of that ELF | same: `2f20d4a807a0a99ff203d61f05cd283e84a1dd82a9221377ddc7f82f155a0a5b` at G1 tip `d19d5658e` |
| `anvil_rpc` | `http://127.0.0.1:18595` | unchanged; settlement stays on anvil chain 31337 |
| `run_dir` | the run root | a fresh run root, or the same one after `reset_anchor.sh` |

`witness_source` stays `node`. Gnosis mainnet Erigon runs with `--prune.mode=minimal` and serves headers, not `debug_executionWitness`, so `rpc` is not an option there.

### Steps

| # | Step | Result |
|---|---|---|
| 1 | Check `z6m_node` for chain 100 answers `GET http://127.0.0.1:28572/checkpoint` | `head` near the Gnosis tip |
| 2 | `reset_anchor.sh`, or the equivalent below if the run tree has no such script | Old deployment, anvil state, stores, events and status moved to `old-<utc>/`; a fresh anvil (chain 31337) is up |
| 3 | Point `start_live.sh` (`LIVE_CONFIG`) at the Gnosis config | |
| 4 | `start_live.sh` | `loop started` with `chain gnosis (100)`; `loop deployed` anchors at the Gnosis head minus `settle_depth`; block jobs start at anchor + 1 |
| 5 | Check `status.json` and the proving dashboard | `chain` `gnosis`, `chainId` 100, `elfSha256` `2f20d4a807a0a99f` |

### The reset without `reset_anchor.sh`

| # | Step |
|---|---|
| 1 | Stop the loop (SIGTERM to `z6m_live.py`, and its supervisor) and anvil |
| 2 | Move `<run>/live/deployment.json`, `<run>/anvil/state.json`, `<run>/stores`, `<run>/live/events.jsonl`, `<run>/live/status.json` to `<run>/old-<utc>/` |
| 3 | Start a fresh anvil on the settlement port (`anvil --chain-id 31337`, state file under `<run>/anvil/`) |
| 4 | Start the loop with the Gnosis config: with no `deployment.json` it deploys a new range verifier anchored at the current Gnosis head minus `settle_depth` |

A kept `deployment.json` for Chiado stops the loop in state `error` ("deployment.json is for chain chiado (10200) but the config says gnosis (100); run reset_anchor.sh") until it is moved aside.

### Never do these

| Do not | Why |
|---|---|
| Point `anvil_rpc` at Gnosis mainnet, Chiado or any public RPC | The loop refuses any settlement RPC that is not loopback with chain id 31337; `MockZiskVerifier` refuses off 31337. Nothing goes to a public chain |
| Reuse a Chiado `deployment.json` or store with the Gnosis config | Anchor and terminal hashes belong to the other chain |
| Pin a different `elf_sha256` without rebuilding | The loop refuses to start, and the leaf refuses each block (`Z6M_ZISK_ELF_SHA256`) |

## A dry run replays a witness directory

`--witness-source dir` proves blocks from a sample directory with no node. Each `<dir>/<n>/` needs `block.json` (the head is read from it) plus the witness: `raw_block.json` and `witness_raw.json`, or `witness.json`, or `block.mfbd`. A height without a readable `block.json` ends the replay there. The head starts at `dir-from + settle-depth` and advances one block per `chain-block-time-s` up to `dir-to`; the anchor is `dir-from`. Settlement still runs on anvil chain 31337.

```
python3 rollup/live/z6m_live.py --config gnosis.json --witness-source dir \
  --witness-dir <G1>/data/samples --dir-from 49612200 --dir-to 49612212 --chain-block-time-s 5
```

## The loop is not reboot-safe

Nothing restarts the processes after a reboot. Anvil state is dumped every 30 s, so a crash can lose up to 30 s of settlements. The loop re-reads the contract every 15 s and after each settle; if `terminalNumber()` is lower than before (state loaded from an older dump), it proves again from `terminal + 1` as long as those blocks are inside the node's witness window. If the state file is lost, the loop stops in state `error` until `reset_anchor.sh`.
