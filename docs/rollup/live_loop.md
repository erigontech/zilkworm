# The live loop proves every block at the tip and settles on a local anvil

`rollup/live/z6m_live.py` leaf-proves each block of a chain as soon as `z6m_node` has it, and settles short ranges of proven blocks on `GnosisRangeVerifier` on a local anvil (chain 31337). Only settlement waits. Settlement never goes anywhere but that anvil. The driver is described in `driver.md`; the contract in `settlement.md`.

## One block job per block, one range job per settlement

| Step | What happens | Who does it |
|---|---|---|
| Block job | `z6m_rollup --from n --to n` on the shared store `<run>/stores/tip` as soon as `/checkpoint` head is at least `n`: witness, leaf, and the single-block wrap and calldata | `z6m_rollup` |
| Proven | `facts.json` of the block gives hash, parentHash, timestamp, gas and txs; a `block proven` event is written | Supervisor |
| Settlement range | Range `[f, t]` with `f = terminalNumber() + 1`, every block proven, `t <= tip - settle-depth`, `t - f + 1 <= range-size` | Supervisor |
| Range job | `z6m_rollup --from f --to t` on the same store: leaves come back `skipped`, then fold, wrap, calldata | `z6m_rollup` |
| Settle | `cast send ... submitRange(bytes,uint256[24],bool)` | Supervisor |
| Resume | `nextFrom = terminalNumber() + 1`, read from the contract at start, after each settle and every 15 s | Supervisor |

One driver runs at a time because the store has one lock; a block proves in about 1.2 s against 5 s blocks. Block jobs have priority over range jobs. A partial range (fewer than `range-size` blocks, all deep enough) settles once its oldest block has waited `settle-max-wait-s`; a full range settles at once. The range stage durations `witness` and `leaf` are the sums of the block jobs' own times, since the range job skips them.

## Which parts are not C++ and why

| Part | Language | Why |
|---|---|---|
| `z6m_live.py` | Python 3, standard library only | Thin process supervisor: polls files and HTTP, spawns `z6m_rollup` and Foundry's `cast`. All proving work is in the C++ driver |
| Deployment and settlement | Foundry (`forge`, `cast`) | The contracts are Solidity; `e2e_anvil.sh` uses the same calls |

## Where each fact comes from

| Fact | Source (`--witness-source node`) | Source (`rpc` fallback) |
|---|---|---|
| Chain tip, head hash, head state root | `z6m_node` `GET /checkpoint` (`head`, `block_hash`, `state_root`) | Erigon `eth_getBlockByNumber latest` |
| Witness | `z6m_getWitness` through the driver | Erigon `debug_executionWitness` |
| Block hash, parentHash, timestamp, gas, txs | `facts.json` in the store | same |
| Deployment anchor | `/checkpoint` head seen `settle-depth` blocks earlier | Erigon head, same rule |
| Chain block time | Timestamps of the last 64 proven blocks | same |

`status.json` `sources` names the origin of each item (`node`, `erigon`, `store`, `anvil`). Under `node`, Erigon is not read at all. The anchor is the head seen `settle-depth` blocks before deployment; if it is replaced the settlement halt below triggers and `reset_anchor.sh` recovers.

## Every chain-specific value is a flag or a config key

`--config FILE` is a JSON object whose keys are flag names with underscores (`config.example.json`). Flags override it. Nothing is chain-specific in the code: `--chain` and `--chain-id` have no defaults.

| Flag | Default | Meaning |
|---|---|---|
| `--run-dir` | required | The run root (`live/`, `anvil/`, `stores/`, `logs/`, `tmp/`) |
| `--chain`, `--chain-id` | required | Driver chain name and the chain id used in store paths and the deployment |
| `--witness-source` | `node` | `node` or `rpc` |
| `--node-url` | `http://127.0.0.1:18572` | `z6m_node`: `/checkpoint` and the driver's node source |
| `--erigon-rpc` | `http://127.0.0.1:18545` | Used only with `--witness-source rpc` |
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
| Switch chain | Point `start_live.sh` at a config for the new chain (`LIVE_CONFIG`), then `reset_anchor.sh` |

## The loop is not reboot-safe

Nothing restarts the processes after a reboot. Anvil state is dumped every 30 s, so a crash can lose up to 30 s of settlements. The loop re-reads the contract every 15 s and after each settle; if `terminalNumber()` is lower than before (state loaded from an older dump), it proves again from `terminal + 1` as long as those blocks are inside the node's witness window. If the state file is lost, the loop stops in state `error` until `reset_anchor.sh`.
