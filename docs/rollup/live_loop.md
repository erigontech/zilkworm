# The live loop proves every block at the tip and settles on a local anvil or on Sepolia

`rollup/live/z6m_live.py` makes a block proof of each block of a chain as soon as `z6m_node` has it, and settles ranges of proven blocks (10 by default) on `GnosisRangeVerifier` (one leg) or `GnosisRangeVerifierMulti` (`--legs zisk,airbender`, the live setup). Only settlement waits. Settlement goes to a local anvil (chain 31337, the default) or, with `--settle-chain sepolia`, to Sepolia (chain 11155111) and nowhere else (`settlement_deployments.md`). Hoodi is not used. The driver is described in `driver.md`; the contract in `settlement.md`.

| Source chain | `chain` | `chain_id` | `z6m_node` | Role |
|---|---|---|---|---|
| Gnosis mainnet | `gnosis` | 100 | `127.0.0.1:28572` | Primary configuration (`config.example.json`) |
| Chiado | `chiado` | 10200 | `127.0.0.1:18572` | Accepted |

Both chains run on the one rollup guest program ELF; the guest takes the chain from its input, and the block-proof command checks the chain id in the stream it commits. The loop is driven by `z6m_node` and a Lighthouse beacon node; no execution client is read.

## One block job per block, one range job per settlement

| Step | What happens | Who does it |
|---|---|---|
| Block job | `z6m_rollup --from n --to n` on the shared store `<run>/stores/tip` as soon as `/checkpoint` head is at least `n`, with `--stop-after block`: witness and block proof only, no fold, wrap or calldata | `z6m_rollup` |
| Proven | `facts.json` of the block gives hash, parentHash, timestamp, gas and txs; a `block proven` event is written | Supervisor |
| Settlement range | Range `[f, t]` with `f = terminalNumber() + 1`, every block proven, `t <= tip - settle-depth`, `t - f + 1 <= range-size` | Supervisor |
| Range job | `z6m_rollup --from f --to t` on the same store: block proofs come back `skipped`, then fold, wrap, calldata | `z6m_rollup` |
| Settle | anvil: `cast send ... submitRange(bytes,bytes,bool)`, the proof as one `0x` hex string; Sepolia: `settle_signer.py send` after the chain-id, spend and balance guards | Supervisor |
| Resume | `nextFrom = terminalNumber() + 1`, read from the contract at start, after each settle and every 15 s; Sepolia also reads `terminalHash` and `terminalStateRoot` | Supervisor |

A range job of 10 blocks reuses the block proofs. Live setting: ZisK makes one 10-block proof per range (server `--range-batch-min 10`) with no fold, then one wrap; Airbender makes two 5-block batch proofs joined in one aggregation proof, then one wrap. Alternative, not the default: with one block proof per block the job folds them pairwise (levels 10, 5, 3, 2, 1: 9 folds, the odd node carried up) before the wrap. No block job folds or wraps.

One driver runs at a time because the store has one lock; a block proves in about 1.2 s against 5 s blocks. A full proven range, and a finished range proof waiting to settle, go before the next block job, so settlement keeps going when proving is slower than the chain (the tip may run hundreds of blocks ahead). While the proven head is below the tip, the range end's hash is checked against the source instead of the chain to the tip: the dump index (`dump`), `<n>/block.json` (`dir`), or the beacon API (`node`, with `--beacon-api`; without it the hash is unconfirmed); the range's blocks must link and the end must be `settle-depth` below the tip. A partial range (fewer than `range-size` blocks, all deep enough) settles once its oldest block has waited `settle-max-wait-s`; a full range settles at once. The range stage durations `witness` and `block` are the sums of the block jobs' own times, since the range job skips them.

## Which parts are not C++ and why

| Part | Language | Why |
|---|---|---|
| `z6m_live.py` | Python 3, standard library only | Thin process supervisor: polls files and HTTP, spawns `z6m_rollup` and Foundry's `cast`. All proving work is in the C++ driver |
| Deployment and settlement | Foundry (`forge`, `cast`) | The contracts are Solidity |
| Settlement signer and poster (`settle_signer.py`, `settle_poster.py`, `ethtx.py`) | Python 3 standard library around foundry's `cast` | Foundry signs (`cast mktx --interactive`); the signer types the key into cast's pty, since foundry 1.10.1 reads a raw key only from argv or a prompt. The loop it serves is Python |

## Where each fact comes from

| Fact | Source (`--witness-source dump`) | Source (`node`) | Source (`dir` dry run) |
|---|---|---|---|
| Chain tip, head hash | Newest kept line of `<dump-dir>/index.jsonl` | `z6m_node` `GET /checkpoint` (`head`, `block_hash`, `state_root`) | `<dir>/<n>/block.json`, one block per `chain-block-time-s` (default 5 s) |
| Head state root | `/checkpoint` when its head and hash match a dump head | same as tip | same as tip |
| Witness | `<dump-dir>/<n>.mfbd` through the driver (`--witness-source dir --witness-dir <dump-dir> --node <node-url>`); the node's `z6m_getWitness` for blocks outside the keep window | `z6m_getWitness` through the driver | Files in `<dir>/<n>/` through the driver `--witness-dir` |
| Canonical hash of a range end below an unproven tip | The dump index | The beacon API (`--beacon-api`); unconfirmed without it | `<dir>/<n>/block.json` |
| Block hash, parentHash, timestamp, gas, txs | `facts.json` in the store | same | same |
| Deployment anchor | Dump head seen `settle-depth` blocks earlier, once its state root is known | `/checkpoint` head seen `settle-depth` blocks earlier | `--dir-from` |
| Chain block time | Timestamps of the last 64 proven blocks | same | `--chain-block-time-s` |

The default `--witness-source auto` picks `dump` when `<dump-dir>/index.jsonl` exists, else `node`; at each head poll it switches to `node` when the dump head is more than `--dump-max-lag` (16) blocks behind the node head, and back to `dump` only when it is within half that (8), so a lag near the limit does not flap (a `loop warning` names each switch). `--dump-dir` defaults to env `Z6M_WITNESS_DUMP_DIR_<CHAIN>` (`Z6M_WITNESS_DUMP_DIR_GNOSIS`, `Z6M_WITNESS_DUMP_DIR_CHIADO`), else the per-chain default in `DUMP_DIRS` in `z6m_live.py`. The old chain-less `Z6M_WITNESS_DUMP_DIR` is refused (exit 2) rather than ignored. The loop only reads the dump directory; the node writes and prunes it (newest 1024 blocks, with no index line for a pruned block; the driver treats blocks below that window as absent and reads them from the node). An unreadable or empty index is an outage (`state` `retrying`, `lastError` `dump: ...`).

`status.json` `sources` names the origin of the tip, hashes, witness and settlement (the witness source and the settlement chain) and of the timestamps (`store`). The anchor is the head seen `settle-depth` blocks before deployment; if it is replaced the settlement halt below triggers and the reset below recovers.

## Every chain-specific value is a flag or a config key

`--config FILE` is a JSON object whose keys are flag names with underscores (`config.example.json`). Flags override it. `--chain` and `--chain-id` have no defaults. The loop refuses to start (exit 2) when `chain` is not `chiado` or `gnosis`, when `chain_id` is not the id of that chain, or when `elf_sha256` is missing (allowed only with the `dir` source) or the ELF differs.

| Flag | Default | Meaning |
|---|---|---|
| `--run-dir` | required | The run root (`live/`, `anvil/`, `stores/`, `logs/`, `tmp/`) |
| `--chain`, `--chain-id` | required | `gnosis` 100 or `chiado` 10200; passed to the driver (`--chain`), which passes the id to the guest (`--chain-id`); store paths and the deployment use the id |
| `--witness-source` | `auto` | `auto`, `dump`, `node` or `dir` |
| `--dump-dir` | env `Z6M_WITNESS_DUMP_DIR_<CHAIN>`, else per chain | `dump` source: the node's witness dump directory |
| `--dump-max-lag` | 16 | `auto`: blocks the dump head may trail the node head before the loop uses the node; it returns to the dump at half this lag |
| `--node-url` | per chain (table above) | `z6m_node`: `/checkpoint` and the driver's node source |
| `--beacon-api` | empty | Beacon API (loopback, for example `http://127.0.0.1:25052`) for the canonical hash of a range end below an unproven tip under the `node` source; without it that hash is unconfirmed |
| `--witness-dir`, `--dir-from`, `--dir-to` | none | `dir` source: sample directory, anchor block, last block replayed |
| `--elf-sha256` | required unless `dir` | Pin: the loop refuses to start unless the ELF has this sha256, and passes it to the guest as `Z6M_ZISK_ELF_SHA256` |
| `--anvil-rpc` | `http://127.0.0.1:18595` | Settlement chain; must be loopback and chain id 31337 |
| `--settle-depth` | 2 | A block settles only when it is at least this far below the tip |
| `--range-size` | 10 | Maximum blocks per settlement range: one fold tree, one wrap, one submit |
| `--range-align` | 0 (off) | Settled anchors and terminals land on multiples of it; must divide `--range-size`. The live setup uses 10 |
| `--range-job` | off | Stream each range to the server as one range job (server-side block proofs and batching); with the dump source the next range is fed while the current one wraps. Needs `--backend zisk` and `--prover-url`; required by two legs |
| `--settle-max-wait-s` | 60 | Wait before a partial range settles |
| `--failure-keep` | 50 | Failed ranges kept under `<run>/failures/<range>.<attempt>/` (witness files, dump index lines, driver log, job events, `failure.json`); 0 = off |
| `--backend` | `mock` | Passed to the driver; `zisk` needs keys and a real verifier (below) |
| `--keys-json` | none | `keys.json` from `zisk_keys.sh`; with `zisk` it or the three key flags are required, never the vector keys; its `guestElfSha256` must match `--guest-elf` (else `--elf-sha256`) |
| `--verifier-address`, `--deploy-verifier zisk` | none | `zisk` only, one of the two: an existing verifier (refused unless its `proofSystem` starts with `zisk`; the range verifier is checked too; an unreadable `proofSystem` is an error), or deploy the real stack with `--deploy-script` (`rollup/scripts/deploy_zisk_verifier.sh`) |
| `--zisk-cli`, `--zisk-dev-cli`, `--zisk-host`, `--aggregation-toml` | none, required with `zisk` unless `--prover-url` | Passed to the driver with `zisk` |
| `--guest-elf` | `--elf` | Passed to the driver with `zisk`; when both are given their sha256 must match |
| `--proving-key`, `--proving-key-snark`, `--gpu`, `--zisk-timeout-s` | unset; timeout the largest stage timeout | Passed to the driver with `zisk`, together with `--keys-json` |
| `--block-timeout-s`, `--fold-timeout-s`, `--wrap-timeout-s` | `mock` 100, none, none; `zisk` 1800, 1800, 3600 | Block timeout goes to the driver; all three and `--zisk-timeout-s` size the watchdog |
| `--watchdog-s` | scaled | Driver wall limit per job |
| `--prover-url` | none | `zisk` only: remote `z6m_prove_server` (for example `http://127.0.0.1:8080`, the tunnel); passed to the driver, which then needs no local ZisK tools; the watchdog adds 300 s (`REMOTE_MARGIN_S`) per remote job, two jobs for each fold and the wrap; `status.json` gains `proverUrl` (`proving_api.md`) |
| `--prover-url-allow-remote` | off | Accepts a non-loopback `--prover-url`; passed to the driver |
| `--remote-no-local-inspect` | off | Passed to the driver: no local inspect of fetched proofs. Without it the driver inspects them when `--zisk-host` is given or `z6m_prover_zisk` is on `PATH` |
| `--prover-poll-ms` | 2000 | Remote job poll interval, 1 to 600000; passed to the driver |
| `--prover` | `zisk` | Prover name on the server; passed to the driver (`proving_api.md`) |
| `--driver`, `--guest-cmd`, `--elf`, `--ziskemu` | build paths | Driver binary, guest command, rollup ELF (sha256 pinned per run), emulator |
| `--contracts-dir`, `--vectors` | repo paths | Foundry project and the shared vectors that hold the example keys |
| `--program-vk`, `--root-c`, `--recurser-vk` | `--keys-json`, then the vectors (`mock` only) | Keys passed to the driver; must equal `keys.json` when both are given |
| `--witness-generator` | none | Circom fold witness generator for the driver cross-check |
| `--rpc-concurrency` | 2 | Passed to the driver with the `dump` source: parallel witness reads |
| `--chain-block-time-s` | measured | Override of the measured block time |
| `--settle-chain` | `anvil` | Or an entry of `rollup/live/settlement_chains.json`: `sepolia` (11155111). The code accepts only 11155111 and 31337 (tests); needs `--backend zisk`, `--settle-contract`, `--poster-key-file` |
| `--settle-rpc`, `--settle-contract`, `--poster-key-file` | entry RPC, none, none | Override of the entry's RPC, the `deploy_settlement.sh` range verifier, the key file path (opened only by `settle_signer.py`) |
| `--settle-max-fee-gwei`, `--settle-max-cost-eth` | 5, 0.05 | Fee cap and per-tx cost cap |
| `--settle-min-balance-eth` | 2 | Stop with `low_balance` (exit 5) below this balance |
| `--settle-priority-gwei` | RPC suggestion | Priority fee |
| `--settle-min-balance-submits` | 50 | Also stop with `low_balance` below this many estimated submits |
| `--settle-receipt-timeout-s`, `--settle-max-bumps` | 180, 3 | Receipt wait before a fee bump, bumps before `stuck` |
| `--mode`, `--test-max-lag` | `strict`, 30 | Test mode and its jump threshold ("Test mode allows gaps") |
| `--test-resume` | off | Test mode: keep the recorded contract on start when it fits this run ("Test mode allows gaps") |
| `--test-retry-reorg` | 0 (off) | Test mode with `--range-job`: rerun a range that failed with `reorg_detected` up to N times before a jump |

## Deployment anchors at the head minus the settle depth

| Rule | Detail |
|---|---|
| Trigger | `<run>/live/deployment.json` is absent |
| Anchor | The head seen `settle-depth` blocks earlier (number, hash, state root from `/checkpoint`); the loop waits for that history before deploying |
| Deploy | `contracts/script/DeployAndSubmit.s.sol` with the mock verifier (`mock`) or `--verifier-address`; with `--deploy-verifier zisk`, `deploy_zisk_verifier.sh` with `--keys-json` and the anchor; then `terminalNumber()` is checked against the anchor |
| Record | `deployment.json` holds `rangeVerifier`, `verifier`, `verifierKind` (`mock`, `zisk` for `--verifier-address`, or the wrapper's `proofSystem()`, `zisk-pilfflonk-blake3-v1.4.0`); runs written before keep `mockVerifier`, which is still read |
| Refusal | Without `--settle-chain`, the supervisor refuses to deploy or send unless `cast chain-id` of the settlement RPC is 31337 and its host is loopback; with `--settle-chain sepolia` the signer posts to that chain (`settlement_deployments.md`), and a fake or `real == false` wrap is refused there; `MockZiskVerifier` keeps its own chain check |
| Existing file | A `deployment.json` for another `chain` or `sourceChainId` than the config, or whose contract has no code on anvil, stops the loop in state `error` until `reset_anchor.sh` |

## Reorgs are detected from node data only

| Check | Rule | Action |
|---|---|---|
| Head hash | Each tick the `/checkpoint` head hash is compared with the cached `facts.json` hash at that height | `block reorged` event, the height's job dir `<store>/<chainId>/jobs/block/<n>/` is deleted, the height is re-proven |
| Dump index (`dump` source) | Each tick every proven, unsettled block's hash is compared with the last index line for that height | Same action; a pending range that holds the block is abandoned by the existing hash check before submit |
| Parent chain | When block `n` is proven, its `parentHash` must equal the cached hash of `n-1`, and the cached `n+1` must name the hash of `n` as parent | The block that does not chain is dropped the same way; reproving it repeats the check, so the walk continues down or up as far as the cache disagrees |
| Cached witnesses | The node source does not re-check cached witnesses (`tracks_canonical_chain()` is false), so the loop deletes the stale job dir itself. Block proofs and proof-store entries validate by content hash on load and are redone | |

`reorged` events carry `block`, `oldHash` and the new `hash` when known. `status.json` `reorgs` counts them since the loop started.

## A range settles only on a verified chain

| Check | Rule |
|---|---|
| Start | A range job starts only when every block from the range end up to the tip is cached, they chain by `parentHash`, and the tip block has the `/checkpoint` head hash |
| Before send | The chain head is read again from node `/checkpoint`. If that re-read fails, nothing is sent and the finished range stays pending. The range end must be at or below the tip and chain to the re-read head. With `--range-job` the range end's hash must also equal the source's canonical hash, read at settle time after `settle-depth` (a dump `removed` line counts as a mismatch). If the chain to the tip is not proven, the range end's hash must equal the source's (as for starting a range); otherwise the range stays pending silently and is retried, before the next block job, when the tip, head hash or proven head changes, or every 3 s. Terminal cases: a contract terminal at or above the range end means already settled (`settle done` with message "already settled"); any other terminal that is not `from - 1` drops the range. A range is also dropped (`loop warning`, retry state reset, attempt count kept so logs are not overwritten) if settlement is halted or any block of the range is missing or changed since the job started. A calldata terminal hash that differs from the proven block's hash is a settle failure: `settle failed`, `range failed`, retried with backoff |

## Disk use is bounded on a timer

Every 60 s with no job running: job dirs, proof entries and ranges more than 64 blocks below the terminal are pruned; files in the store `work/` older than 10 minutes are removed; the store `events.jsonl` is cut to its last 20 MB once it passes 40 MB; `<run>/logs/` keeps its newest 500 files; cached block records at or below the terminal are dropped. The same pass removes downloaded proofs in `work/remote` more than 64 blocks below the terminal or older than a day, keeps the newest 20 forge broadcast records per deployment under `<run>/logs/`, and keeps the 50 newest retired deployments in `live/old`. A failed startup deploy retries with a pause that doubles from 3 s to 60 s. With 2000 unsettled blocks cached (settlement halted) block proving pauses with a `loop warning`.

| Store | Rule | Where |
|---|---|---|
| `live/airbender_events.jsonl` | Replaced by its last 20 MB once past 50 MB, like `events.jsonl` | `z6m_live.py` |
| Settlement journal `live/settle_journal.json` | One record, overwritten | `settle_signer.py` |
| Tracker proof copies (`gnoproofs`) | Files older than `retain_proof_files_days` (7) are deleted; block, proof, job time and closed incident rows older than `retain_detail_days` (30); aggregate, settlement and segment rows stay | `gnoproofs/indexer.py` |
| Prove server job store | `proving_api.md`, "The job store is bounded" | `z6m_prove_server` |

## Settlement halts when a settled block is replaced

| Rule | Detail |
|---|---|
| Check | Each tick the first proven block above the contract terminal must name the contract `terminalHash` as its parent |
| On mismatch | State `settle_halted`, `settleHalted` true with `settleHaltReason`, a `loop warning` event. Tip proving continues; no range job starts |
| Recovery | On anvil: the reset below, then start the loop again (it redeploys at the current head). On a public chain the reset does not apply: the contract has no reset, so deploy a new one (`deploy_settlement.sh`) and start a new run directory. Nothing automatic. A halt is written only after a second read of the contract terminal confirms the mismatch |
| Restarts | The halt, the revert streak and the fee-bump count are saved in `<run>/live/settle_breaker.json`, keyed by settlement chain id, range verifier and verifier, and reloaded at start, so a restart neither clears a halt nor resets the breaker. A new contract set starts clear. An unreadable file halts settlement. With a fixed `--settle-contract`, clear a halt by removing its entry while the loop is stopped |

## The run directory holds these files

| Path | Writer | Content |
|---|---|---|
| `<run>/live/events.jsonl` | supervisor | Loop events, one JSON object per line; past 50 MB it is replaced atomically by its last 20 MB |
| `<run>/live/status.json` | supervisor | Heartbeat every 1.5 s from its own thread, independent of node polls, written atomically |
| `<run>/live/deployment.json` | supervisor | Contract addresses and anchor |
| `<run>/live/deployments.jsonl` | supervisor | One line per deployment (`address`, `chain`, `chainId`, `anchor`, `reason`, `tx`, `gas`, `deployedAt`) and one per retirement (same fields plus `retiredAt`); append-only, never pruned |
| `<run>/stores/tip/` | driver | The shared driver store (`driver.md`); job dirs, proof entries and ranges older than 64 blocks below the terminal are pruned after each settle |
| `<run>/logs/` | supervisor | `block.<n>-<n>.attempt<k>.log`, `range.<f>-<t>.attempt<k>.log`, `<f>-<t>.settle.attempt<k>.{json,err}`, `deploy.log` |
| `<run>/anvil/` | anvil | State file and log |

## Events and status follow schema version 1

Event fields (version 1): `v`, `ts`, `stage`, `status`, `backend`. Range lines add `range`, `from`, `to`, `attempt`. Stages `witness`, `block`, `fold`, `wrap`, `calldata`, `settle` take `running`, `done`, `failed` and belong to settlement ranges; `range` takes `done`, `failed`; `loop` takes `started`, `stopped`, `deployed`, `retrying`, `warning`, `low_balance`. Every event of a settlement range also carries `tipBlock`, `rangeEnd`, `lagBlocks` and `lagSeconds` (now minus the range end's block timestamp).

| Stage and status | Extra fields |
|---|---|
| `block` `running` | `block`, `attempt` |
| `block` `proven` | `block`, `hash`, `txs`, `gasUsed`, `steps`, `durationMs`, `attempt` |
| `block` `failed` | `block`, `error`, `durationMs`, `attempt` |
| `block` `reorged` | `block`, `oldHash`, `hash` |
| `witness` done | `durationMs`, `blocks`, `txs`, `gasUsed`, `witnessBytes` (MFBD bytes under the node source) |
| `block` done | `durationMs`, `blocks`, `stepsTotal`, `stepsPerBlock` |
| `fold`, `wrap`, `calldata` done | `durationMs`, plus `folds`, `wrapper`, `calldataBytes` |
| `settle` done | `durationMs`, `txHash`, `settleGas`, `settledTerminal`, `terminalHash`, `chain` (`anvil` or `sepolia`), `chainId`, `contract`, `gasUsed`, `effectiveGasPrice`, `blockNumber`, `explorerUrl`, `calldataMs` (calldata build), `submitMs` (sign and send to tx hash), `confirmMs` (tx hash to receipt), and the wrap's `proofBytes` and `proveMs` |
| `loop` `low_balance` | `poster`, `balance`, `minBalance`, `estimatedCost`, `multiple`, `chain`, `chainId`, `contract`; the loop exits with code 5 |
| `loop` `settle_halted` | `reason`, `range`, `chain`, `chainId`, `contract`: two consecutive reverts (mined, or named at the estimate; a mined revert can be counted twice, a listed follow-up), three stuck-tx fee bumps, or a contract terminal at this range's end with another hash. Settlement stops (state `settle_halted`); tip proving continues |
| `range` done | `blocks`, `txs`, `gasUsed`, `stepsTotal`, `durations`, `totalMs` (first block start to settle), `txHash` |
| `block` proven, `witness`, `block`, `fold`, `wrap`, `calldata` done | Forwarded from the driver events when present: `backend`, `prover`, `tool`, `real`, `gpu`, `hardwareId`, `proofBytes` (one proof of the stage, also from `skipped` events of a retried range), `proveMs` (summed over the stage's `done` events only; block proof sums the range's block jobs). `calldata` and `settle` also carry the wrap stage's `tool` and `hardwareId` |

`status.json` fields: `state` (`starting`, `proving`, `waiting_for_tip`, `retrying`, `settle_halted`, `error`), `chain`, `chainId`, `elfSha256` (first 16 hex), `witnessSource`, `witnessUrl` (host and port), `sources`, `rangeSize`, `settleDepth`, `chainTip`, `chainTipTimestamp`, `nodeHead`, `provenHead`, `provenLag`, `settledLag`, `settledTerminal`, `settledTerminalHash`, `nextFrom`, `inFlight`, `pending` (the finished range waiting to settle, or null), `reorgs`, `settleHalted`, `settleHaltReason`, `rangeVerifier`, `verifier`, `verifierKind`, `hardware` (the driver's `<store>/hardware.json`, or null), `perBlockMs` (block proof time), `chainBlockTimeS`, `behind`, `behindReason`, `lastError`, `settleChain`, `settleChainId`, `settleRpcHost` (host name only), `settledTerminalStateRoot`. `anvilRpc` is null when settling on Sepolia.

`provenHead` is the highest block such that every block from `settledTerminal + 1` up to it is proven. `provenLag` is `chainTip - provenHead`; `settledLag` is `chainTip - settledTerminal`.

## Failures retry the same job

| Case | Behaviour |
|---|---|
| Block job fails (including a witness not yet available) | `block failed`, retry after 2 s, 5 s, then 10 s |
| Range job or settle fails | `<stage> failed` and `range failed`, retry after 10 s, 30 s, then 60 s (counted per range start block); the store keeps finished jobs, so a rerun skips them. A range is never skipped |
| Node or anvil unreachable | `state` is `retrying`, a `loop retrying` event per outage (repeated at most every 5 minutes), polling continues. After 120 s of anvil being unreachable `z6m_live.py` exits with code 3 so an external supervisor can restart anvil; on reconnect a missing contract halts settlement and names the reset below |
| Driver hangs | A watchdog kills the process group and the job fails. `mock`: after `max(120 s, 10 x measured block job time x blocks)`. `zisk` (Z = `--zisk-timeout-s`, the driver's per-command bound): block job 300 s + block timeout + Z; range job 300 s + blocks x (block proof + Z) + folds x max(fold, Z) + max(wrap, Z) + Z. Defaults give 5700 s per block job and 39 900 s for a 4-block range (75 900 s for 8). It bounds hangs only. `--watchdog-s` overrides both |
| Internal error | Logged with a traceback to the supervisor log, a rate-limited `loop warning`, the loop continues |
| Contract terminal already at `to` | `settle done` with `txHash` null and message "already settled" |
| Witness window passed | `loop warning` naming the reset below |
| SIGTERM or SIGINT | The driver is terminated, `loop stopped` is written, exit 0 |

## Test mode allows gaps (`--mode test`)

`--mode strict` (the default) is everything above. `--mode test` is for demos at the head, where it does not matter which blocks get proved.

| Case | Behaviour |
|---|---|
| Start, including a restart | `deployment.json` is moved to `live/old/` and a fresh contract is anchored at the head minus the settle depth; no old range is resumed. When the previous `status.json` was written in test mode, a `loop skipped` event with reason `restart` covers its proven head + 1 to the new anchor |
| Start with `--test-resume` (config `test_resume`, default off) | The contract in `deployment.json` is kept when its settle chain, legs, keys, threshold and poster match this run (read back from the contract; a fresh anvil has no code there), its terminal is at most `--test-max-lag` behind the tip, the terminal hash is the source's and the witness of terminal + 1 is still kept. Proving goes on from terminal + 1 and one `loop resumed` event names `contract`, `terminal`, `blocksLost` (0) and `reproved`. A pending poster transaction is waited for up to 5 tries. Otherwise a `loop warning` says why and the start is as above |
| Proven lag above `--test-max-lag` (default 30 blocks) | The open job is killed, the pending range and cached blocks are dropped, `deployment.json` is moved aside and a fresh contract is anchored at the head. Not checked for `test-max-lag x blockTime` seconds after an anchor |
| Block, range or settle failure, dropped range, halted settlement | The failure events are written as usual, then the same jump; nothing is retried |
| Range failure with `reorg_detected`, `--test-retry-reorg N` (config `test_retry_reorg`, default 0 = off) | With `--range-job` and attempt at most N: no jump. The contract and terminal stay, the range's cached blocks are dropped, the Airbender leg forgets the range (and the next range when already submitted), and the same range starts again with attempt + 1 once the dump holds the replacement witness. One `range retrying` event: `attempt` (the next one), `failedAttempt`, `block`, `oldHash`, `hash`, `reason`, `retriesLeft`. Past N, the jump |
| After each jump | One `loop skipped` event: `from`, `to` (the blocks left without a proof, up to the new anchor), `blocks`, `reason`, `anchor`, `contract`, `oldContract`, `jumps`; `from` and `to` are absent when no block was left out |
| Events and status | Every event carries `"mode": "test"`; `status.json` adds `mode`, `testMaxLag`, `jumps`, and `state` is `anchoring` while a new contract is deployed. Strict mode writes neither |
| Settlement | The local anvil (loopback `--anvil-rpc` only), or a public chain with two legs: the next section |
| Server side | An abandoned range job is never deleted; the server drops it after `--range-client-ttl-s`, so run the server with a short TTL (60 s) in test mode |

## Two legs settle a range 2 of 2 (`--legs zisk,airbender`)

| Flag | Default | Meaning |
|---|---|---|
| `--legs` | `zisk` | `zisk,airbender` proves each range with both zkVMs and settles through `GnosisRangeVerifierMulti` (threshold 2) |
| `--airbender-program-vk` | required with two legs | The Airbender leg's program key (the L1 wrap's `auxInput`), pinned in the contract |
| `--airbender-elf-sha256` | required with two legs | sha256 of the Airbender rollup guest program's `.bin`; the server's must match |
| `--airbender-timeout-s` | 600 | Seconds after the range's last witness before a missing Airbender proof fails the range |
| `--airbender-max-blocks` | 20 | Most blocks per Airbender range; `--range-size` must not exceed it |
| `--airbender-batch-blocks` | 0 | 0: one Airbender range proof per range, under the single range key. N: prove the first N blocks as a batch while the rest arrive, then join both inside the proof, under the joined key; must be below `--range-size`. The live setup uses 5 with the joined key; a pinned key of the other kind fails every range ("Airbender program key ... is not the pinned") |

The live setup adds `--range-job --range-align 10 --airbender-batch-blocks 5` and pins the joined key (`two_of_two.md`). Two legs need `--range-job` and the dump witness source, and either `--deploy-verifier zisk` with the local anvil or test mode on a `--settle-chain` (next section). The steps, events and failure rules are in `live_proving.md` step 11a.

## Test mode settles 2 of 2 on Sepolia (`--mode test --settle-chain sepolia`)

Only a `GnosisRangeVerifierMulti` is deployed per anchor; the six verifier contracts are reused. Every transaction goes through `settle_signer.py`, which alone opens `--poster-key-file`. Allowed chains: 11155111 and 31337.

| Flag or key | Value | Meaning |
|---|---|---|
| `--settle-chain` | `sepolia` | Entry of `rollup/live/settlement_chains.json`; `local` (31337) or `sepolia-rehearsal` with a loopback `--settle-rpc` for rehearsals |
| `--settle-reuse` | default the entry's `reuse2of2` | JSON with `ziskVerifier`, `ziskAdapter`, `airbenderSetupData`, `airbenderRegistry`, `airbenderWrapVerifier`, `airbenderAdapter` |
| `--poster-key-file` | path | Passed to the signer only |
| `--settle-max-fee-gwei` | 0.05 | Gas price cap: base fee plus priority above it skips the range |
| `--settle-max-cost-eth` | 0.05 | Gas limit x max fee cap per transaction |
| `--settle-min-balance-eth` | 2 | No transaction below this balance |
| `--settle-receipt-timeout-s`, `--settle-max-bumps` | 60, 3 | Wait per round; rounds before a tx counts as stuck |
| `--settle-contract`, `--deploy-verifier` | refused | The loop deploys its own Multi |

| Event | Loop does |
|---|---|
| Start | Reads the six reused contracts (code, ZisK `rootC` and adapter link, Airbender adapter link, setup data code hash against `contracts/airbender/setup.json`); the Airbender leg's `rootC` is the wrap verifier's code hash. Anchors at the head minus the settle depth; nothing is deployed until a range is ready to post |
| Jump | Deploys nothing; queued ranges of the old anchor are skipped as `abandoned`; a signer still waiting for an old-anchor tx is stopped |
| Range proved by both legs | `settle queued`; the local terminal moves to the range end and proving goes on. A worker thread posts ranges in order and writes `settle done` (`txHash`, `explorerUrl`, `verifiedLegs`, `contract`) |
| Range anchor is not the contract terminal (after a start, a jump, a skip or a failed post) | The worker deploys a Multi at the range's anchor (from its public values), reason `continuity`, then posts. This is the only deploy, so failing ranges deploy nothing |
| Gas price over the cap | `settle skipped`, reason `skipped: gas price X > cap Y`; no transaction; the next range redeploys for continuity |
| Balance under the floor | `settle skipped`, reason `skipped: low balance ...`; posting resumes after a refill; proving goes on |
| Tx not mined in a round | The same signed tx is sent again; a replacement at the same nonce only if the bumped fee stays under both caps |
| Pending tx for other calldata, or an RPC error | Nonce re-read from the chain (`nonce re-synced` warning), then up to three retries |
| Deploy | `loop deployed` with `contract`, `txHash`, `explorerAddress`, `reason`; `deployment.json` is the current Multi, the replaced one moves to `live/old/` with `retiredAt` |

`status.json` adds `publicSettle`: `contract` (also `rangeVerifier`: the last Multi deployed, from `deployment.json` after a restart, until a post deploys the next), `contractUrl`, `deployReason`, `state` (`idle`, `deploying`, `posting`, `gas_price`, `cost_cap`, `low_balance`, `error`), `reason`, `queued`, `deploys`, `posted`, `skipped`, `gasPriceWei`, `maxFeeWei`, `balanceWei`, `minBalanceWei`, `nonce`. The tracker scans the `RangeVerified` logs of the current Multi and of those retired in the last two hours (`deployment.json`, `live/old/`); the proving page shows the strip "Settles 2 of 2 on Sepolia" and a settlement note per range.

| Measured on anvil (Osaka) | Gas |
|---|---:|
| `GnosisRangeVerifierMulti` deploy | 1,030,542 |
| 2 of 2 `submitRange`, range 49672610..49672619 | 3,695,605 (Sepolia: 4,625,304) |

## Known failures

| When (UTC) | Range | Cause | Fix |
|---|---|---|---|
| 2026-12-09 16:04 | 49702191-49702200 (blocks 49702196-200 rejected, "guest executor exit code 1") | The driver read the witness of block 49702197 3 s before the node replaced that block in a one-block reorg and uploaded it with the stale hash. Not a guest program bug. The guest's own halt line was not kept, so the exact halt reason is inferred | The loop tags a range failure after a replaced witness as `reorg_detected` |
| 2026-12-09 21:04 | 49705711-49705720 | The settlement transaction (nonce 2237) was in a Sepolia block that was replaced; the contract stayed at terminal 49705710 and the loop redeployed for continuity. Rate: 1 of 2,358 settle transactions in 48 h. The block hash at confirm time was not recorded, so the L1 reorg is inferred from nonce reuse | The tracker shows such a range as failed (`settle_dropped`) |

## Behind means the lag is large or growing

| Signal | Rule |
|---|---|
| Proven lag | Behind above 6 blocks (`--test-max-lag` in test mode), or growing: the minimum over the newer half of the last 10 minutes exceeds the older half by 2 or more, with `--range-job` by `max(2, range-size / 2)` since its lag is a sawtooth one range high (needs 5 minutes of samples) |
| Settled lag | Behind above `settle-depth + 4 * range-size + settle-max-wait-s / blockTime`, unless settlement is halted |
| Report | `behind` and `behindReason` in `status.json`; a `loop warning` on the transition and every 5 minutes while behind, with the measured block job time against the block time. With `--range-job` it gives instead the time from a range's last block to its range proof (and the fold and wrap work) against the range's chain time, or nothing before the first range |

## Restart and reset are manual

The loop's messages that say "run reset_anchor.sh" mean the reset procedure below; the scripts that start anvil and the loop are not part of the tree.

| Task | How |
|---|---|
| Restart | Stop `z6m_live.py` (SIGTERM) and start it again with the same `--run-dir`; the loop resumes from the contract terminal, proving from `terminal + 1` |
| Reset the anchor (settlement halted, fell out of the witness window, or switching chains) | The reset without a script (below), then start the loop: it redeploys at the current head |

## Switching the loop to Gnosis mainnet

### Config diff from Chiado

| Key | Chiado | Gnosis mainnet |
|---|---|---|
| `chain` | `chiado` | `gnosis` |
| `chain_id` | 10200 | 100 |
| `node_url` | `http://127.0.0.1:18572` | `http://127.0.0.1:28572` |
| `elf` | rollup ELF (`make z6m_guest_zisk_rollup`) | same file |
| `elf_sha256` | sha256 of that ELF (`guestElfSha256` of `keys.json`) | same |
| `anvil_rpc` | `http://127.0.0.1:18595` | unchanged; settlement stays on anvil chain 31337 |
| `run_dir` | the run root | a fresh run root, or the same one after the reset |

`witness_source` is `auto`: the node's witness dump when it exists, else `node`.

### Steps

| # | Step | Result |
|---|---|---|
| 1 | Check `z6m_node` for chain 100 answers `GET http://127.0.0.1:28572/checkpoint` | `head` near the Gnosis tip |
| 2 | The reset below | Old deployment, anvil state, stores, events and status moved to `old-<utc>/`; a fresh anvil (chain 31337) is up |
| 3 | Start `z6m_live.py` with the Gnosis config | `loop started` with `chain gnosis (100)`; `loop deployed` anchors at the Gnosis head minus `settle_depth`; block jobs start at anchor + 1 |
| 4 | Check `status.json` | `chain` `gnosis`, `chainId` 100, `elfSha256` the first 16 hex of the pinned ELF |

### The reset without a script

| # | Step |
|---|---|
| 1 | Stop the loop (SIGTERM to `z6m_live.py`) and anvil |
| 2 | Move `<run>/live/deployment.json`, `<run>/anvil/state.json`, `<run>/stores`, `<run>/live/events.jsonl`, `<run>/live/status.json` to `<run>/old-<utc>/` |
| 3 | Start a fresh anvil on the settlement port (`anvil --chain-id 31337`, state file under `<run>/anvil/`) |
| 4 | Start the loop with the Gnosis config: with no `deployment.json` it deploys a new range verifier anchored at the current Gnosis head minus `settle_depth` |

A kept `deployment.json` for Chiado stops the loop in state `error` ("deployment.json is for chain chiado (10200) but the config says gnosis (100); run reset_anchor.sh") until it is moved aside.

### Never do these

| Do not | Why |
|---|---|
| Point `anvil_rpc` at Gnosis mainnet, Chiado or any public RPC | The loop refuses any settlement RPC that is not loopback with chain id 31337; `MockZiskVerifier` refuses every chain but 31337 and 7331 (the EEZ devnet L1). With `--settle-chain sepolia` the loop posts to Sepolia through the signer's own guards (`settlement_deployments.md`) |
| Reuse a Chiado `deployment.json` or store with the Gnosis config | Anchor and terminal hashes belong to the other chain |
| Pin a different `elf_sha256` without rebuilding | The loop refuses to start, and the guest refuses each block (`Z6M_ZISK_ELF_SHA256`) |

## A dry run replays a witness directory

`--witness-source dir` proves blocks from a sample directory with no node. Each `<dir>/<n>/` needs `block.json` (the head is read from it) plus the witness: `raw_block.json` and `witness_raw.json`, or `witness.json`, or `block.mfbd`. A height without a readable `block.json` ends the replay there. The head starts at `dir-from + settle-depth` and advances one block per `chain-block-time-s` up to `dir-to`; the anchor is `dir-from`. Settlement still runs on anvil chain 31337.

```
python3 rollup/live/z6m_live.py --config gnosis.json --witness-source dir \
  --witness-dir <samples-dir> --dir-from 49612200 --dir-to 49612212 --chain-block-time-s 5
```

## The loop is not reboot-safe

Nothing restarts the processes after a reboot. Anvil state is dumped every 30 s, so a crash can lose up to 30 s of settlements. The loop re-reads the contract every 15 s and after each settle; if `terminalNumber()` is lower than before (state loaded from an older dump), it proves again from `terminal + 1` as long as those blocks are inside the node's witness window. If the state file is lost, the loop stops in state `error` until `reset_anchor.sh`.
