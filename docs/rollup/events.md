# Fields the tracker reads from the loop

The loop (`rollup/live/z6m_live.py`) writes `events.jsonl`, `status.json`, `deployment.json` and `deployments.jsonl` in its live directory; the Airbender leg writes its own events file in the same line shape. The tracker (`gnoproofs/`) reads only the fields below. Every other field is operator detail for the log and may change freely. A field below that is renamed or dropped breaks a tracker number: `gnoproofs/test_live_events.py` feeds a recorded live slice (`gnoproofs/fixtures/`) through the indexer and fails on such a change.

## Event lines (`events.jsonl`, Airbender events)

One JSON object per line. Every line: `ts` (ISO 8601 UTC), `stage`, `status`. Aliases in brackets are read when the main name is absent.

| Stage | Status | Fields read | Tracker use |
|---|---|---|---|
| any | any | `error`, `reason`, `message` (text `block N was replaced (OLD -> NEW)`) | `replaced_block` |
| any | any | `tool`, `real`, `backend` | mock or real: `tool` mock or fake, else `real`, else `backend` |
| `loop` | any | `elfSha256` | guest program of the run's later block proofs |
| `loop` | `skipped` | `from`, `to`, `reason` | `skipped_span`; running ranges abandoned |
| `loop` | `stopped` | none | running ranges of a bounded run abandoned |
| `loop` | `warning` | `message` (prefix `behind:`), `settledTerminal` | `loop_behind` incident |
| `loop` | `warning`, `retrying`, `stopped` | `message` (`error`) | `loop_*` incident |
| `block` | `running` | `block` | proof start time |
| `block` | `skipped` | `block`, `reason` | `block_skip` |
| `block` | `proven` | `block`, `hash`, `attempt`, `txs`, `gasUsed`, `steps`, `durationMs`, `proveMs` (`provingMs`), `startedAt`, `proofBytes` (`proofSizeBytes`, `proofSize`), `gpu` (`gpuId`), `hardwareId` (`hardware_id`), `prover`, `verified`, `timings`, `proofFirst`, `proofLast`, `proofBlocks`, `proofProveMs` | `proof` row |
| `block` | `failed` | `block`, `attempt`, `error` | `block_failed` incident |
| `block` | `reorged` | `block`, `hash`, `oldHash` | proof superseded, `reorg` incident |
| `batch` | `done` | `from`, `to`, `publicValues` | public values of a span proof (`span_publics`) |
| `witness`, `block`, `fold`, `wrap`, `calldata`, `settle`, `range` | any but `prefeed` | `from`, `to`, `attempt` | `aggregate` row of the range |
| same | `done` | `gpu` (`gpuId`), `tool`, `hardwareId`, `proveMs` (`provingMs`), `proofBytes` (`proofSizeBytes`, `proofSize`), `remoteStageMs` | per-stage record (`stage_real`) |
| `block` (range) | `done` | `tool`, `hardwareId`, `prover` | prover facts of the run |
| `witness` | `done` | `witnessBytes` | |
| `fold` | `done` | `folds` | |
| `wrap` | `done` | `wrapper`, `publicValues` | range public values |
| `calldata` | `done` | `calldataBytes` | |
| `settle` | `done` | `txHash`, `settleGas`, `terminalHash`, `blockNumber`, `contract`, `chainId`, `chain`, `threshold` | posted settlement, confirming until its log is read |
| `settle` | `queued`, `skipped`, `failed` | `chain`, `chainId`, `reason`, `message`, `error` | settlement note |
| `range` | `done` | `durations`, `totalMs`, `gasUsed`, `txs`, `stepsTotal`, `txHash`, `work` | range done |
| any range stage | `failed` | `error`, `message`, `attempt` | `range_failed` incident |
| Airbender per-block feed (`event` proof or skipped) | | `block`, `hash`, `cycles`, `timings.totalMs`, `timings.proveMs`, `verified` | mapped onto a `block proven` line |

| Nested object | Keys read |
|---|---|
| `work` (range `done`) | `chainMs`, `blockMs`, `foldMs`, `wrapMs`, `batchMs` (list), `joinMs`, `uploadMs`; the rest is passed through to the API |
| `remoteStageMs` | ZisK: `aggregate` (fold), `wrap`; Airbender wrap: `recursion`, `compression`, `l1Wrap`, `aggregation` |
| `durations` | `upload`; the rest is passed through |

Driver job events (`driver_events`, optional): `event` job, `result` done, `kind` witness or block, `from` = `to`, `blockHash`, `durationMs`.

## `status.json`

| Field | Tracker use |
|---|---|
| `settleHalted`, `settleHaltReason`, `settledTerminal` | `settle_halted` incident |
| `behind`, `behindReason`, `provenHead` | `loop_behind` incident |
| `state`, `chainTip`, `provenHead`, `settledTerminal`, `provenLag`, `settledLag`, `behind`, `behindReason`, `settleHalted`, `settleHaltReason`, `updatedAt`, `lastError`, `mode`, `jumps`, `settleChain`, `settleChainId` | `/api/ranges` `loop` |
| `publicSettle`: `chain`, `chainId`, `contract`, `contractUrl`, `state`, `reason`, `queued`, `posted`, `skipped`, `failed` | `/api/ranges` `loop.posting` |
| `backend`, `perBlockMs`, `testMaxLag`, `rangeVerifier` | `/api/summary` `loop` |
| `settleDepth`, `rangeSize`, `testMaxLag` | `/api/ranges` and `/api/method` text |
| `hardware`: `gpus[].model`, `gpus[].memMiB`, `cpuModel`, `cpuCores`, `memGiB` | hardware panel; host names are dropped |

## `deployment.json` (contract in use)

| Field | Tracker use |
|---|---|
| `rangeVerifier` (string, or object with `address` and `txHash` in hand deployments) | contract in use: on-chain keys and code read, anvil log scan |
| `chainId` | which settlement chain; 31337 is the local anvil |
| `anchor.number`, `anchor.hash` | first block fetched; contract record |
| `mockVerifier` | `/api/settlements` |
| `deployTx`, `deployBlock`, `deployGas`, `deployedAt`, `retiredAt`, `reason`, `verifier`, `threshold`, `legs`, `explorerAddress`, `explorerTx`, `settleChain` | contract record (also from `live/old/*.json`, the files of replaced contracts) |
| `ziskVerifier.address`, `guestElfSha256` | static contracts named in the tracker config |

## `deployments.jsonl` (every deployment)

| Line | Fields read |
|---|---|
| Deployment | `address`, `chain`, `chainId`, `anchor` (number or object with `number`, `hash`), `reason`, `tx`, `gas`, `deployedAt`; `deployBlock` when present, else read from the receipt of `tx` |
| Retirement | `address`, `retiredAt` |

A contract replaced on its chain with no retirement line counts as retired when the next one was deployed.
