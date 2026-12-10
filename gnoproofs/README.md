# gno-proofs

An Ethproofs-style tracker of block proofs for Gnosis mainnet (chain 100). One Python 3 process, standard library only: an indexer thread writes SQLite, `http.server` redirects its pages to the dashboard (config `dashboard_port`, default 8590) and serves a read-only JSON API.

## Run

| Item | Value |
|---|---|
| Start | `python3 -I gnoproofs/server.py --config <config.json> --bind 127.0.0.1 --bind <tailscale ip> --port 8592 --allowed-host <host>` (never a wildcard bind; other Host headers get 403, other methods 405) |
| Config | `run_dir`, `chain_id`, `block_source` (`erigon`, the default, or `beacon`), `erigon_rpc` or `beacon_api`, `interval_s`, `retain_proof_files_days` (7), `retain_detail_days` (30; block, proof, job_time and closed incident rows; aggregate, settlement and segment rows stay), `sources[]`; the database is `<run_dir>/gnoproofs.sqlite`, copied public values go to `<run_dir>/proofs/<prover>/` |
| Block source | `erigon`: `eth_getBlockByNumber` on `erigon_rpc`. `beacon`: the execution payload header of each canonical block from `beacon_api` (`tools/beacon/beacon_blocks.py`); the transaction count is read from the full block while the beacon node still serves its payload and is `null` after that. The API names the source in place of "Erigon" |
| Source | `prover` (id), `events` (event log, tailed by inode and offset), optional `run` (label: several sources may share one prover, one per bounded run, each with its own cursor), `driver_events` (per-block witness and emulator times), `store` (proof store whose public values are copied before pruning), `spans` (store keeps one `<anchor>-<last>.json` per real proof, single or multi-block), `static` (feed is finished: coverage stops at its last proof, not the chain head), `live_dir` (status, deployment and the anvil settlement), `aggregates`, `meta` (self-reported prover facts) |
| Gnosis in EEZ | `eez_gnosis` (absent = off): `registry`, `rollup_id`, `manager`, `proof_systems[]` (`name`, `address`), `l1_rpc`, `start_block`, `max_blocks_per_step` (2000), `explorer_tx` (`{tx}` template), `keep` (3000) |
| Settlement source | `settlement_source`: `multi` (default) or `eez`. With `eez` and `eez_gnosis` set, a range is settled only once the EEZ registry on Sepolia accepted it 2 of 2: its `settlement` is the registry transaction (`via` `eez`, `label` "accepted by the EEZ registry on Sepolia", `rollup_id`, `registry`) and the standalone verifier's transaction moves to `settlement.standalone` (`chain`, `tx`, `url`, `gas`, `at`, `contract`); counts, percentiles and charts follow. `/api/ranges` reports it as `settlement_source` (`source`, `label`, `rollup_id`) |
| EEZ shadow | `eez_shadow`: path of the shadow runner's JSONL (optional; counted in `/api/eez` under `shadow`) |
| EEZ batches | `eez`: `events` (the file `eez_prover_server --events-file` writes), `l1_rpc`, `registry`, optional `manager` (threshold) and `l2_rpc` of a devnet, `rollup_id` (1), `start_block` (first L1 block of a new scan, default 1; a stored cursor for the same genesis wins), `max_blocks_per_step` (200), `label`, `history[]` (JSONL files of earlier runs, one batch per line in the `/api/eez` batch shape with a `run` label), `proof_systems[]` (`name`, `address`, `verifier`, `program_key`, `verify_gas`, shown when the service has not reported them), `notes[]`, `keep` (2000 batches), `pause_file` (the service's `--pause-file`; `service.paused` says it exists, `service.paced` that the pacing rule set it) |
| Settlement chains | `settlement_chains[]`: `name`, `chain_id`, `rpc` (public JSON-RPC, read only), `explorer_tx` and `explorer_address` (links with `<hash>` or `<addr>`), `contracts[]` (`address`, `from_block`, `label`, `elf_label`, optional `deployment` json). `RangeVerified` logs are scanned from `from_block` in 20,000-block steps, at most every `settle_poll_s` (60) seconds, with a cursor per contract. Recorded loop contracts are scanned too (below) |
| Contract record | Table `contract` keeps every contract the loop deployed: address, chain, anchor, reason, deploy transaction, block and gas, deploy and retire time. Read every 30 s from `<live_dir>/deployments.jsonl` (one line per deployment: `address`, `chain`, `chainId`, `anchor`, `reason`, `tx`, `gas`, `deployedAt`; a line with `address` and `retiredAt` retires one) merged with `deployment.json` and `live/old/*.json`. A contract replaced on its chain without `retiredAt` is retired at the next deployment's time (`retired_inferred`). A settlement-chain contract is scanned from its deploy block until the scan is `settle_recheck_depth` (64) L1 blocks past its retirement (the next contract's deploy block, else the head when the retirement was seen) and no range posted to it waits on a later block, at most `retired_scan_s` (7200) seconds after retiring when one does. A rebuilt database rereads the record and every contract's logs, which needs an RPC that serves logs back to the oldest deploy block (the public Sepolia RPC serves about two days). A contract the RPC refuses is retried every poll and named in `/api/status` `errors` (`sepolia:<address>`); the others go on |
| Contract keys | `settlement_keys`: what the contract in use must hold (`legs` in order, per leg `programVK`, `rootC`, `recurserVK`; `threshold`, `chain_id`, `poster`, `guest_elf_sha256`, `airbender_guest_sha256`). Code pins: `multi_code`, per leg `verifier_code` (the leg's verifier address, an adapter), `inner` (the adapter's getter of the verifier behind it: `zisk()`, `wrapVerifier()`) and `inner_code`, each a keccak256 of the runtime code (see Code hashes). The tracker reads `legCount`, `leg(i)`, `threshold`, `poster`, `chainId` and the code of the contract in `deployment.json`, of each leg's verifier and of the contract behind it, every `onchain_poll_s` (600) seconds and reports both with `match` and `diffs`; `ci_guest_repro` is a link to the CI run that rebuilds the guest program |
| Pins | `pins`: `repo` (our repository), optional `commit` (fallback; the file `DEPLOYED` beside the `gnoproofs/` directory holds the deployed full SHA and wins), `zisk` (`repo`, `tag`, `commit`), `airbender` (`repo`, `rev`, `prs[]` of `number` and `label`, `patches_dir`), `eez[]` (`name`, `repo`, `rev`). `settlement_keys.zisk_version` is the ZisK version. `/api/sources` builds every link from these; a missing value drops its field |
| Retired provers | `retired_provers[]`: prover ids kept in the history but left out of the prover lists |
| Proofs page panels | The Proof systems table is written by `about.py` (`columns`, `rows` of label, ZisK, Airbender), with the range size from the range prover's status and the versions from `settlement_keys.zisk_version` and `pins.airbender.rev`; a `proof_systems` key in the config is ignored. `/api/sources` carries the guest program, ZisK and Airbender sentences and `docs` (links to the documents the notes cite, at the running commit). `derive_url` (link for the key derivation doc), optional `gas_price_gwei` and `eth_usd` (both absent by default; set, they turn settle gas into ETH and USD per range and per day) |
| Display start | `display`: `from_block` (first Gnosis block the page-facing endpoints serve: `/api/ranges`, `/api/ranges/...`, `/api/contracts`), `eez_run` (the only EEZ run `/api/eez` serves), `eez` (`"off"`: `/api/eez` answers `{"off": true}` and the in-flight EEZ list stays empty); the database keeps everything |
| In flight | `GET /api/inflight`: `ranges.panels` (blocks coming in, what each prover does now, the settlement side) and each range in flight with its steps, read from the range prover's `events.jsonl`, `status.json` and `settle_journal.json` in the source's `live_dir` at most every 0.5 s; EEZ batches from the prover service's events, the L2 head and the L1 rows |
| EEZ page | Under `eez`: `slot_s` (60), `public_slot_s` (12), `both_proofs_s` ([29, 40]), `timing_note`, `status_rows[]` (`shape`, `accepted`, `verifiers`, `slot_s`, `note`) |
| Another prover | Add a source with its own `prover` id and `events` path and restart. Proof rows are per prover and block, so several proofs per block are kept |
| Multi-block proofs | A `block` event with `proofBlocks` > 1 (`proofFirst`, `proofLast`, `proofProveMs`) is one row per covered block sharing one proof: `proving_ms` is the per-block share, `proof_prove_ms` the whole proof's time. The proof's public values (anchor = parent of `proofFirst`, terminal = `proofLast`) are checked against Erigon for every covered block. Coverage counts every block in the span |
| Per-block prover events | Lines with `event` proof or skipped (Airbender) map onto block events: `cycles` to steps, `timings.proveMs` to proving time, `timings.totalMs` to wall time, `verified` to the prover-reported verifier result |
| Real or mock | Per event: a `tool` of `mock` or `fake` is mock, else its `real` flag, else its `backend`; unknown counts as mock. `prover`, `tool`, `proofBytes`, `proveMs`, `gpu` and `hardwareId` are read when present |
| Verifier | `verify_proof` in `indexer.py` is the one place to call a real verifier; none is wired. `verify_onchain` derives the status from `RangeVerified` logs (below) |

## Code hashes

A code hash is keccak256 of `eth_getCode`, the value `cast keccak $(cast code <addr>)` and `eth_getProof` return. Pinned in `config.example.json` from Sepolia (2026-12-10):

| Contract | Address | Code hash | From the forge artifact |
|---|---|---|---|
| GnosisRangeVerifierMulti (every loop Multi) | 0x93f67688cdf9e1fbdf75b95afefc16bd20114c97 | 0xcad61073c94305f778a5ce17026293b02eb0e85300067f7b04e513a0210741ab | `out/`, immutables `chainId` 100, `poster`, `threshold` 2 |
| ZiskVerifierAdapter (leg 0) | 0x39f37851f80982f0484f03643afca141b3e1c26f | 0x547b6461c381090769d890df95a4d8e6dca4be8ece391584b416250268fb2fc3 | `out/`, immutable `zisk` = the ZiskVerifier |
| ZiskVerifier (behind leg 0) | 0x49c14d81e151488268d2643dd22b0ba64fb553dc | 0x5795d4e9cc2a76a2e0e4eccb983a502590897f4aa727a31da534b2a1d506e615 | `out/`, no immutables |
| AirbenderVerifierAdapter (leg 1) | 0xcd4f815894b61e061bd18aa2a0f81e4fea7b7fad | 0x637e67666416fa664d629f31c72736eb1c2da095dcc21e2e07748026a4036e1f | `out/`, immutable `wrapVerifier`; built from the source of its deploy, later sources differ in the metadata hash only |
| GkrWhirVerifier (behind leg 1) | 0x6f9fb703e4cf752a4a5ce985eed3811d7fab6e4a | 0x11e036fdfd62490ff03b6fc143b288159e74f4211177355d4d517e6d55a12feb | `out-airbender/` (`--profile airbender`), immutables registry, setup data, setup runtime hash, final pc; equals the Airbender leg's `rootC` |

| Step | Command or rule |
|---|---|
| Build | `forge build` in `contracts/` (and `FOUNDRY_PROFILE=airbender forge build` for the wrap verifier) at the commit the contract was deployed from |
| Runtime code | `deployedBytecode.object` of `out/<File>.sol/<Contract>.json` |
| Immutables | Write each constructor value as a 32-byte word at every `start` of its entry in `deployedBytecode.immutableReferences` |
| Hash | keccak256 of the bytes; it must equal the live hash. A later source with the same code but other comments changes only the trailing CBOR metadata (its length is the last two bytes) |
| Live value | `cast keccak $(cast code <addr> --rpc-url <public rpc>)` |

## Endpoints

All GET, JSON. Every p50, p90 and p99 is nearest rank (`ranges.pctl`: the smallest value with at least that share of the list at or below it; p50 of 1, 2, 3, 4 is 2). The loop fields read are listed in `docs/rollup/events.md`.

| Path | Returns |
|---|---|
| `/api/summary` | Erigon head, loop state, indexer state and lag, counts, per-prover coverage and latency over the last hour, open incidents |
| `/api/blocks?limit=&before=` | Newest Erigon blocks in the tracked window, each with one proof status per prover |
| `/api/membership?limit=&before=&filter=all\|pending\|open` | Newest blocks (paged, 500 at most), each with its ZisK and Airbender block proof (proved, pending, skipped, failed or none with the reason), its ZisK and Airbender range proof and its settlement (chain, legs of threshold, transaction); `ranges` holds each range once. Roles map to prover ids through config key `block_roles` |
| `/api/blocks/<n>` | Block from Erigon, every proof with decoded public values and checks, the ranges it is in with their settlement, its incidents |
| `/api/provers` | Every prover with coverage, latency, real and mock counts over the last hour |
| `/api/provers/<id>` | Prover facts, coverage (1 h, 24 h, all), missed blocks, latency distributions (emulator, wall, proving, block to proof), ms per million gas |
| `/api/aggregates?limit=&prover=` | Ranges with stage times, real or mock per stage, public values check, the proof spans behind each and any public-chain settlement |
| `/api/settlements?limit=&before=` | RangeVerified settlements: Sepolia (public test network) and the local anvil (chain 31337, a test chain), each with the range, explorer link, Erigon check and the real proofs behind it; `contracts` lists the scanned Sepolia contracts |
| `/api/contracts?limit=&before=&local=1` | Every recorded settlement contract, newest first (500 at most a page; `before` is a `deployed_at` and `next_before` the next page): address, chain, anchor, reason and its class (`why`), deploy and retire time (`retired_inferred` when no retire line), deploy gas and transaction, ranges accepted (`RangeVerified` logs read, first and last block, settle gas) and the scan state. `count`, `retired`, `by_reason` and `deploy_gas` cover all pages. Settlement chains only; `local=1` adds the local anvil |
| `/api/sources` | Versions and sources from the running configuration, no network call: `repo` (name, commit, link), `guest` (text, source directories, ZisK ELF and Airbender .bin hashes), `zkvms` (ZisK and Airbender: version, commit, release, PR and patch links, `pq`), `contracts` (range verifier in use and the ZisK verifier, with explorer links), `eez` (name, repository, revision) |
| `/api/incidents?status=&prover=&limit=` | Incidents, newest first |
| `/api/ranges?limit=&before=&window=1h\|6h\|24h` | Range lines, newest first: each range with its ZisK and Airbender range proof, settlement, state and delays after its last block (each leg's `ready_ms`: its own `wrap` done event, else its range done time, minus the last block's timestamp, ms; null until the leg is proved); `gap` lines for blocks never proved and a `head` line for blocks not in a range yet. The first page adds heads, the last settlement, the last day's incidents (`incidents.open_ranges`: open failure incidents of the day counted once per distinct first and last block; one without blocks counts once), the contract in use and `contracts_24h` (settlement-chain contracts deployed in the last 24 h); `window` adds chart rows (one point per settled range, settled blocks per interval, totals) |
| `/api/ranges/<first>-<last>`, `/api/ranges/block/<n>` | One range (by bounds, or the one holding block n): range proof stages (spans, first to last event), work per stage (`work`, from the loop's `work` object or derived from older events), the chain's own time to produce the range (`chain_ms`, first to last block by timestamp), sizes and checks, the loop's settle timings (`settlement.breakdown`: whichever of `waitMs`, `preSendMs`, `submitMs`, `confirmMs`, `postConfirmMs`, `signerMs`, `prepMs` its `settle done` event carried; absent when none; range lines carry it too), every settlement, its blocks and the distinct proofs that cover them |
| `/api/eez_gnosis?limit=` | Gnosis ranges forwarded to the EEZ registry on Sepolia: header (`label`, `rollup_id`, `registry`, `manager`, `proof_systems`, `threshold`, `explorer_tx`, `l1`, `follower`: `block_source`, `node_head`, `registry_root`, `registry_root_matches_node`, `l1_block_read`, `l1_head`, `behind_l1_blocks`, `last_range_checked`, `matches`, `mismatches`) and `rows[]` newest first, each with `kind` (`batch` or `anchor`), `first`, `last`, `blocks`, `tx`, `l1_block`, `at`, `gas_used`, `from_address`, `root_before`, `root_after`, `node_root`, `node_match`, `proof_systems`, `accepted`, `proved`; `{"off": true}` without config |
| `/api/eez?limit=` | EEZ batches: service and devnet state, registered proof systems, the last run's batches (L2 blocks, both proofs with stage times and sizes, accepted or reverted, proofs of threshold, gas, calldata, transaction), medians and p90, `shadow` counts |
| `/api/method` | How each number is computed and what is mock or self-reported |
| `/api/series?prover=&limit=` | One compact row per canonical block proof (block, mock, proving and emulator ms, steps, span, check, gas) |
| `/api/status` | Raw indexer state |

Page URLs (`/`, `/block/<n>`, `/provers`, `/prover/<id>`, `/settlement`, `/eez`, `/incidents`, `/method`) redirect to the dashboard's `/proofs` and `/eez`.

## Verification status

The tracker runs no host verifier. `verification_status` (with `verification_detail`, and `verification_label` in the API) says what was checked.

| Status | Label | Rule |
|---|---|---|
| `verified_l1` | verified on L1 | Range proof whose `RangeVerified` log the tracker read: same range, the transaction the loop posted, confirmed, terminal matches the chain, not a mock system. Detail names chain, contract and transaction |
| `verified_via_range` | verified through the range proof | Real block proof, public values match the chain, not superseded, whose span lies inside a `verified_l1` range proof of the same prover |
| `unverified` | not verified by the tracker | Real proof without that evidence; the detail says why (no host verifier, no log read yet) |
| `prover_verified`, `prover_verify_failed` | self-reported | The prover's own verifier result from its event; upgraded by the rules above |
| `mock`, `failed`, `pending` | | Mock proof; public values mismatch; not checked yet |

A status is downgraded and checked again when its evidence goes (a reorg or a settlement mismatch).

## Incidents

| Status | Meaning |
|---|---|
| `open` | Counted on the dashboards and by `z6m_incidents_open` |
| `resolved` | Cleared by the tracker, or by an operator with `gnoproofs/resolve.py` (reason kept in `detail`) |
| `reorged` | `publics_mismatch` or `prover_verify_failed` on a block hash that is not canonical (the next block links to the canonical hash, 8 or more blocks behind the head), a mismatch that a fresh read of the chain clears (the tracker had stored a block from a replaced fork), or a span proof whose only differences are its terminal hash and state root when the loop reported that terminal hash replaced (a `reorged` block event or a `reorg_detected: block N was replaced (OLD -> NEW)` error); kept in history, never counted as open |
| Replaced blocks | Table `replaced_block` keeps every block a loop event reports replaced; filled from old events and incident details on first start. A span proof on such a terminal is superseded on every block it covers, and those blocks still count as missed. Without that evidence a terminal mismatch stays a mismatch |

| Type | Opens when |
|---|---|
| `loop_behind` | The settling loop's status says it is behind. One per lag episode: the loop's `behind:` warning is appended to it (or opens it when no status episode is within 5 minutes) and opens no `loop_warning`. A flag raised again within 5 minutes reopens the same incident |
| `settle_dropped` | The loop reported a settlement transaction, but 10 minutes later, with the tracker's scan of that contract past its L1 block, there is no RangeVerified log for the range. Resolved if the log appears |
| `settlement_reorged` | Recorded with status `reorged`: a stored RangeVerified log within `settle_recheck_depth` (64) blocks of the L1 head sits in a block that the chain replaced (the block hash differs and the transaction receipt does not name the stored block) |

A stored block whose child names another parent hash is read again, with its child, and every proof, range and settlement that touches it is checked again.

## Settled means read on chain

| State of a range | Rule |
|---|---|
| settled | The tracker read the contract's `RangeVerified` log for it; "Settled through" is the terminal of the newest such log |
| confirming | The loop reported a mined transaction, the log is not read yet |
| L1 reorg | Every settlement poll reads again the block of each stored log within `settle_recheck_depth` (64) blocks of the L1 head. A replaced block drops its logs, rewinds that contract's scan to the block before and records `settlement_reorged`: the range is confirming again, settled when the log is read on the new chain, failed (`settle_dropped`) when the scan passes its block without it |
| failed | A leg failed, the transaction reverted, or the posted transaction never produced a log (`settle_dropped`) |

`python3 -I gnoproofs/resolve.py --config <config.json> --list` lists open incidents; `--id N --reason TEXT` closes one (`missed_blocks` also records a skipped span; `--recheck` re-verifies a `publics_mismatch` proof against a re-fetched parent block). Local CLI on the database, no API write path.

## EEZ batch records

A second thread (`eez.py`) keeps table `eez_batch`, at most `eez.keep` rows.

| Source | What it gives |
|---|---|
| Service events (`eez.events`) | `start` (proof systems, registry, L1 chain), one `proof` per leg (total, queue wait, stage times, proof size, GPU, job) and `finalize` (L2 block range, `P`, terminal hash, input size, emulator steps); the largest Finalize time of a batch is its request to both proofs |
| Devnet L1 (`eez.l1_rpc`) | Every `postAndVerifyBatch` to `eez.registry`: accepted or reverted, gas, calldata size, proof systems and proof count, threshold at that block; joined to the service record by the rollup's block hash after the call. A new genesis starts the scan over |
| `eez.history[]` | Batches of earlier runs; a file is read again when it changes |

`/api/eez` reports `devnet.up` false when the L1 does not answer and keeps showing the last recorded run.

## PRD T4 features

The tracker is not public (loopback and a private network only), runs no host verifier (the on-chain settlement is the check) and has no submission path.

| ID | Requirement or feature | State | Why |
|---|---|---|---|
| FR-GNO-1 | Ingest Zilkworm proofs from the proof store | Built | Event logs and proof stores per source |
| FR-GNO-2 | Signed third-party submissions | Not built | No submission path |
| FR-GNO-3 | Verify each proof with the prover's verifier | Partial | No host verifier; each proof is marked verified on L1 (its `RangeVerified` log), verified through the range proof, or not verified by the tracker with the reason |
| FR-GNO-4 | Canonical blocks from an independent node | Partial | Reads Erigon or the beacon API; stale rows after a reorg are read again |
| FR-GNO-5 | Index settlement contracts and EEZ batches | Built | `RangeVerified` logs of Sepolia and anvil contracts; EEZ batches from service events and the devnet L1 |
| FR-GNO-6 | Public documented API | Partial | JSON API documented here, but not public |
| FR-GNO-7 | Label self-reported fields | Partial | `/api/method` generated from the running config; not every field labelled |
| FR-GNO-8 | Chiado, Gnosis mainnet, then EEZ | Partial | Gnosis mainnet and EEZ devnet; Chiado not stated here |
| FR-GNO-9 | Publish site and indexer source | Partial | Source public on the `som/gnosis-zkrollup` branch of `erigontech/zilkworm`; the site is not public |
| T4 1 | Server verifies submitted proofs | Not built | See FR-GNO-3 |
| T4 2 | Coverage and gaps per prover | Built | Coverage 1 h, 24 h, all; missed blocks listed |
| T4 3 | Latency distributions | Partial | Percentiles; the 5 s and 2 s shares are not shown as targets |
| T4 4 | Normalized ms and cost per Mgas | Partial | ms per Mgas; money cost not measured |
| T4 5 | Security sheet per prover | Partial | `docs/rollup/security_sheet.md` and a Proof systems panel |
| T4 6 | Hard-block view | Not built | |
| T4 7 | Aggregates and settlement | Built | Ranges, settlement, L1 transaction, gas |
| T4 8 | EEZ batches | Built | EEZ page and `/api/eez` |
| T4 9 | One-click reproduction | Partial | Verify it yourself panel lists keys and derive commands; no in-browser verification |
| T4 10 | Disagreement alerts between provers | Partial | `publics_mismatch` incidents per prover |
| T4 11 | Open API, event stream, bulk export | Partial | API only; no stream or export |
