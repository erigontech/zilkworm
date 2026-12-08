# gno-proofs

An Ethproofs-style tracker of block proofs for Gnosis mainnet (chain 100). One Python 3 process, standard library only: an indexer thread writes SQLite, `http.server` redirects its pages to the dashboard (config `dashboard_port`, default 8590) and serves a read-only JSON API.

## Run

| Item | Value |
|---|---|
| Start | `python3 -I gnoproofs/server.py --config <config.json> --bind 127.0.0.1 --bind <tailscale ip> --port 8592 --allowed-host <host>` (never a wildcard bind; other Host headers get 403, other methods 405) |
| Config | `run_dir`, `chain_id`, `block_source` (`erigon`, the default, or `beacon`), `erigon_rpc` or `beacon_api`, `interval_s`, `retain_proof_files_days` (7), `retain_detail_days` (30; block, proof, job_time and closed incident rows; aggregate, settlement and segment rows stay), `sources[]`; the database is `<run_dir>/gnoproofs.sqlite`, copied public values go to `<run_dir>/proofs/<prover>/` |
| Block source | `erigon`: `eth_getBlockByNumber` on `erigon_rpc`. `beacon`: the execution payload header of each canonical block from `beacon_api` (`tools/beacon/beacon_blocks.py`); the transaction count is read from the full block while the beacon node still serves its payload and is `null` after that. The API names the source in place of "Erigon" |
| Source | `prover` (id), `events` (event log, tailed by inode and offset), optional `run` (label: several sources may share one prover, one per bounded run, each with its own cursor), `driver_events` (per-block witness and emulator times), `store` (proof store whose public values are copied before pruning), `spans` (store keeps one `<anchor>-<last>.json` per real proof, single or multi-block), `static` (feed is finished: coverage stops at its last proof, not the chain head), `live_dir` (status, deployment and the anvil settlement), `aggregates`, `meta` (self-reported prover facts) |
| EEZ shadow | `eez_shadow`: path of the B1 shadow runner's JSONL (optional; `/api/eez` reports an error when absent) |
| Settlement chains | `settlement_chains[]`: `name`, `chain_id`, `rpc` (public JSON-RPC, read only), `explorer_tx` and `explorer_address` (links with `<hash>` or `<addr>`), `contracts[]` (`address`, `from_block`, `label`, `elf_label`, optional `deployment` json). `RangeVerified` logs are scanned from `from_block` in 20,000-block steps, at most every `settle_poll_s` (60) seconds, with a cursor per contract |
| Another prover | Add a source with its own `prover` id and `events` path and restart. Proof rows are per prover and block, so several proofs per block are kept |
| Multi-block proofs | A `block` event with `proofBlocks` > 1 (`proofFirst`, `proofLast`, `proofProveMs`) is one row per covered block sharing one proof: `proving_ms` is the per-block share, `proof_prove_ms` the whole proof's time. The proof's public values (anchor = parent of `proofFirst`, terminal = `proofLast`) are checked against Erigon for every covered block. Coverage counts every block in the span |
| Per-block prover events | Lines with `event` proof or skipped (Airbender) map onto block events: `cycles` to steps, `timings.proveMs` to proving time, `timings.totalMs` to wall time, `verified` to the prover-reported verifier result |
| Real or mock | Per event: a `tool` of `mock` or `fake` is mock, else its `real` flag, else its `backend`; unknown counts as mock. `prover`, `tool`, `proofBytes`, `proveMs` (alias `provingMs`), `gpu` (alias `gpuId`) and `hardwareId` are read when present |
| Verifier | `verify_proof` in `indexer.py` is the one place to call a real verifier |

## Endpoints

All GET, JSON.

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
| `/api/incidents?status=&prover=&limit=` | Incidents, newest first |
| `/api/eez?limit=` | B1 shadow batches from the JSONL at config key `eez_shadow` (window, blocks, txs, match or out_of_scope, emulator steps and ms) with counts; works without the devnet |
| `/api/method` | How each number is computed and what is mock or self-reported |
| `/api/series?prover=&limit=` | One compact row per canonical block proof (block, mock, proving and emulator ms, steps, span, check, gas) |
| `/api/status` | Raw indexer state |

Page URLs (`/`, `/block/<n>`, `/provers`, `/prover/<id>`, `/settlement`, `/eez`, `/incidents`, `/method`) redirect to the dashboard.

## Incidents

| Status | Meaning |
|---|---|
| `open` | Counted on the dashboards and by `z6m_incidents_open` |
| `resolved` | Cleared by the tracker, or by an operator with `gnoproofs/resolve.py` (reason kept in `detail`) |
| `reorged` | `publics_mismatch` or `prover_verify_failed` on a block hash that is not canonical (the next block links to the canonical hash, 8 or more blocks behind the head); kept in history, never counted as open |

`python3 -I gnoproofs/resolve.py --config <config.json> --list` lists open incidents; `--id N --reason TEXT` closes one (`missed_blocks` also records a skipped span; `--recheck` re-verifies a `publics_mismatch` proof against a re-fetched parent block). Local CLI on the database, no API write path.
