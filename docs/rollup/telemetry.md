# Operator telemetry

The unified dashboard server (`tools/dashboard/node_dashboard.py`) serves Prometheus metrics at `GET /metrics`. They are built from data the pages already read: the node log, the gno-proofs tracker API and the EEZ JSONL files. No collector runs inside the node. A metric whose source is missing or not configured is omitted, never reported as zero. Every sample carries a `chain_id` label.

## Files

| File | Use |
|---|---|
| `tools/dashboard/prom_metrics.py` | Formatter and node metrics |
| `tools/dashboard/proving_view.py`, `eez_view.py` | Proving, settlement and EEZ samples (the tracker is read every 30 s for them) |
| `tools/dashboard/telemetry/alerts.yml` | Prometheus rule file |
| `tools/dashboard/telemetry/grafana_z6m.json` | Grafana dashboard (rows: Node, Proving, Settlement, EEZ; data source is a variable) |

## Scrape config

```yaml
scrape_configs:
  - job_name: z6m
    scrape_interval: 15s
    metrics_path: /metrics
    static_configs:
      - targets: ["DASHBOARD_HOST:8590"]
rule_files:
  - alerts.yml
```

The dashboard accepts only listed `Host` headers. Add the name Prometheus uses with `--allowed-host DASHBOARD_HOST`.

## Node metrics

| Metric | Type | Meaning |
|---|---|---|
| `z6m_node_head_block` | gauge | Newest block processed as VALID |
| `z6m_reference_head_block` | gauge | Head seen by the tracker's reference source |
| `z6m_node_lag_blocks` | gauge | Reference head minus node head, at least 0 |
| `z6m_node_block_arrival_lag_seconds` | gauge | Age of the newest block when it reached the node |
| `z6m_node_last_block_processing_seconds` | gauge | Payload time of the newest block |
| `z6m_node_block_processing_seconds` | gauge | Payload time over the last 300 head-following blocks, `stat` p50, p95, p99 |
| `z6m_node_gas_per_second` | gauge | Gas per second of payload time over those blocks |
| `z6m_node_newpayload_total` | counter | newPayload results from the node log, label `status` |
| `z6m_node_following` | gauge | 1 when the newest block arrived within one slot |
| `z6m_node_recent_errors` | gauge | Error lines in the last 30 minutes |
| `z6m_node_log_age_seconds` | gauge | Seconds since the node log was written |
| `z6m_node_cpu_cores`, `z6m_node_memory_bytes` | gauge | Node CPU (60 s average) and memory |
| `z6m_witness_size_bytes`, `z6m_range_witness_stage_seconds` | gauge | Newest finished range proof's witness size and the range job's witness stage time (not node witness assembly), label `prover` |
| `z6m_source_up` | gauge | 1 when a source was read, label `source` (`node_log`, `tracker`, `prove_server`, `eez_shadow`, `eez_onchain`) |
| `z6m_tracker_age_seconds` | gauge | Seconds since the tracker was polled |

## Proving metrics

| Metric | Type | Meaning |
|---|---|---|
| `z6m_proving_lag_blocks` | gauge | Chain tip minus proven head, from the live loop |
| `z6m_prover_lag_blocks` | gauge | Reference head minus the newest block a real prover proved, label `prover` |
| `z6m_prover_last_proof_timestamp_seconds` | gauge | Unix time of the newest real block proof |
| `z6m_prover_block_proofs_total` | counter | Block proofs recorded, labels `prover`, `kind` (real or mock) |
| `z6m_prover_range_proofs_total` | counter | Range proofs finished, labels `prover`, `kind` |
| `z6m_prover_prove_seconds` | gauge | Block proof time over the last hour, `stat` p50, p90 |
| `z6m_prover_block_to_proof_seconds` | gauge | Block timestamp to block proof ready over the last hour, `stat` p50 (p90 when the tracker reports it) |
| `z6m_prover_coverage_ratio` | gauge | Share of blocks with a proof, `window` 1h or all |
| `z6m_prover_range_prove_seconds` | gauge | Total time of the newest finished range proof |
| `z6m_prover_range_proofs_in_flight` | gauge | Range proofs running, among the newest 500 (queue depth) |
| `z6m_prover_range_proofs_abandoned` | gauge | Abandoned range proofs among the newest 500 (failures) |
| `z6m_loop_state` | gauge | 1 for the live loop's current `state` |
| `z6m_loop_chain_tip_block`, `z6m_loop_proven_head_block` | gauge | Live loop tip and proven head |
| `z6m_loop_status_age_seconds`, `z6m_loop_has_error` | gauge | Loop heartbeat age and last-error flag |
| `z6m_loop_jumps_total`, `z6m_loop_reorgs_total` | counter | Test mode jumps and reorgs counted by the live loop since it started (absent when the loop does not report them) |
| `z6m_loop_settle_failed_total`, `z6m_loop_settle_abandoned_total` | counter | Failed and abandoned settlement posts counted by the live loop |
| `z6m_incidents_open` | gauge | Open tracker incidents, labels `type`, `prover` |

## GPU metrics

Read from the prove server's `/v1/health` (2 s timeout, cached 10 s). The URL is `prover_url` in the dashboard config, else `proverUrl` from the loop status. `loop_status_file` in the config optionally points at the loop's `status.json`, which adds fields the tracker summary lacks. A null reading gives no series.

| Metric | Type | Meaning |
|---|---|---|
| `z6m_gpu_utilization_ratio` | gauge | Utilization 0 to 1, labels `gpu`, `model` |
| `z6m_gpu_memory_used_bytes`, `z6m_gpu_memory_total_bytes` | gauge | Memory in use and installed, label `gpu` |
| `z6m_gpu_temperature_celsius`, `z6m_gpu_power_watts` | gauge | Temperature and power draw, label `gpu` |
| `z6m_source_up{source="prove_server"}` | gauge | 1 when the health read succeeded |

## Settlement metrics

| Metric | Type | Meaning |
|---|---|---|
| `z6m_loop_settled_terminal_block` | gauge | Last block of the newest settled range proof |
| `z6m_settlement_lag_blocks` | gauge | Chain tip minus settled terminal block |
| `z6m_settlement_halted` | gauge | 1 when the loop stopped settling |
| `z6m_settlement_last_settled_block` | gauge | Terminal block of the newest settlement, label `settle_chain_id` |
| `z6m_settlement_last_timestamp_seconds` | gauge | Unix time of the newest settlement |
| `z6m_settlement_gas_used` | gauge | Gas of the newest settlement transaction |
| `z6m_settlement_unconfirmed` | gauge | Unconfirmed settlements among the newest 10 |
| `z6m_settlements_total` | counter | Settlements recorded, label `target` (public or local) |

## EEZ metrics

Present only when `eez_shadow` and `eez_onchain` view options are set.

| Metric | Type | Meaning |
|---|---|---|
| `z6m_eez_batches_total` | counter | Shadow batches, label `result` (match, mismatch, out_of_scope) |
| `z6m_eez_settled_batches_total` | counter | Batches settled on L1 |
| `z6m_eez_settlement_reverts_total` | counter | Batch settlements reverted on L1 |
| `z6m_eez_last_batch_emulation_seconds` | gauge | Emulation time of the newest shadow batch |
| `z6m_eez_last_finalize_seconds` | gauge | Finalize time of the newest settled batch |
| `z6m_eez_last_settlement_gas_used` | gauge | Gas of the newest settled batch |

## Alerts

| Alert | Condition |
|---|---|
| Z6mNodeBehindHead | `z6m_node_lag_blocks > 3` for 2m |
| Z6mNodeBlocksArriveLate | arrival lag above 12 s for 2m |
| Z6mNodeLogStale | node log not written for 120 s |
| Z6mNodeInvalidPayload | any INVALID newPayload in 10m |
| Z6mNodeErrorLines | error lines in the node log in the last 30 minutes |
| Z6mSourceDown | a dashboard data source unreadable for 5m |
| Z6mProvingLagHigh | `z6m_proving_lag_blocks > 64` for 5m |
| Z6mNoProofRecently | no real proof from a prover for 10 minutes |
| Z6mCoverageDrop | 1 h coverage below 95% for 15m |
| Z6mBlockProofsSlow | median block to proof over 90 s for 15m |
| Z6mLoopError, Z6mLoopStatusStale | loop error for 5m, or heartbeat older than 60 s |
| Z6mStateRootMismatch | open `publics_mismatch` incident |
| Z6mSettlementHalted | settlement halted |
| Z6mSettlementLagHigh | settled block more than 200 behind the tip for 10m |
| Z6mSettlementUnconfirmed | unconfirmed settlement for 10m |
| Z6mGpuHot | GPU temperature above 88 C for 10m |
| Z6mEezMismatch | `z6m_eez_batches_total{result="mismatch"} > 0` |
| Z6mEezSettlementReverted | EEZ settlement revert within 1h |

Validate with `promtool check rules tools/dashboard/telemetry/alerts.yml`.

## What the tracker now reports

| Item | Where |
|---|---|
| Settled only when the `RangeVerified` log is read; "confirming" before; `settle_dropped` after 10 minutes | Proofs page, `gnoproofs/README.md` |
| Incident classes (reorg, guest rejected, prover fault, settlement fault) and stale block rows read again | Proofs page, incidents |
| Contract in use and contracts of the last 24 h with reasons | Proofs page |
| On-chain key readback compared with the pinned keys | Proofs page (Verify it yourself) |
| `/api/method` written from the running config | Method link |
| Coverage, latency percentiles, cost per range | Proofs page; Node page band |

## Not covered

| PRD item | Reason |
|---|---|
| Reorg count and depth, peer and CL connection health, sync state | Not in the node log or tracker data |
| GPU utilization, VRAM, temperature, power | The dashboard has no GPU data; only a hardware id string. Current-layout figures: not measured |
| Prove server and signer logs | Not shown on the Logs page (node, lighthouse, txfeed only) |
| Proving time p95 and p99, share within the slot time per block | Tracker summary gives p50, p90 and the 5 s share |
| Normalized figures, segments per block, cost | Not exposed by the tracker summary |
| Wrap time, aggregation time as separate series | Only total range proof time is exposed |
| Blocks skipped with reason, gap list | Visible as open incidents, not as a metric |
| EEZ streams open, Finalize rejections by code | Not in the EEZ files |
