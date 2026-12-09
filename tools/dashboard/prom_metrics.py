"""Prometheus text exposition for node_dashboard.py: GET /metrics, built from the data the pages already read."""
import math

CHAIN_IDS = {"gnosis": "100", "chiado": "10200"}
CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

# name: (type, help)
META = {
    "z6m_node_head_block": ("gauge", "Newest block the node processed as VALID."),
    "z6m_reference_head_block": ("gauge", "Chain head seen by the tracker's reference source."),
    "z6m_node_lag_blocks": ("gauge", "Reference head minus node head, never negative."),
    "z6m_node_block_arrival_lag_seconds": ("gauge", "Age of the newest block when the node received it from the consensus client."),
    "z6m_node_last_block_processing_seconds": ("gauge", "Payload processing time of the newest block."),
    "z6m_node_block_processing_seconds": ("gauge", "Payload processing time over the last 300 head-following blocks."),
    "z6m_node_gas_per_second": ("gauge", "Gas executed per second of payload time over the last 300 head-following blocks."),
    "z6m_node_newpayload_total": ("counter", "newPayload results seen in the node log since the dashboard started."),
    "z6m_node_following": ("gauge", "1 when the newest block arrived within one slot of its timestamp."),
    "z6m_node_recent_errors": ("gauge", "Error lines (INVALID, root mismatch, crash) seen in the last 30 minutes."),
    "z6m_node_log_age_seconds": ("gauge", "Seconds since the node log was last written."),
    "z6m_node_cpu_cores": ("gauge", "Node CPU use in cores, 60 second average."),
    "z6m_node_memory_bytes": ("gauge", "Node memory use, cgroup or process."),
    "z6m_source_up": ("gauge", "1 when a data source behind these metrics was read successfully."),
    "z6m_tracker_age_seconds": ("gauge", "Seconds since the dashboard last polled the tracker."),
    "z6m_witness_size_bytes": ("gauge", "Witness size of the newest finished range proof."),
    "z6m_witness_generation_seconds": ("gauge", "Witness generation time of the newest finished range proof."),
    "z6m_prover_block_proofs_total": ("counter", "Block proofs recorded by the tracker."),
    "z6m_prover_range_proofs_total": ("counter", "Range proofs finished, recorded by the tracker."),
    "z6m_prover_range_proofs_abandoned": ("gauge", "Abandoned range proofs among the newest 500."),
    "z6m_prover_range_proofs_in_flight": ("gauge", "Range proofs running now among the newest 500."),
    "z6m_prover_last_proof_timestamp_seconds": ("gauge", "Unix time of the newest real proof."),
    "z6m_prover_lag_blocks": ("gauge", "Reference head minus the newest block a real prover proved."),
    "z6m_prover_prove_seconds": ("gauge", "Block proof time over the last hour."),
    "z6m_prover_block_to_proof_seconds": ("gauge", "Time from a block's timestamp to its proof over the last hour, stat p50 or p90."),
    "z6m_prover_coverage_ratio": ("gauge", "Share of blocks with a proof inside the window."),
    "z6m_prover_range_prove_seconds": ("gauge", "Total time of the newest finished range proof."),
    "z6m_proving_lag_blocks": ("gauge", "Chain tip minus proven head, from the live loop."),
    "z6m_loop_state": ("gauge", "1 for the live loop's current state."),
    "z6m_loop_chain_tip_block": ("gauge", "Chain tip seen by the live loop."),
    "z6m_loop_proven_head_block": ("gauge", "Highest block proven by the live loop."),
    "z6m_loop_settled_terminal_block": ("gauge", "Last block of the newest settled range proof."),
    "z6m_loop_status_age_seconds": ("gauge", "Seconds since the live loop wrote its status."),
    "z6m_loop_has_error": ("gauge", "1 when the live loop reports a last error."),
    "z6m_incidents_open": ("gauge", "Open incidents in the tracker."),
    "z6m_settlement_last_settled_block": ("gauge", "Terminal block of the newest settlement."),
    "z6m_settlement_last_timestamp_seconds": ("gauge", "Unix time of the newest settlement."),
    "z6m_settlement_gas_used": ("gauge", "Gas used by the newest settlement transaction."),
    "z6m_settlement_verified_legs": ("gauge", "Proofs the newest settlement verified: 2 for a 2 of 2 range."),
    "z6m_settlement_unconfirmed": ("gauge", "Settlements not confirmed among the newest 10."),
    "z6m_settlements_total": ("counter", "Settlements recorded by the tracker."),
    "z6m_settlement_lag_blocks": ("gauge", "Chain tip minus settled terminal block, from the live loop."),
    "z6m_settlement_halted": ("gauge", "1 when the live loop stopped settling."),
    "z6m_eez_batches_total": ("counter", "EEZ shadow batches by comparison result."),
    "z6m_eez_settled_batches_total": ("counter", "EEZ batches settled on L1."),
    "z6m_eez_settlement_reverts_total": ("counter", "EEZ batch settlements reverted on L1."),
    "z6m_eez_last_batch_emulation_seconds": ("gauge", "Emulation time of the newest shadow batch."),
    "z6m_eez_last_finalize_seconds": ("gauge", "Finalize time of the newest settled batch."),
    "z6m_eez_last_settlement_gas_used": ("gauge", "Gas used by the newest settled batch."),
}


def esc(v):
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def fmt(v):
    if isinstance(v, bool):
        return "1" if v else "0"
    return repr(float(v)) if isinstance(v, float) else str(v)


def usable(v):
    return isinstance(v, (int, float)) and not (isinstance(v, float) and not math.isfinite(v))


def render(samples, chain_id):
    """samples: (name, labels, value). None, NaN and non-numeric values are omitted, and so is a family left empty."""
    fam = {}
    for name, labels, value in samples:
        if name not in META:
            raise KeyError(name)
        if usable(value):
            fam.setdefault(name, []).append((labels, value))
    out = []
    for name in sorted(fam):
        typ, hlp = META[name]
        out += [f"# HELP {name} {hlp}", f"# TYPE {name} {typ}"]
        for labels, value in fam[name]:
            ls = {"chain_id": chain_id, **labels}
            lab = ",".join('%s="%s"' % (k, esc(v)) for k, v in ls.items())
            out.append("%s{%s} %s" % (name, lab, fmt(value)))
    return ("\n".join(out) + "\n").encode()


def node_samples(snap):
    out, last, st = [], snap.get("last"), snap.get("status") or {}
    if last:
        out += [("z6m_node_head_block", {}, last["block"]),
                ("z6m_node_block_arrival_lag_seconds", {}, last["lag"] / 1000),
                ("z6m_node_last_block_processing_seconds", {}, last["pay"] / 1000),
                ("z6m_node_following", {}, int(bool(snap.get("following"))))]
    w = snap.get("w300")
    if w:
        out += [("z6m_node_block_processing_seconds", {"stat": q}, w[k] / 1000)
                for q, k in (("p50", "p50"), ("p95", "p95"), ("p99", "p99"))]
        out.append(("z6m_node_gas_per_second", {}, w["mgas_s"] and w["mgas_s"] * 1e6))
    out += [("z6m_node_newpayload_total", {"status": k}, v) for k, v in sorted((snap.get("statuses") or {}).items())]
    out += [("z6m_node_recent_errors", {}, len(snap.get("bad") or [])), ("z6m_node_log_age_seconds", {}, snap.get("log_age_s"))]
    node = (st.get("usage") or {}).get("node") or {}
    if node.get("cpu_pct") is not None:
        out.append(("z6m_node_cpu_cores", {}, node["cpu_pct"] / 100))
    if node.get("mem_gib") is not None:
        out.append(("z6m_node_memory_bytes", {}, int(node["mem_gib"] * 2**30)))
    out.append(("z6m_source_up", {"source": "node_log"}, int(last is not None and snap.get("log_age_s") is not None)))
    return out


def chain_id_of(cfg, views):
    for v in views:
        f = getattr(v, "chain_id", None)
        if f and f():
            return str(f())
    return str(cfg.get("chain_id") or CHAIN_IDS.get(str(cfg.get("network")).lower(), "unknown"))


def collect(cfg, snap, views):
    samples = node_samples(snap)
    for v in views:
        f = getattr(v, "samples", None)
        if f:
            samples += f(snap)
    return render(samples, chain_id_of(cfg, views))
