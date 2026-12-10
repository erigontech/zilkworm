"""Prometheus text exposition for node_dashboard.py: GET /metrics, built from the data the pages already read."""
import json, math, threading, time, urllib.request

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
    "z6m_range_witness_stage_seconds": ("gauge", "Witness stage of the newest finished range job (not node witness assembly)."),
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
    "z6m_proving_lag_blocks": ("gauge", "Chain tip minus proven head, from the range prover."),
    "z6m_loop_state": ("gauge", "1 for the range prover's current state."),
    "z6m_loop_chain_tip_block": ("gauge", "Chain tip seen by the range prover."),
    "z6m_loop_proven_head_block": ("gauge", "Highest block proven by the range prover."),
    "z6m_loop_settled_terminal_block": ("gauge", "Last block of the newest settled range proof."),
    "z6m_loop_status_age_seconds": ("gauge", "Seconds since the range prover wrote its status."),
    "z6m_loop_has_error": ("gauge", "1 when the range prover reports a last error."),
    "z6m_loop_jumps_total": ("counter", "Test mode jumps to the chain tip taken by the range prover."),
    "z6m_loop_reorgs_total": ("counter", "Reorgs handled by the range prover."),
    "z6m_loop_settle_failed_total": ("counter", "Failed settlement posts counted by the range prover."),
    "z6m_loop_settle_abandoned_total": ("counter", "Settlement posts the range prover gave up on."),
    "z6m_gpu_utilization_ratio": ("gauge", "GPU utilization from the prove server, 0 to 1."),
    "z6m_gpu_memory_used_bytes": ("gauge", "GPU memory in use, from the prove server."),
    "z6m_gpu_memory_total_bytes": ("gauge", "GPU memory installed, from the prove server."),
    "z6m_gpu_temperature_celsius": ("gauge", "GPU temperature from the prove server."),
    "z6m_gpu_power_watts": ("gauge", "GPU power draw from the prove server."),
    "z6m_incidents_open": ("gauge", "Open incidents in the tracker."),
    "z6m_settlement_last_settled_block": ("gauge", "Terminal block of the newest settlement."),
    "z6m_settlement_last_timestamp_seconds": ("gauge", "Unix time of the newest settlement."),
    "z6m_settlement_gas_used": ("gauge", "Gas used by the newest settlement transaction."),
    "z6m_settlement_verified_legs": ("gauge", "Proofs the newest settlement verified: 2 for a 2 of 2 range."),
    "z6m_settlement_unconfirmed": ("gauge", "Settlements not confirmed among the newest 10."),
    "z6m_settlements_total": ("counter", "Settlements recorded by the tracker."),
    "z6m_settlement_lag_blocks": ("gauge", "Chain tip minus settled terminal block, from the range prover."),
    "z6m_settlement_halted": ("gauge", "1 when the range prover stopped settling."),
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


GPU_TTL_S, GPU_TIMEOUT_S = 10, 2
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_gpu_cache, _gpu_lock = {}, threading.Lock()


def fetch_health(url):
    with NO_PROXY.open(url.rstrip("/") + "/v1/health", timeout=GPU_TIMEOUT_S) as r:
        return json.load(r)


def scaled(v, k):
    return v * k if usable(v) and not isinstance(v, bool) else None


def gpu_samples(url, fetch=fetch_health, now=time.time):
    """GPU series from the prove server's /v1/health; a null field gives no series. The result, failures too, is cached GPU_TTL_S."""
    if not url:
        return []
    with _gpu_lock:
        hit = _gpu_cache.get(url)
        if hit and now() - hit[0] < GPU_TTL_S:
            return hit[1]
    try:
        out = [("z6m_source_up", {"source": "prove_server"}, 1)]
        for g in fetch(url).get("gpus") or []:
            lab = {"gpu": str(g.get("index"))}
            out += [("z6m_gpu_utilization_ratio", {**lab, "model": g.get("model") or "unknown"}, scaled(g.get("utilizationPct"), 0.01)),
                    ("z6m_gpu_memory_used_bytes", lab, scaled(g.get("memUsedMiB"), 2**20)),
                    ("z6m_gpu_memory_total_bytes", lab, scaled(g.get("memMiB"), 2**20)),
                    ("z6m_gpu_temperature_celsius", lab, scaled(g.get("temperatureC"), 1)),
                    ("z6m_gpu_power_watts", lab, scaled(g.get("powerW"), 1))]
    except Exception:
        out = [("z6m_source_up", {"source": "prove_server"}, 0)]
    with _gpu_lock:
        _gpu_cache[url] = (now(), out)
    return out


def loop_of(cfg, views):
    """Loop status: the tracker's summary, over the loop's own status.json when cfg has loop_status_file."""
    loop = {}
    for v in views:
        t = getattr(v, "tracker", None)
        if t and hasattr(t, "get"):
            loop = ((t.get()[0] or {}).get("summary") or {}).get("loop") or {}
            if loop:
                break
    if cfg.get("loop_status_file"):
        try:
            with open(cfg["loop_status_file"]) as f:
                loop = {**loop, **{k: v for k, v in json.load(f).items() if v is not None}}
        except (OSError, ValueError):
            pass
    return loop


def loop_counter_samples(loop):
    ps = loop.get("publicSettle") or {}
    return [("z6m_loop_jumps_total", {}, loop.get("jumps")), ("z6m_loop_reorgs_total", {}, loop.get("reorgs")),
            ("z6m_loop_settle_failed_total", {}, ps.get("failed")), ("z6m_loop_settle_abandoned_total", {}, ps.get("abandoned"))]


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
    loop = loop_of(cfg, views)
    samples += loop_counter_samples(loop) + gpu_samples(cfg.get("prover_url") or loop.get("proverUrl"))
    return render(samples, chain_id_of(cfg, views))
