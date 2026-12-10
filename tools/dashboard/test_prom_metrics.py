#!/usr/bin/env python3
"""Unit tests for the Prometheus formatter and the view samples: python3 -m unittest test_prom_metrics."""
import json, os, re, sys, tempfile, threading, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eez_view as ev  # noqa: E402
import prom_metrics as pm  # noqa: E402
import proving_view as pv  # noqa: E402
from test_proving_view import NOW, data  # noqa: E402

LINE = re.compile(r'^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\.)*",?)*\})? -?[0-9.e+-]+$')


def text(samples, cid="100"):
    return pm.render(samples, cid).decode()


class FakeHealth:
    def __init__(self, gpus):
        import http.server
        body = json.dumps({"gpus": gpus}).encode()

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200 if self.path == "/v1/health" else 404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.srv.server_port
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Gpu(unittest.TestCase):
    def setUp(self):
        pm._gpu_cache.clear()

    def test_series_and_null_fields_omitted(self):
        fh = FakeHealth([dict(index=0, model="M", memMiB=1024, utilizationPct=50, memUsedMiB=512, temperatureC=70, powerW=250.5),
                         dict(index=1, model="M", memMiB=1024, utilizationPct=None, memUsedMiB=None, temperatureC=None, powerW=None)])
        self.addCleanup(fh.close)
        t = text(pm.gpu_samples(fh.url))
        self.assertIn('z6m_gpu_utilization_ratio{chain_id="100",gpu="0",model="M"} 0.5', t)
        self.assertIn('z6m_gpu_memory_used_bytes{chain_id="100",gpu="0"} %d' % (512 * 2**20), t)
        self.assertIn('z6m_gpu_memory_total_bytes{chain_id="100",gpu="1"} %d' % (1024 * 2**20), t)
        self.assertIn('z6m_gpu_temperature_celsius{chain_id="100",gpu="0"} 70', t)
        self.assertIn('z6m_gpu_power_watts{chain_id="100",gpu="0"} 250.5', t)
        self.assertIn('z6m_source_up{chain_id="100",source="prove_server"} 1', t)
        for name in ("utilization_ratio", "memory_used_bytes", "temperature_celsius", "power_watts"):
            self.assertNotIn('z6m_gpu_%s{chain_id="100",gpu="1"' % name, t)

    def test_server_down_gives_source_up_0(self):
        fh = FakeHealth([])
        url = fh.url
        fh.close()
        t = text(pm.gpu_samples(url))
        self.assertIn('z6m_source_up{chain_id="100",source="prove_server"} 0', t)
        self.assertNotIn("z6m_gpu_", t)

    def test_cached_and_no_url(self):
        calls = []
        f = lambda u: calls.append(u) or {"gpus": []}
        pm.gpu_samples("http://x", f, lambda: 100)
        pm.gpu_samples("http://x", f, lambda: 105)
        self.assertEqual(len(calls), 1)
        pm.gpu_samples("http://x", f, lambda: 111)
        self.assertEqual(len(calls), 2)
        self.assertEqual(pm.gpu_samples(None), [])


class LoopCounters(unittest.TestCase):
    def test_counters_from_status_only_when_present(self):
        t = text(pm.loop_counter_samples({"jumps": 2, "publicSettle": {"failed": 1, "abandoned": 0}}))
        self.assertIn('z6m_loop_jumps_total{chain_id="100"} 2', t)
        self.assertIn('z6m_loop_settle_failed_total{chain_id="100"} 1', t)
        self.assertIn('z6m_loop_settle_abandoned_total{chain_id="100"} 0', t)
        self.assertNotIn("reorgs", t)

    def test_status_file_overrides_tracker(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"reorgs": 3, "jumps": None}, f)
        self.addCleanup(os.unlink, f.name)
        self.assertEqual(pm.loop_of({"loop_status_file": f.name}, []), {"reorgs": 3})


class Format(unittest.TestCase):
    def test_help_type_once_and_chain_label(self):
        t = text([("z6m_prover_lag_blocks", {"prover": "a"}, 3), ("z6m_prover_lag_blocks", {"prover": "b"}, 4)])
        self.assertEqual(t.count("# TYPE z6m_prover_lag_blocks gauge"), 1)
        self.assertEqual(t.count("# HELP z6m_prover_lag_blocks "), 1)
        self.assertIn('z6m_prover_lag_blocks{chain_id="100",prover="b"} 4', t)

    def test_counter_type(self):
        self.assertIn("# TYPE z6m_settlements_total counter", text([("z6m_settlements_total", {"target": "public"}, 2)]))

    def test_label_escaping(self):
        t = text([("z6m_prover_lag_blocks", {"prover": 'a"b\\c\nd'}, 1)])
        self.assertIn('prover="a\\"b\\\\c\\nd"', t)
        self.assertEqual(len(t.strip().splitlines()), 3)

    def test_missing_values_are_omitted(self):
        t = text([("z6m_node_head_block", {}, None), ("z6m_node_lag_blocks", {}, float("nan")), ("z6m_node_following", {}, "x"),
                  ("z6m_node_recent_errors", {}, 0)])
        self.assertNotIn("z6m_node_head_block", t)
        self.assertNotIn("z6m_node_lag_blocks", t)
        self.assertNotIn("z6m_node_following", t)
        self.assertIn("z6m_node_recent_errors{", t)

    def test_unknown_name_rejected(self):
        with self.assertRaises(KeyError):
            text([("z6m_nope", {}, 1)])

    def test_names_follow_conventions(self):
        for n, (typ, _) in pm.META.items():
            self.assertTrue(n.startswith("z6m_"))
            self.assertEqual(typ == "counter", n.endswith("_total"), n)
            self.assertNotIn("_ms", n)
            self.assertNotIn("leaf", n)

    def test_chain_id_fallback(self):
        self.assertEqual(pm.chain_id_of({"network": "Chiado"}, []), "10200")
        self.assertEqual(pm.chain_id_of({"network": "x"}, []), "unknown")


class Node(unittest.TestCase):
    SNAP = dict(last=dict(block=50, lag=225, pay=9.9, gas=1, txs=1), following=True, log_age_s=1, bad=[],
                statuses={"VALID": 9, "INVALID": 0}, w300=dict(p50=10.0, p95=20.0, p99=30.0, mgas_s=600.0),
                status=dict(usage=dict(node=dict(cpu_pct=50.0, mem_gib=1.0))))

    def test_node_samples(self):
        t = text(pm.node_samples(self.SNAP))
        self.assertIn('z6m_node_head_block{chain_id="100"} 50', t)
        self.assertIn('z6m_node_block_arrival_lag_seconds{chain_id="100"} 0.225', t)
        self.assertIn('z6m_node_block_processing_seconds{chain_id="100",stat="p95"} 0.02', t)
        self.assertIn('z6m_node_newpayload_total{chain_id="100",status="INVALID"} 0', t)
        self.assertIn("z6m_node_memory_bytes{chain_id=\"100\"} 1073741824", t)

    def test_empty_node_has_no_block_metrics(self):
        t = text(pm.node_samples(dict(last=None, statuses={}, bad=[], log_age_s=None)))
        self.assertNotIn("z6m_node_head_block", t)
        self.assertIn('z6m_source_up{chain_id="100",source="node_log"} 0', t)


class Views(unittest.TestCase):
    def test_proving_samples(self):
        d = data()
        d["summary"].update(chain_id=100, loop=dict(state="proving", chainTip=1000, provenHead=990, settledTerminal=980, provenLag=10,
                                                    settledLag=20, settleHalted=False, lastError=None, updatedAt="2027-01-15T08:00:00.000Z"),
                            headline={"zilkworm-zisk": dict(kind="real", block_proofs=5, ranges_done=2), "_settlements": dict(sepolia=1, local=5)})
        d["summary"]["provers"] = [dict(id="zilkworm-zisk", coverage_all=dict(share=0.9), coverage_1h=dict(share=1.0),
                                        latency_1h=dict(proving=dict(p50_ms=3500, p90_ms=4000), block_to_proof_p50_ms=29500))]
        d["aggregates"]["items"][0].update(witness_bytes=1000, durations=dict(witness=2500), total_ms=9000)
        d["settlements"]["items"][1].update(proof_system="2of2", tx_hash="0x2of2")
        t = text(pv.metric_samples(d, 1000, NOW, 3.0))
        for want in ['z6m_settlement_verified_legs{chain_id="100",settle_chain_id="31337"} 2','z6m_proving_lag_blocks{chain_id="100"} 10', 'z6m_loop_state{chain_id="100",state="proving"} 1',
                     'z6m_prover_prove_seconds{chain_id="100",prover="zilkworm-zisk",stat="p90"} 4.0',
                     'z6m_prover_block_to_proof_seconds{chain_id="100",prover="zilkworm-zisk",stat="p50"} 29.5',
                     'z6m_witness_size_bytes{chain_id="100",prover="zilkworm-zisk"} 1000',
                     'z6m_range_witness_stage_seconds{chain_id="100",prover="zilkworm-zisk"} 2.5',
                     'z6m_settlements_total{chain_id="100",target="public"} 1',
                     'z6m_settlement_last_settled_block{chain_id="100",settle_chain_id="11155111"} 103',
                     'z6m_prover_lag_blocks{chain_id="100",prover="zilkworm-airbender"} 798',
                     'z6m_incidents_open{chain_id="100",type="missed_blocks",prover="zilkworm"} 1',
                     'z6m_node_lag_blocks{chain_id="100"} 0']:
            self.assertIn(want, t)
        self.assertNotIn("zilkworm-mock", t)
        self.assertNotIn("within_5s", t)
        self.assertNotIn('block_to_proof_seconds{chain_id="100",prover="zilkworm-zisk",stat="p90"}', t)  # absent from the summary
        self.assertNotRegex(t, r'z6m_prover_lag_blocks\{[^}]*prover="zilkworm"\}')  # MOCK loop is not a prover lag
        for ln in t.splitlines():
            self.assertTrue(ln.startswith("#") or LINE.match(ln), ln)

    def test_proving_without_tracker(self):
        t = text(pv.metric_samples(None, 5, NOW, None))
        self.assertEqual([ln for ln in t.splitlines() if not ln.startswith("#")], ['z6m_source_up{chain_id="100",source="tracker"} 0'])

    def test_sparse_tracker_omits_loop_and_witness(self):
        t = text(pv.metric_samples(dict(summary=dict(erigon_head=9)), None, NOW, 1.0))
        self.assertNotIn("z6m_loop_", t)
        self.assertNotIn("z6m_witness", t)
        self.assertNotIn("z6m_node_lag_blocks", t)
        self.assertIn("z6m_reference_head_block", t)

    def test_eez_samples(self):
        with tempfile.TemporaryDirectory() as td:
            sh, oc = os.path.join(td, "s.jsonl"), os.path.join(td, "o.jsonl")
            with open(sh, "w") as f:
                f.write(json.dumps(dict(status="match", emu_ms=1500)) + "\n" + json.dumps(dict(status="mismatch")) + "\n")
            with open(oc, "w") as f:
                f.write(json.dumps(dict(settled=False)) + "\n" + json.dumps(dict(settled=True, zilkworm_proof=True, finalize_ms=34000, gas_used=5)) + "\n")
            v = ev.View(dict(view_opts=dict(eez_shadow=sh, eez_onchain=oc)), None, None)
            t = text(v.samples({}))
            self.assertIn('z6m_eez_batches_total{chain_id="100",result="mismatch"} 1', t)
            self.assertIn('z6m_eez_settled_batches_total{chain_id="100"} 1', t)
            self.assertIn('z6m_eez_settlement_reverts_total{chain_id="100"} 1', t)
            self.assertIn('z6m_eez_last_finalize_seconds{chain_id="100"} 34.0', t)

    def test_eez_unconfigured_is_omitted(self):
        t = text(ev.View(dict(view_opts={}), None, None).samples({}))
        self.assertNotIn("z6m_eez_batches_total", t)
        self.assertIn('z6m_source_up{chain_id="100",source="eez_shadow"} 0', t)


if __name__ == "__main__":
    unittest.main()
