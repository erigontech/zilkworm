#!/usr/bin/env python3
"""Unit tests for the proving dashboard's aggregation helpers: python3 -m unittest test_proving_dashboard."""
import json, os, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import proving_dashboard as pd  # noqa: E402

STAGES = ("witness", "leaf", "fold", "wrap", "calldata", "settle")


def events(frm, spec, hwid=None, ts="2026-12-04T10:00:00"):
    """Event lines for one range; spec maps stage to extra fields of its done event."""
    out = []
    base = {"v": 1, "range": f"{frm}-{frm + 3}", "from": frm, "to": frm + 3, "attempt": 1}
    for i, st in enumerate(STAGES):
        extra = dict(spec.get(st, {}))
        common = dict(base, stage=st, backend=extra.pop("backend", "mock"))
        if "tool" in extra:
            common["tool"] = extra.pop("tool")
        if hwid:
            common["hardwareId"] = hwid
        out.append(dict(common, ts=f"{ts}.{i:03d}Z", status="running"))
        out.append(dict(common, ts=f"{ts}.{i:03d}Z", status="done", **extra))
    return [json.dumps(e).encode() for e in out]


def rows_of(lines):
    ev = pd.Events.build(lines)
    return ev, [pd.fin_row(r, None, None) for r in ev["rows"]]


MOCK_SPEC = {"leaf": {"durationMs": 4500}, "fold": {"durationMs": 28}, "wrap": {"durationMs": 7},
             "calldata": {"durationMs": 9, "calldataBytes": 2421}, "settle": {"durationMs": 56, "settleGas": 68855}}


def zspec(tool, leaf_ms, leaf_bytes=1200000):
    z = lambda **k: dict(backend="zisk", tool=tool, **k)
    return {"witness": {"backend": "zisk", "durationMs": 50}, "leaf": z(durationMs=leaf_ms + 100, proveMs=leaf_ms, proofBytes=leaf_bytes),
            "fold": z(durationMs=950, proveMs=900, proofBytes=985000), "wrap": z(durationMs=2500, proveMs=2400, proofBytes=768),
            "calldata": z(durationMs=12, calldataBytes=1188), "settle": z(durationMs=60, settleGas=301234)}


class StageKind(unittest.TestCase):
    def test_cases(self):
        self.assertEqual(pd.stage_kind("mock", None), "mock")
        self.assertEqual(pd.stage_kind("mock", "mock"), "mock")
        self.assertEqual(pd.stage_kind("zisk", "fake"), "fake")
        self.assertEqual(pd.stage_kind("zisk", "cargo-zisk 1.3.2-alpha"), "real")
        self.assertIsNone(pd.stage_kind("zisk", None))
        self.assertIsNone(pd.stage_kind("mock", "cargo-zisk 1.3.2-alpha"))
        self.assertEqual(pd.stage_kind(None, "cargo-zisk 1.3.2-alpha"), "real")
        self.assertEqual(pd.stage_kind("zisk", "mock"), "mock")
        self.assertIsNone(pd.stage_kind(None, None))
        self.assertIsNone(pd.stage_kind(3, ["x"]))
        self.assertEqual(pd.stage_kind("zisk", "ziskemu 1.3.2"), "real")
        for t in ("remote", "z6m stub", "my-cargo-zisk"):
            self.assertIsNone(pd.stage_kind("zisk", t), t)
        self.assertEqual(pd.stage_kind("zisk", "cargo-zisk 1.4.0-alpha", True), "real")
        self.assertEqual(pd.stage_kind("zisk", "remote", True), "real")
        self.assertEqual(pd.stage_kind("zisk", "fake", False), "fake")
        self.assertIsNone(pd.stage_kind("zisk", "fake", True))
        self.assertIsNone(pd.stage_kind("mock", None, True))
        self.assertIsNone(pd.stage_kind("zisk", "cargo-zisk 1.4.0-alpha", False))
        self.assertEqual(pd.stage_kind("mock", "mock", False), "mock")


class Percentiles(unittest.TestCase):
    def test_median_p90(self):
        self.assertIsNone(pd.median([]))
        self.assertIsNone(pd.p90([]))
        self.assertEqual(pd.median([3, 1, 2]), 2)
        self.assertEqual(pd.median([4, 1, 2, 3]), 2.5)
        self.assertEqual(pd.p90(list(range(1, 11))), 9)
        self.assertEqual(pd.p90([7]), 7)

    def test_num_and_size(self):
        self.assertIsNone(pd.num(10 ** 400))
        self.assertIsNone(pd.size(-5))
        self.assertIsNone(pd.size(1e308))
        self.assertIsNone(pd.size(float("nan")))
        self.assertEqual(pd.size(0), 0)


class Rows(unittest.TestCase):
    def test_mock_run_without_new_fields(self):
        ev, rows = rows_of(events(100, MOCK_SPEC))
        r = rows[0]
        self.assertEqual(r["backend"], "mock")
        self.assertEqual({n: sd["kind"] for n, sd in r["stages"].items()}, {n: "mock" for n in STAGES})
        self.assertNotIn("proofBytes", r["stages"]["leaf"])
        self.assertEqual(r["calldataBytes"], 2421)
        self.assertEqual(ev["hardwareIds"], [])
        self.assertEqual(pd.global_kind(rows, None), "MOCK")
        self.assertEqual(pd.hardware_info(None, ev["hardwareIds"])["line"], "unknown")

    def test_fake_run_fields(self):
        ev, rows = rows_of(events(200, zspec("fake", 3000), hwid="host:a/cpu:X"))
        r = rows[0]
        self.assertEqual(r["backend"], "zisk")
        leaf = {k: v for k, v in r["stages"]["leaf"].items() if k != "startTs"}
        self.assertEqual(leaf, dict(status="done", durationMs=3100, proveMs=3000, proofBytes=1200000, tool="fake",
                                    hardwareId="host:a/cpu:X", kind="fake"))
        self.assertEqual(r["stages"]["fold"]["kind"], "fake")
        self.assertEqual(r["stages"]["witness"]["kind"], "fake")
        self.assertEqual(pd.global_kind(rows, "zisk"), "FAKE")
        self.assertEqual(ev["hardwareIds"], ["host:a/cpu:X"])

    def test_mixed_and_stats(self):
        lines = events(100, MOCK_SPEC, ts="2026-12-04T10:00:00")
        for i, ms in enumerate((60000, 64000, 68000, 72000)):
            spec = zspec("cargo-zisk 1.3.2-alpha", ms, 1000000 + i)
            spec["wrap"] = dict(backend="zisk", tool="fake", durationMs=2400, proofBytes=768)
            lines += events(104 + 4 * i, spec, hwid=f"host:p{i}/gpu:L40Sx2/cuda:12.4", ts=f"2026-12-04T10:0{i + 1}:00")
        ev, rows = rows_of(lines)
        self.assertEqual(pd.global_kind(rows, "zisk"), "MIXED")
        self.assertEqual(pd.global_kind(rows[1:], "zisk"), "MIXED")  # real leaf, fake wrap
        self.assertEqual(ev["hardwareIds"][0], "host:p3/gpu:L40Sx2/cuda:12.4")
        st = {s["backend"]: s for s in pd.proof_stats(rows)}
        self.assertEqual(set(st), {"real", "fake", "mock"})
        self.assertEqual(st["real"]["leafProofs"], 4)
        self.assertEqual(st["real"]["leafMsMedian"], 66000)
        self.assertEqual(st["real"]["leafMsP90"], 72000)
        self.assertEqual(st["real"]["leafBytesMedian"], 1000002)  # round half to even
        self.assertEqual(st["real"]["tools"], ["cargo-zisk 1.3.2-alpha"])
        self.assertEqual(st["real"]["settleGasMedian"], 301234)
        self.assertEqual(st["real"]["calldataBytesMedian"], 1188)
        self.assertIsNone(st["real"]["wrapBytesMedian"])
        self.assertEqual(st["fake"]["wrapBytesMedian"], 768)
        self.assertEqual(st["fake"]["wrapMsMedian"], 2400)  # durationMs when proveMs is absent
        self.assertEqual(st["mock"]["leafMsMedian"], 4500)
        self.assertIsNone(st["mock"]["leafBytesMedian"])

    def test_fallback_backend(self):
        self.assertIsNone(pd.global_kind([], "zisk"))
        self.assertEqual(pd.global_kind([], "mock"), "MOCK")
        self.assertIsNone(pd.global_kind([], None))

    def test_untagged_without_tool(self):
        spec = {"witness": {"backend": "zisk"}, "leaf": {"backend": "zisk", "proveMs": 10}, "fold": {"backend": "zisk"}}
        _, rows = rows_of(events(300, spec))
        r = rows[0]
        self.assertIsNone(r["stages"]["leaf"]["kind"])
        self.assertIsNone(r["stages"]["witness"]["kind"])
        self.assertEqual(r["stages"]["wrap"]["kind"], "mock")
        self.assertEqual(pd.global_kind([r], "zisk"), "MOCK")

    def test_witness_without_leaf(self):
        line = {"v": 1, "ts": "2026-12-04T10:00:00.000Z", "stage": "witness", "status": "done", "backend": "mock",
                "range": "1-4", "from": 1, "to": 4, "attempt": 1, "durationMs": 5}
        _, rows = rows_of([json.dumps(line).encode()])
        self.assertIsNone(rows[0]["stages"]["witness"]["kind"])

    def test_malformed_values(self):
        bad = {"leaf": {"backend": 5, "tool": ["x"], "proofBytes": 10 ** 400, "proveMs": -3, "durationMs": float("nan"), "hardwareId": {}},
               "fold": {"backend": "zisk", "tool": "fake", "proofBytes": "big", "proveMs": 1e308},
               "calldata": {"calldataBytes": -1}}
        ev, rows = rows_of(events(400, bad) + [b"{not json", b"[]", json.dumps({"v": 1, "stage": "leaf"}).encode()])
        leaf, fold = rows[0]["stages"]["leaf"], rows[0]["stages"]["fold"]
        self.assertEqual(leaf["kind"], "mock")  # bad stage backend falls back to the row's
        for k in ("proofBytes", "proveMs", "durationMs", "tool", "hardwareId"):
            self.assertNotIn(k, leaf)
        self.assertNotIn("proofBytes", fold)
        self.assertNotIn("proveMs", fold)
        self.assertIsNone(rows[0]["calldataBytes"])
        self.assertEqual(ev["hardwareIds"], [])
        pd.proof_stats(rows)

    def test_running_clears_old_numbers(self):
        lines = events(100, zspec("fake", 3000))
        lines.append(json.dumps({"v": 1, "ts": "2026-12-04T10:05:00.000Z", "stage": "leaf", "status": "running", "backend": "zisk",
                                 "range": "100-103", "from": 100, "to": 103, "attempt": 1}).encode())
        _, rows = rows_of(lines)
        self.assertNotIn("proveMs", rows[0]["stages"]["leaf"])
        self.assertNotIn("proofBytes", rows[0]["stages"]["leaf"])


class Hardware(unittest.TestCase):
    def test_status_hardware(self):
        hw = dict(hostname="box", cpuModel="EPYC", cpuCores=64, memGiB=251.7, cuda="12.4", zisk="1.3.2-alpha",
                  gpus=[dict(model="L40S", memMiB=46068), dict(model="L40S", memMiB=46068)])
        h = pd.hardware_info(dict(hardware=hw), ["x"])
        self.assertEqual(h["source"], "status.json")
        self.assertEqual(h["line"], "box · EPYC x64 cores · 252 GiB RAM · L40S (46068 MiB) x2 · CUDA 12.4 · ZisK 1.3.2-alpha")

    def test_remote_prover_line(self):
        hw = dict(hostname="gpubox", gpus=[dict(model="L40S")], cuda="12.8", zisk="1.3.2-alpha", proverUrl="http://127.0.0.1:8080")
        h = pd.hardware_info(dict(hardware=hw), [])
        self.assertTrue(h["line"].startswith("gpubox"))
        self.assertIn("remote prover via http://127.0.0.1:8080", h["line"])
        self.assertEqual(h["remote"], "http://127.0.0.1:8080")

    def test_malformed_and_absent(self):
        bad = dict(hardware=dict(gpus="nope", cpuCores="x", memGiB=None))
        self.assertEqual(pd.hardware_info(bad, [])["line"], "unknown")
        self.assertEqual(pd.hardware_info(bad, ["host:x"]), dict(source="events", line="host:x", ids=["host:x"]))
        self.assertEqual(pd.hardware_info(dict(hardware={}), ["host:x"])["source"], "events")
        self.assertEqual(pd.hardware_info(dict(hardware=dict(hostname="h", gpus=[])), [])["line"], "h · no GPU")
        self.assertEqual(pd.hardware_info(dict(hardware="str"), ["a", "b"])["line"], "a · b")
        self.assertEqual(pd.hardware_info({}, []), dict(source=None, line="unknown", ids=[]))


class CollectorBuild(unittest.TestCase):
    def test_malformed_live_dir(self):
        with tempfile.TemporaryDirectory() as d:
            lines = events(500, zspec("fake", 3000), hwid="host:c/cpu:Y") + events(504, {"leaf": {"proofBytes": 10 ** 400, "backend": 7}})
            with open(os.path.join(d, "events.jsonl"), "wb") as f:
                f.write(b"\n".join(lines + [b"garbage", b'{"v":1,"stage":"leaf","status":"done","ts":"x"}']) + b"\n")
            with open(os.path.join(d, "status.json"), "w") as f:
                json.dump({"backend": "zisk", "hardware": {}, "inFlight": "nope", "updatedAt": 5}, f)
            col = pd.Collector(dict(live_dir=d, erigon_rpc="", node_url="http://127.0.0.1:1", network="", node_dashboard_port=0))
            try:
                v, rows = col.build()
            finally:
                col.pool.shutdown(wait=False)
        self.assertEqual(len(rows), 2)
        self.assertEqual(v["backendKind"], "MIXED")
        self.assertFalse(v["mock"])
        self.assertEqual(v["hardware"]["line"], "host:c/cpu:Y")
        self.assertEqual([s["backend"] for s in v["proofStats"]], ["fake"])  # mock range has no numbers
        self.assertFalse([e for e in v["buildError"] if not e.startswith(("node", "chain"))])


if __name__ == "__main__":
    unittest.main()


class RemoteFields(unittest.TestCase):
    def test_remote_job_gpu_stages_and_tag(self):
        r = dict(remoteJob="ab" * 32, gpu=1, remoteStageMs={"execute": 4, "prove": 90}, hardwareId="host:gpubox/gpu:L40Sx2/cuda:12.8")
        spec = zspec("fake", 90)
        for st in ("leaf", "fold", "wrap"):
            spec[st] = dict(spec[st], **r)
        _, rows = rows_of(events(100, spec))
        leaf = rows[0]["stages"]["leaf"]
        self.assertEqual((leaf["remoteJob"], leaf["gpu"], leaf["remoteStageMs"], leaf["kind"]), ("ab" * 32, 1, {"execute": 4, "prove": 90}, "fake"))
        self.assertEqual(leaf["hardwareId"], r["hardwareId"])
        _, real = rows_of(events(200, {"leaf": dict(zspec("cargo-zisk 1.3.2-alpha", 5)["leaf"], **r)}))
        self.assertEqual(real[0]["stages"]["leaf"]["kind"], "real")

    def test_malformed_remote_fields_dropped(self):
        spec = zspec("fake", 90)
        spec["leaf"] = dict(spec["leaf"], remoteJob=5, gpu="x", remoteStageMs=["no"])
        _, rows = rows_of(events(100, spec))
        leaf = rows[0]["stages"]["leaf"]
        for k in ("remoteJob", "gpu", "remoteStageMs"):
            self.assertNotIn(k, leaf)


class TipSpan(unittest.TestCase):
    def test_multi_block_share(self):
        tips = {}
        h = "0x" + "ab" * 32
        e = dict(block=7, hash=h, proveMs=3379, proofBlocks=5, proofFirst=3, proofLast=7, proofProveMs=16896)
        self.assertEqual(pd.Events.tip_event(tips, e, "proven", 1.0), 0)
        t = tips[(7, h)]
        self.assertEqual((t["proveMs"], t["proofBlocks"], t["proofFirst"], t["proofProveMs"]), (3379, 5, 3, 16896))

    def test_single_block_without_span_fields(self):
        tips = {}
        h = "0x" + "cd" * 32
        pd.Events.tip_event(tips, dict(block=8, hash=h, proveMs=8000), "proven", 1.0)
        t = tips[(8, h)]
        self.assertEqual((t["proveMs"], t["proofBlocks"]), (8000, None))


class SettlementFields(unittest.TestCase):
    def test_lag_and_settle_fields(self):
        spec = zspec("cargo-zisk 1.4.0-alpha", 7000)
        spec["settle"] = dict(spec["settle"], chain="sepolia", chainId=11155111, txHash="0x" + "5a" * 32, gasUsed=493376,
                              lagBlocks=12, lagSeconds=61.5)
        _, rows = rows_of(events(300, spec))
        r = rows[0]
        self.assertEqual((r["lagBlocks"], r["lagSeconds"], r["txHash"], r["settleGas"]), (12, 61.5, "0x" + "5a" * 32, 301234))
        _, rows = rows_of(events(400, MOCK_SPEC))
        self.assertIsNone(rows[0]["lagBlocks"])

    def test_sepolia_settlement_from_status(self):
        col = pd.Collector(dict(live_dir="/nonexistent", erigon_rpc="", node_url="http://127.0.0.1:1", network="",
                                node_dashboard_port=0))
        try:
            s = col.settlement(dict(settleChain="sepolia", settledTerminal=49612136, settledTerminalHash="0x" + "ab" * 32,
                                    rangeVerifier="0x" + "11" * 20), None)
        finally:
            col.pool.shutdown(wait=False)
        self.assertEqual(s, dict(available=True, number=49612136, chain="sepolia", hash="0x" + "ab" * 32))
