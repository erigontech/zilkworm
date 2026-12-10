#!/usr/bin/env python3
"""Unit tests for the EEZ batch records: python3 -m unittest test_eez."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eez  # noqa: E402

REG, MGR = "0x" + "5f" * 20, "0x" + "cf" * 20
ZPS, APS = "0x" + "84" * 20, "0x" + "13" * 20
H = lambda n: "0x%064x" % n
T0 = "2027-01-15T08:00:00.000Z"


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db


def calldata(systems, proofs):
    """A postAndVerifyBatch call with the proof systems at head word 5 and the proofs at head word 9."""
    w = lambda n: n.to_bytes(32, "big")
    ps = w(len(systems)) + b"".join(bytes(12) + bytes.fromhex(a[2:]) for a in systems)
    head = [0] * 12
    head[5], head[9] = 12 * 32, 12 * 32 + len(ps)
    body = b"".join(w(x) for x in head) + ps + w(proofs)
    return eez.POST_BATCH + (w(32) + body).hex()


class Chain:
    """A devnet L1 with one transaction per block."""

    def __init__(self, genesis="0xg1", t0=1_800_000_000):
        self.genesis, self.blocks, self.threshold, self.t0 = genesis, {}, 2, t0

    def add(self, n, tx, ok=True, root=None, systems=(APS, ZPS), to=REG):
        self.blocks[n] = dict(tx=tx, ok=ok, root=root, input=calldata(list(systems), len(systems)), to=to)

    def rpc(self, url, method, params, timeout=4):
        if method == "eth_blockNumber":
            return hex(max(self.blocks, default=0))
        if method == "eth_getBlockByNumber":
            n = int(params[0], 16)
            if n == 0:
                return {"hash": self.genesis}
            b = self.blocks.get(n)
            return {"timestamp": hex(self.t0 + 48 * n), "transactions": [{"hash": b["tx"], "to": b["to"], "input": b["input"]}] if b else []}
        if method == "eth_getTransactionReceipt":
            b = next(b for b in self.blocks.values() if b["tx"] == params[0])
            return {"status": "0x1" if b["ok"] else "0x0", "gasUsed": hex(3_778_208 if b["ok"] else 57_511)}
        if method == "eth_call":
            if params[0]["data"].startswith(eez.THRESHOLD):
                return "0x%064x" % self.threshold
            return "0x" + "00" * 32 + self.blocks[int(params[1], 16)]["root"][2:] + "00" * 32
        raise AssertionError(method)


class Base(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.path = os.path.join(self.td.name, "t.sqlite")
        self.events = os.path.join(self.td.name, "events.jsonl")
        self.cfg = {"db": self.path, "eez": {"events": self.events, "l1_rpc": "http://l1", "registry": REG, "manager": MGR, "label": "devnet",
                                             "proof_systems": [{"name": "zisk", "address": ZPS, "verifier": "ZiskVerifier", "verify_gas": 321849}]}}
        self.rec = eez.Recorder(self.cfg, connect)
        self.chain = Chain()
        self.real_rpc, eez.rpc = eez.rpc, self.chain.rpc
        self.addCleanup(setattr, eez, "rpc", self.real_rpc)

    def emit(self, **e):
        with open(self.events, "a") as f:
            f.write(json.dumps(dict(e, ts=e.get("ts", T0))) + "\n")

    def batch(self, f, to, zisk_ms=18000, ab_ms=29000):
        self.emit(event="proof", leg="zisk", **{"from": f, "to": to}, p=H(f), ms=zisk_ms, proofBytes=6752, queueMs=8000, proveMs=6800, wrapMs=3700, gpu=0, job="aa")
        self.emit(event="finalize", ok=True, **{"from": f, "to": to}, p=H(f), terminalHash=H(to).upper().replace("0X", "0x"), ms=zisk_ms + 1300, inputBytes=120000, emuSteps=1350000)
        self.emit(event="proof", leg="airbender", **{"from": f, "to": to}, p=H(f), ms=ab_ms, proofBytes=64726, queueMs=10000, baseMs=2000, recursionMs=1100,
                  compressionMs=1500, l1WrapMs=12700, gpu=1, job="bb")
        self.emit(event="finalize", ok=True, **{"from": f, "to": to}, p=H(f), terminalHash=H(to), ms=ab_ms + 1300, inputBytes=120000, emuSteps=1350000)
        self.emit(event="finalize", ok=True, **{"from": f, "to": to}, p=H(f), terminalHash=H(to), ms=1300)  # proof already made

    def model(self):
        db = connect(self.path)
        try:
            return eez.model(db, self.cfg, self.rec.state, now=1_800_010_000)
        finally:
            db.close()


class Service(Base):
    def test_events_become_one_batch_with_both_legs(self):
        self.emit(event="start", listen="127.0.0.1:1", producer="zisk-airbender", rollupId=1, l1ChainId=7331, registry=REG,
                  proofSystems=[{"name": "zisk", "address": ZPS.upper().replace("0X", "0x"), "programKey": H(61)}, {"name": "airbender", "address": APS, "programKey": H(46)}])
        self.batch(1, 24)
        self.chain.blocks = {}
        self.rec.step(now=1_800_000_100)
        m = self.model()
        b, = m["batches"]
        self.assertEqual((b["first"], b["last"], b["blocks"], b["status"], b["request_ms"], b["input_bytes"], b["emu_steps"], b["two_of_two"]),
                         (1, 24, 24, "proved", 30300, 120000, 1350000, False))
        self.assertEqual((b["zisk"]["ms"], b["zisk"]["queue_ms"], b["zisk"]["prove_ms"], b["zisk"]["wrap_ms"], b["zisk"]["proof_bytes"], b["zisk"]["gpu"]),
                         (18000, 8000, 6800, 3700, 6752, 0))
        self.assertEqual((b["airbender"]["prove_ms"], b["airbender"]["wrap_ms"], b["airbender"]["stages"]["l1Wrap"]), (4600, 12700, 12700))
        self.assertEqual([(s["name"], s["address"], s["program_key"], s.get("verifier"), s["proof_bytes"]) for s in m["proof_systems"]],
                         [("ZisK", ZPS, H(61), "ZiskVerifier", 6752), ("Airbender", APS, H(46), None, 64726)])
        self.assertEqual((m["service"]["producer"], m["service"]["up"], m["devnet"]["l1_chain_id"], m["devnet"]["up"]), ("zisk-airbender", False, 7331, True))

    def test_pause_file_reports_paused_and_paced(self):
        self.assertEqual((self.model()["service"]["paused"], self.model()["service"]["paced"]), (None, None))
        pause = os.path.join(self.td.name, "PAUSE")
        self.cfg["eez"]["pause_file"] = pause
        self.assertEqual((self.model()["service"]["paused"], self.model()["service"]["paced"]), (False, False))
        open(pause, "w").close()
        self.assertEqual((self.model()["service"]["paused"], self.model()["service"]["paced"]), (True, False))
        open(pause + ".lag", "w").close()
        self.assertEqual((self.model()["service"]["paused"], self.model()["service"]["paced"]), (True, True))

    def test_registered_set_excludes_configured_systems_the_run_did_not_register(self):
        self.cfg["eez"]["proof_systems"].append({"name": "airbender", "address": "0x" + "ef" * 20, "verify_gas": 1})
        self.emit(event="start", listen="127.0.0.1:1", producer="zisk-airbender", rollupId=1, l1ChainId=7331, registry=REG,
                  proofSystems=[{"name": "zisk", "address": ZPS, "programKey": H(61)}, {"name": "airbender", "address": APS, "programKey": H(46)}])
        self.batch(1, 24)
        self.rec.step()
        self.assertEqual([s["name"] for s in self.model()["proof_systems"]], ["ZisK", "Airbender"])
        self.assertNotIn("0x" + "ef" * 20, [s["address"] for s in self.model()["proof_systems"]])

    def test_no_fixed_status_rows_unless_configured(self):
        m = self.model()
        self.assertEqual((m["timing"], m["shapes"], "status_rows" in m), ({"public_slot_s": 12}, [], False))
        self.cfg["eez"].update(status_rows=[{"shape": "x", "accepted": 1}])
        self.assertEqual(self.model()["status_rows"], [{"shape": "x", "accepted": 1}])

    def test_events_are_read_once_and_a_failed_finalize_is_kept_as_the_last_error(self):
        self.batch(1, 24)
        self.emit(event="finalize", ok=False, **{"from": 25, "to": 48}, code=13, error="program job x failed")
        self.rec.step()
        self.rec.step()
        m = self.model()
        self.assertEqual((len(m["batches"]), m["service"]["last_error"]["error"], m["service"]["last_error"]["from"]), (1, "program job x failed", 25))
        with open(self.events, "a") as f:
            f.write("not json\n")
        self.batch(25, 48)
        self.rec.step()
        self.assertEqual(len(self.model()["batches"]), 2)


class L1(Base):
    def test_accepted_batch_joins_its_service_record_by_terminal_hash(self):
        self.chain.add(5, "0xT1", root=H(500))  # a batch the service never saw
        self.rec.step()
        self.chain.add(7, "0xT3", ok=False, systems=(APS,))
        self.chain.add(8, "0xOther", root=H(99), to="0x" + "ee" * 20)
        self.rec.step()
        self.chain.add(9, "0xT9", root=H(48))
        self.batch(25, 48)
        self.rec.step()
        m = self.model()
        rows = {b["l1_tx"]: b for b in m["batches"]}
        self.assertEqual(sorted(rows, key=str), ["0xt1", "0xt3", "0xt9"])
        a = rows["0xt9"]
        self.assertEqual((a["first"], a["last"], a["status"], a["proofs"], a["threshold"], a["two_of_two"], a["gas_used"], a["l1_block"], a["zisk"]["ms"]),
                         (25, 48, "accepted", 2, 2, True, 3778208, 9, 18000))
        self.assertEqual((a["proof_systems"], a["calldata_bytes"] > 400), ([APS, ZPS], True))
        self.assertEqual((rows["0xt3"]["status"], rows["0xt3"]["proofs"], rows["0xt3"]["first"], rows["0xt3"]["two_of_two"]), ("reverted", 1, None, False))
        self.assertEqual((rows["0xt1"]["status"], rows["0xt1"]["zisk"], rows["0xt1"]["first"]), ("accepted", None, None))
        self.assertEqual((m["run"]["batches"], m["run"]["accepted"], m["run"]["reverted"], m["run"]["two_of_two"], m["threshold"]), (3, 2, 1, 2, 2))
        self.assertEqual((m["totals"]["request_ms"]["p50"], m["totals"]["gas"]["p50"], m["totals"]["zisk_ms"]["n"]), (30300, 3778208, 1))

    def test_service_events_read_after_the_transaction_join_its_row(self):
        self.chain.add(5, "0xT1", root=H(24))
        self.rec.step()
        self.batch(1, 24)
        self.rec.step()
        b, = self.model()["batches"]
        self.assertEqual((b["l1_tx"], b["status"], b["first"], b["last"], b["two_of_two"], b["airbender"]["ms"], b["at"]),
                         ("0xt1", "accepted", 1, 24, True, 29000, 1_800_000_240))

    def test_blocks_are_scanned_once_and_a_new_devnet_starts_over(self):
        self.chain.add(5, "0xT1", root=H(24))
        self.rec.step()
        self.rec.step()
        self.assertEqual(self.model()["run"]["batches"], 1)
        self.chain.genesis, self.chain.blocks, self.chain.t0 = "0xg2", {}, 1_800_005_000
        self.chain.add(2, "0xN1", root=H(7))
        self.rec.step()
        m = self.model()
        self.assertEqual(([(b["l1_tx"], b["run"]) for b in m["batches"]], m["run"]["label"], m["all"]["runs"]), ([("0xn1", "0xg2"), ("0xt1", "0xg1")], "0xg2", 2))

    def test_start_block_applies_only_without_a_cursor_for_this_chain(self):
        self.chain.add(5, "0xT1", root=H(24))
        self.chain.add(50, "0xT2", root=H(25))
        self.cfg["eez"]["start_block"] = 10
        self.rec.step()
        self.assertEqual([b["l1_tx"] for b in self.model()["batches"]], ["0xt2"])
        self.cfg["eez"]["start_block"] = 1
        self.rec.step()
        self.assertEqual(self.model()["run"]["batches"], 1)
        self.cfg["eez"]["start_block"] = 60
        self.chain.add(55, "0xT3", root=H(26))
        self.rec.step()
        self.assertEqual(self.model()["run"]["batches"], 2)

    def test_a_block_the_node_does_not_serve_yet_is_retried(self):
        self.chain.add(5, "0xT1", root=H(24))
        self.chain.add(8, "0xT2", root=H(25))
        real = self.chain.rpc
        lag = {"on": True}

        def lagging(url, method, params, timeout=4):
            if method == "eth_getBlockByNumber" and params[0] == "0x6" and lag["on"]:
                return None
            return real(url, method, params, timeout)
        eez.rpc = lagging
        self.rec.step()
        self.assertEqual(self.model()["run"]["batches"], 1)
        lag["on"] = False
        self.rec.step()
        self.assertEqual(self.model()["run"]["batches"], 2)

    def test_max_blocks_per_step_bounds_one_scan(self):
        self.chain.add(5, "0xT1", root=H(24))
        self.chain.add(8, "0xT2", root=H(25))
        self.cfg["eez"]["max_blocks_per_step"] = 6
        self.rec.step()
        self.assertEqual(self.model()["run"]["batches"], 1)
        self.rec.step()
        self.assertEqual(self.model()["run"]["batches"], 2)

    def test_devnet_down_keeps_the_last_run(self):
        self.chain.add(5, "0xT1", root=H(24))
        self.rec.step()

        def down(*a, **k):
            raise OSError("refused")
        eez.rpc = down
        self.rec.step()
        m = self.model()
        self.assertEqual((m["devnet"]["up"], m["devnet"]["configured"], m["run"]["batches"]), (False, True, 1))

    def test_unknown_calldata_layout_is_not_guessed(self):
        self.assertEqual(eez.proof_systems_of(eez.POST_BATCH + "00" * 40), (None, None))
        self.assertEqual(eez.proof_systems_of(calldata([APS, ZPS], 2)), ([APS, ZPS], 2))


class History(Base):
    def test_imported_run_is_shown_when_no_devnet_is_configured(self):
        hist = os.path.join(self.td.name, "run.jsonl")
        with open(hist, "w") as f:
            for i in range(3):
                f.write(json.dumps({"run": "2026-12-08", "l1_tx": "0xh%d" % i, "l1_block": 31 + i, "at": 1_796_733_884 + 48 * i, "first": 1 + 24 * i,
                                    "last": 24 + 24 * i, "txs": i, "status": "accepted", "proofs": 2, "threshold": 2, "gas_used": 3_776_000 + i,
                                    "calldata_bytes": 73_188, "request_ms": 30_000 + 1000 * i, "zisk": {"ms": 18_000 + i, "proof_bytes": 6752},
                                    "airbender": {"ms": 29_000, "proof_bytes": 64726}}) + "\n")
        self.cfg["eez"] = {"history": [hist], "label": "local devnet", "threshold": 2, "keep": 2}
        rec = eez.Recorder(self.cfg, connect)
        rec.step()
        rec.step()
        db = connect(self.path)
        m = eez.model(db, self.cfg, rec.state)
        db.close()
        self.assertEqual((m["devnet"]["configured"], m["devnet"]["up"], m["service"]["configured"], m["run"]["label"]), (False, None, False, "2026-12-08"))
        self.assertEqual(([b["l1_block"] for b in m["batches"]], m["run"]["two_of_two"]), ([33, 32], 2))  # keep=2: the oldest row aged out
        self.assertEqual((m["totals"]["request_ms"], m["totals"]["zisk_ms"]["p50"]), ({"p50": 31000, "p90": 32000, "n": 2}, 18001))

    def write(self, name, rows):
        path = os.path.join(self.td.name, name)
        with open(path, "w") as f:
            f.write("".join(json.dumps(r) + "\n" for r in rows))
        return path

    def test_runs_and_shapes_cover_every_history_file(self):
        two = dict(status="accepted", proofs=2, threshold=2, calldata_bytes=73_124)
        a = self.write("a.jsonl", [dict(two, run="r1", l1_tx="0xA1", l1_block=19, at=1_000, shape="timeless blob", first=1, last=48, request_ms=21_000,
                                        gas_used=3_776_000, l1_slot_s=48, l2_block_s=2, zisk={"ms": 15_000, "proof_bytes": 6752}),
                                   dict(run="r1", l1_tx="0xA0", l1_block=9, at=900, status="accepted", proofs=1, shape="timeless blob", l1_slot_s=48)])
        b = self.write("b.jsonl", [dict(two, run="r2", l1_tx="0xB1", l1_block=21, at=5_000, shape="live inbound", request_ms=23_000, gas_used=3_871_000,
                                        entries=3, out_groups=0, in_deliveries=2, l1_slot_s=120, l2_block_s=4),
                                   dict(two, run="r2", l1_tx="0xB2", l1_block=26, at=5_600, shape="live mixed", request_ms=24_000, gas_used=3_930_000),
                                   dict(run="r2", at=5_700, status="proved", p="0xP9", first=301, last=360, request_ms=29_000)])
        self.cfg["eez"] = {"history": [a, b], "threshold": 2}
        rec = eez.Recorder(self.cfg, connect)
        rec.step()
        db = connect(self.path)
        m = eez.model(db, self.cfg, rec.state, limit=3)
        db.close()
        self.assertEqual([(b["run"], b["shape"], b["status"]) for b in m["batches"]],
                         [("r2", None, "proved"), ("r2", "live mixed", "accepted"), ("r2", "live inbound", "accepted")])  # newest first, limited
        self.assertEqual((m["all"]["batches"], m["all"]["two_of_two"], m["all"]["proved"], m["all"]["runs"], m["run"]["label"]), (5, 3, 1, 2, "r2"))
        self.assertEqual([(r["label"], r["batches"], r["two_of_two"], r.get("l1_slot_s"), r.get("l2_block_s")) for r in m["runs"]],
                         [("r2", 3, 2, 120, 4), ("r1", 2, 1, 48, 2)])
        self.assertEqual([(s["shape"], s["two_of_two"], s["runs"], s["request_ms"]["p50"], s["l1_slot_s"]) for s in m["shapes"]],
                         [("timeless blob", 1, ["r1"], 21_000, [48]), ("live inbound", 1, ["r2"], 23_000, [120]), ("live mixed", 1, ["r2"], 24_000, [120])])
        self.assertEqual((m["totals"]["request_ms"]["n"], m["batches"][2]["in_deliveries"], m["batches"][2]["entries"]), (3, 2, 3))

    def test_history_joins_the_row_the_tracker_already_holds(self):
        self.chain.add(5, "0xT1", root=H(24))
        self.batch(1, 24)
        self.batch(25, 48)  # proved, never posted
        self.rec.step()
        hist = self.write("h.jsonl", [{"run": "2026-12-09 run 4", "l1_tx": "0xT1", "l1_block": 5, "at": 1_800_000_240, "status": "accepted", "shape": "timeless blob"},
                                      {"run": "2026-12-09 run 4", "p": H(25).upper().replace("0X", "0x"), "status": "proved", "first": 25, "last": 48}])
        self.cfg["eez"]["history"] = [hist]
        rec = eez.Recorder(self.cfg, connect)
        rec.step()
        rec.step()
        m = self.model()
        self.assertEqual(sorted(((b["run"], b["shape"], b["first"], b["status"], b["zisk"]["ms"]) for b in m["batches"]), key=lambda x: x[2]),
                         [("2026-12-09 run 4", "timeless blob", 1, "accepted", 18000), ("2026-12-09 run 4", None, 25, "proved", 18000)])

    def test_an_older_table_gains_the_new_columns(self):
        path = os.path.join(self.td.name, "old.sqlite")
        db = connect(path)
        db.execute("CREATE TABLE eez_batch(key TEXT PRIMARY KEY, run TEXT, at REAL, first_block INTEGER, last_block INTEGER, txs INTEGER, terminal_hash TEXT, "
                   "p TEXT, input_bytes INTEGER, emu_steps INTEGER, request_ms INTEGER, zisk TEXT, airbender TEXT, l1_tx TEXT, l1_block INTEGER, status TEXT, "
                   "proofs INTEGER, threshold INTEGER, proof_systems TEXT, gas_used INTEGER, calldata_bytes INTEGER, source TEXT)")
        db.execute("INSERT INTO eez_batch(key, run, at, status) VALUES('k', 'r', 1, 'accepted')")
        db.commit()
        db.close()
        eez.Recorder({"db": path}, connect)
        db = connect(path)
        m = eez.model(db, {"db": path}, {})
        db.close()
        self.assertEqual((m["batches"][0]["shape"], m["batches"][0]["run"]), (None, "r"))

    def test_not_configured(self):
        cfg = {"db": self.path}
        rec = eez.Recorder(cfg, connect)
        rec.step()
        db = connect(self.path)
        m = eez.model(db, cfg, rec.state)
        db.close()
        self.assertEqual((m["configured"], m["batches"], m["run"]["batches"], m["totals"]["gas"]["p50"]), (False, [], 0, None))


class RangesShape(Base):
    def rows(self):
        leg = lambda ms: {"ms": ms, "queue_ms": 9000, "prove_ms": 7000, "wrap_ms": 3000, "proof_bytes": 6752, "gpu": 0,  # noqa: E731
                          "stages": {"queue": 9000, "prove": 7000, "wrap": 3000, "base": 2000, "recursion": 1000, "compression": 1500, "l1Wrap": 12000}}
        two = dict(status="accepted", proofs=2, threshold=2, zisk=leg(18000), airbender=leg(29000))
        old = self.write_hist("old.jsonl", [dict(two, run="r1", l1_tx="0xa1", at=1_000, first=1, last=24, request_ms=20_000, gas_used=3_700_000)])
        new = self.write_hist("new.jsonl", [
            dict(two, run="r2", l1_tx="0xb1", l1_block=11, at=5_000, first=1, last=30, request_ms=29_312, gas_used=3_800_000, shape="live inbound"),
            dict(two, run="r2", l1_tx="0xb2", l1_block=12, at=5_100, first=31, last=60, request_ms=31_000, gas_used=3_900_000),
            dict(run="r2", l1_tx="0xb3", l1_block=13, at=5_200, status="accepted", proofs=1),
            dict(run="r2", l1_tx="0xb4", l1_block=14, at=5_300, status="reverted", proofs=1, threshold=2, gas_used=57_511),
            dict(run="r2", at=5_400, status="proved", p="0xp9", first=61, last=90, request_ms=33_000, zisk=leg(19000), airbender=leg(30000)),
            dict(run="r2", at=5_500, status="proved", p="0xp10", first=91, last=120, request_ms=34_000, zisk=leg(19000))])
        self.cfg["eez"] = {"history": [old, new], "threshold": 2, "label": "local devnet, L1 chain 7331", "l1_chain_id": 7331}
        eez.Recorder(self.cfg, connect).step()

    def write_hist(self, name, rows):
        path = os.path.join(self.td.name, name)
        with open(path, "w") as f:
            f.write("".join(json.dumps(r) + "\n" for r in rows))
        return path

    def model(self, run=None):
        db = connect(self.path)
        try:
            return eez.model(db, self.cfg, {}, now=1_800_010_000, window=run)
        finally:
            db.close()

    def test_states_use_the_proofs_words(self):
        self.rows()
        m = self.model()
        by = {i["eez"]["l1_tx"] or i["eez"]["p"]: i for i in m["items"]}
        self.assertEqual([i["eez"]["l1_tx"] or i["eez"]["p"] for i in m["items"]], ["0xp10", "0xp9", "0xb4", "0xb3", "0xb2", "0xb1"])
        s = by["0xb1"]
        self.assertEqual((s["state"], s["first"], s["last"], s["blocks"], s["last_ts"], s["proved_s"], s["settle_s"]), ("settled", 1, 30, 30, None, 29.3, None))
        self.assertEqual({k: s["settlement"][k] for k in ("chain", "chain_id", "tx", "url", "legs", "threshold", "status", "gas", "at", "state")},
                         {"chain": "local devnet, L1 chain 7331", "chain_id": 7331, "tx": "0xb1", "url": None, "legs": 2, "threshold": 2,
                          "status": "confirmed", "gas": 3_800_000, "at": 5_000, "state": "proved"})
        self.assertEqual((s["zisk"], s["eez"]["zisk"]["wrap_ms"], s["eez"]["shape"], s["eez"]["l1_block"]),
                         ({"state": "proved", "ms": 18000, "ready_ms": None}, 3000, "live inbound", 11))
        o = by["0xb3"]
        self.assertEqual((o["state"], o["settlement"]["legs"], o["settlement"]["threshold"], o["eez"]["signer_only"], o["first"], o["zisk"]),
                         ("settled", 1, 1, True, None, None))
        r = by["0xb4"]
        self.assertEqual((r["state"], r["settlement"]["status"], r["settlement"]["legs"], r["settlement"]["threshold"]), ("reverted", "reverted", 1, 2))
        self.assertEqual((by["0xp9"]["state"], by["0xp9"]["settlement"], by["0xp10"]["airbender"]), ("not posted", None, None))

    def test_figures_window_and_totals(self):
        self.rows()
        m = self.model()
        self.assertEqual((m["head"], m["proved_through"], m["settled_through"]), (120, 90, 60))
        self.assertEqual(m["window"], {"selected": "r2", "choices": ["r2", "r1", "all"]})
        self.assertEqual((m["last_settlement"]["tx"], m["last_settlement"]["legs"], m["last_settlement"]["first"]), ("0xb3", 1, None))
        self.assertEqual((m["source_label"], m["live"]), ("local devnet, L1 chain 7331", False))
        s = m["series"]
        t = s["totals"]
        self.assertEqual((s["window"], s["bucket_s"], s["since"], len(s["points"])), ("r2", None, 5_000, 2))
        self.assertEqual(s["points"][0], [1, 30, None, 18000, 29000, 29.3, None, 2, 2, 3_800_000, 10000, 16500, None, None, None])
        self.assertEqual((t["ranges"], t["two"], t["failed"], t["confirming"], t["gas_p50"], t["blocks"], t["settled_blocks"]),
                         (6, 2, 1, 0, 3_800_000, 120, 60))
        self.assertEqual((t["latency"]["proved"]["p50"], t["latency"]["settled"]["n"], t["gpu"]["zisk"]["range_s"], t["blocks_per_range"]), (29.3, 0, 10.0, 30))
        self.assertEqual(s["coverage"][:2], [[5_000, 30, 30], [5_100, 30, 30]])
        a = self.model("all")
        self.assertEqual((a["window"]["selected"], a["series"]["totals"]["ranges"], a["series"]["totals"]["two"], len(a["items"])), ("all", 7, 3, 7))
        self.assertEqual(self.model("r1")["series"]["totals"]["two"], 1)
        with self.assertRaises(ValueError):
            self.model("nope")

    def test_display_run_shows_only_that_run_without_replaced_rows_or_devnet_notes(self):
        self.rows()
        self.cfg["eez"].update(notes=["earlier phase"], status_rows=[{"shape": "timeless"}])
        db = connect(self.path)
        db.execute("""INSERT INTO eez_batch(key,run,source,at,first_block,last_block,status,proofs,threshold)
                      VALUES('sup','r2','history',5050,31,58,'proved',2,2)""")  # replaced by the accepted 31-60
        db.commit()
        db.close()
        self.cfg["display"] = {"eez_run": "r2"}
        m, picked = self.model(), self.model("r1")
        self.assertEqual([i["eez"]["l1_tx"] or i["eez"]["p"] for i in m["items"]], ["0xp10", "0xp9", "0xb4", "0xb3", "0xb2", "0xb1"])
        self.assertEqual((m["window"], m["display"], m["notes"], "status_rows" in m, [r["label"] for r in m["runs"]], m["all"]["runs"]),
                         ({"selected": "r2", "choices": ["r2", "all"]}, {"run": "r2"}, [], False, ["r2"], 1))
        self.assertEqual(picked["window"]["selected"], "r2")  # a stored devnet choice cannot bring old runs back
        self.assertEqual((m["series"]["totals"]["ranges"], m["series"]["totals"]["two"]), (6, 2))
        del self.cfg["display"]
        self.assertEqual((len(self.model("all")["items"]), self.model()["notes"]), (8, ["earlier phase"]))

    def test_batch_numbers_count_accepted_posts_per_run_in_l1_order_and_survive_the_display_start(self):
        self.rows()
        seq = lambda m: {(b["l1_tx"] or b["p"]): b["seq"] for b in m["batches"]}  # noqa: E731
        want = {"0xa1": 1, "0xb1": 1, "0xb2": 2, "0xb3": 3, "0xb4": None, "0xp9": None, "0xp10": None}
        self.assertEqual(seq(self.model()), want)
        self.assertEqual([i["eez"]["seq"] for i in self.model("r2")["items"]], [None, None, None, 3, 2, 1])
        db = connect(self.path)
        db.execute("""INSERT INTO eez_batch(key,run,source,at,first_block,last_block,status,proofs,threshold)
                      VALUES('sup','r2','history',4050,1,28,'proved',2,2)""")  # replaced, then hidden
        db.commit()
        try:
            cut = eez.model(db, self.cfg, {}, now=1_800_010_000, limit=4)
        finally:
            db.close()
        self.assertEqual(seq(cut)["0xb3"], 3)
        self.cfg["display"] = {"eez_run": "r2"}
        m = self.model()
        self.assertEqual(seq(m), {k: v for k, v in want.items() if k != "0xa1"})
        self.assertEqual([i["eez"]["seq"] for i in m["items"]], [None, None, None, 3, 2, 1])

    def test_gnosis_pending_shows_no_rollup_rows_and_only_the_sepolia_facts(self):
        self.rows()
        self.cfg["display"] = {"eez": "off", "eez_run": "r2"}
        m = self.model()
        self.assertEqual((m["batches"], m["items"], m["head"], m["settled_through"], m["notes"]), ([], [], None, None, []))
        self.assertEqual((m["display"], m["service"]["rollup_id"]), ({"run": None, "pending": True}, None))
        self.assertTrue(all(s.get("program_key") is None for s in m["proof_systems"]))
        self.assertEqual(m["series"]["totals"]["ranges"], 0)

    def test_existing_keys_are_unchanged_and_the_json_output_gives_the_same_view(self):
        self.rows()
        m = self.model()
        added = {"items", "series", "head", "proved_through", "settled_through", "last_settlement", "window", "source_label", "live"}
        base = {k: v for k, v in m.items() if k not in added}
        again = eez.ranges_view(json.loads(json.dumps(base)), "r2")
        self.assertEqual({k: again[k] for k in base}, json.loads(json.dumps(base)))
        self.assertEqual(json.loads(json.dumps({k: m[k] for k in added})), {k: again[k] for k in added})
        self.assertEqual((base["run"]["two_of_two"], base["all"]["batches"], len(base["batches"])), (2, 7, 7))

    def sepolia(self, with_settled=True):
        self.rows()
        self.cfg["eez"].update(label="Sepolia", l1_chain_id=11155111, explorer_tx="https://sepolia.etherscan.io/tx/<hash>")
        db = connect(self.path)
        rec = eez.Recorder(self.cfg, connect)
        rec.upsert(db, "tx:0xc1", run="cur", at=1_800_000_000, first_block=1, last_block=10, l1_tx="0xc1", status="accepted" if with_settled else "proved",
                   proofs=2, threshold=2, source="l1")
        db.commit()
        db.close()

    def test_history_rows_keep_the_chain_they_ran_on(self):
        self.sepolia()
        m = self.model("all")
        by = {i["eez"]["key"]: i for i in m["items"]}
        h = next(i for k, i in by.items() if k.startswith("h:") and i["settlement"])
        self.assertEqual((h["settlement"]["chain"], h["settlement"]["chain_id"], h["settlement"]["url"]), ("local devnet, L1 chain 7331", 7331, None))
        c = by["tx:0xc1"]["settlement"]
        self.assertEqual((c["chain"], c["chain_id"], c["url"]), ("Sepolia", 11155111, "https://sepolia.etherscan.io/tx/0xc1"))
        self.assertEqual(m["source_label"], "Sepolia")
        self.cfg["eez"]["history_chain"] = {"label": "old net", "l1_chain_id": 9}
        self.assertEqual(self.model("r2")["items"][-1]["settlement"]["chain"], "old net")

    def test_live_and_window_public(self):
        self.rows()
        self.assertEqual((self.model()["live"], self.model()["window_public"]), (False, False))
        self.sepolia()
        self.assertEqual((self.model("r2")["live"], self.model("r2")["window_public"], self.model("cur")["window_public"]), (True, False, True))
        self.assertTrue(self.model("all")["window_public"])

    def test_not_live_without_a_public_settlement(self):
        self.sepolia(with_settled=False)
        m = self.model("cur")
        self.assertEqual((m["live"], m["window_public"]), (False, True))

    def test_runs_fields(self):
        self.sepolia()
        runs = {r["label"]: r for r in self.model()["runs"]}
        self.assertEqual({k: runs["r2"][k] for k in ("chain", "chain_id", "public", "current", "title")},
                         {"chain": "local devnet, L1 chain 7331", "chain_id": 7331, "public": False, "current": False, "title": "r2"})
        self.assertEqual({k: runs["cur"][k] for k in ("chain", "chain_id", "public", "current", "title")},
                         {"chain": "Sepolia", "chain_id": 11155111, "public": True, "current": True, "title": "Sepolia, from 2027-01-15"})

    def test_older_tracker_output_classifies_by_key_prefix(self):
        self.sepolia()
        m = json.loads(json.dumps(self.model("all")))
        for b in m["batches"]:
            del b["source"]
        for r in m["runs"]:
            del r["history"]
        del m["devnet"]["history_chain"]
        again = eez.ranges_view(m, "all")
        by = {i["eez"]["key"]: i for i in again["items"]}
        self.assertEqual(by["tx:0xc1"]["settlement"]["chain_id"], 11155111)
        self.assertEqual({i["settlement"]["chain_id"] for k, i in by.items() if k.startswith("h:") and i["settlement"]}, {7331})
        self.assertEqual({r["label"]: r["current"] for r in again["runs"]}, {"cur": True, "r2": False, "r1": False})
        self.assertTrue(again["live"])


if __name__ == "__main__":
    unittest.main()
