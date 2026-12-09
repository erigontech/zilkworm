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

    def test_registered_set_excludes_configured_systems_the_run_did_not_register(self):
        self.cfg["eez"]["proof_systems"].append({"name": "airbender", "address": "0x" + "ef" * 20, "verify_gas": 1})
        self.emit(event="start", listen="127.0.0.1:1", producer="zisk-airbender", rollupId=1, l1ChainId=7331, registry=REG,
                  proofSystems=[{"name": "zisk", "address": ZPS, "programKey": H(61)}, {"name": "airbender", "address": APS, "programKey": H(46)}])
        self.batch(1, 24)
        self.rec.step()
        self.assertEqual([s["name"] for s in self.model()["proof_systems"]], ["ZisK", "Airbender"])
        self.assertNotIn("0x" + "ef" * 20, [s["address"] for s in self.model()["proof_systems"]])

    def test_timing_and_status_rows_default_and_come_from_config(self):
        m = self.model()
        self.assertEqual((m["timing"]["slot_s"], m["timing"]["public_slot_s"], m["timing"]["both_proofs_s"]), (60, 12, [29, 40]))
        self.assertEqual([(r["shape"], r["accepted"]) for r in m["status_rows"]],
                         [("Timeless blob batches", 30), ("Live outbound", 5), ("Live inbound", 0), ("Live mixed", 0)])
        self.cfg["eez"].update(slot_s=48, status_rows=[{"shape": "x", "accepted": 1}])
        m = self.model()
        self.assertEqual((m["timing"]["slot_s"], m["status_rows"]), (48, [{"shape": "x", "accepted": 1}]))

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
        self.assertEqual(([b["l1_tx"] for b in m["batches"]], m["run"]["label"]), (["0xn1"], "0xg2"))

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

    def test_not_configured(self):
        cfg = {"db": self.path}
        rec = eez.Recorder(cfg, connect)
        rec.step()
        db = connect(self.path)
        m = eez.model(db, cfg, rec.state)
        db.close()
        self.assertEqual((m["configured"], m["batches"], m["run"]["batches"], m["totals"]["gas"]["p50"]), (False, [], 0, None))


if __name__ == "__main__":
    unittest.main()
