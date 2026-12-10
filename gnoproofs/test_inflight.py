#!/usr/bin/env python3
"""In-flight stages replayed from recorded range prover events: python3 -m unittest test_inflight."""
import json, os, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import inflight  # noqa: E402


def load(name):
    with open(os.path.join(HERE, "testdata", name)) as f:
        return [json.loads(ln) for ln in f if ln.strip()]


class Replay(unittest.TestCase):
    """Writes the events one by one into a live dir and reads the view after each, as the tracker does."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.dir = self.td.name
        open(os.path.join(self.dir, "events.jsonl"), "w").close()
        self.r = inflight.Ranges(self.dir)
        self.tip, self.done = None, 0

    def play(self, events, upto):
        """Events [0, upto]; returns the view of the range just after the last one."""
        f, t = events[0]["from"], events[0]["to"]
        with open(os.path.join(self.dir, "events.jsonl"), "a") as fh:
            for e in events[self.done:upto + 1]:
                fh.write(json.dumps(e) + "\n")
                if e.get("tipBlock"):
                    self.tip = min(t, max(self.tip or 0, e["tipBlock"]))
        self.done = upto + 1
        now = inflight.ts(events[upto]["ts"]) + 0.5
        with open(os.path.join(self.dir, "status.json"), "w") as fh:
            json.dump({"chainTip": self.tip, "settledTerminal": f - 1, "nextFrom": t + 1, "updatedAt": events[upto]["ts"]}, fh)
        v = self.r.view(now)
        it = next((i for i in v["items"] if i["first"] == f), None)
        if it is None:
            return None
        return {s["name"]: (s["state"], [x["state"] for x in s.get("subs") or []]) for s in it["steps"]} | {"state": it["state"]}

    def at(self, events, stage, status, nth=0):
        return [i for i, e in enumerate(events) if (e["stage"], e["status"]) == (stage, status)][nth]

    def test_one_10_block_zisk_proof(self):
        ev = load("inflight_10.jsonl")
        v = self.play(ev, self.at(ev, "range", "open"))
        self.assertEqual((v["state"], v["Blocks"][0], v["ZisK"], v["Airbender"]), ("collecting", "now", ("todo", ["todo", "todo"]), ("wait", ["wait", "todo", "todo", "todo"])))
        v = self.play(ev, self.at(ev, "block", "running"))
        self.assertEqual((v["state"], v["Blocks"][0], v["ZisK"]), ("proving", "done", ("now", ["now", "todo"])))
        self.assertEqual([x["name"] for x in self.item(ev)["steps"][1]["subs"]], ["10-block proof", "wrap"])  # one proof, no fold
        v = self.play(ev, self.at(ev, "airbender", "running"))
        self.assertEqual(v["Airbender"], ("now", ["done", "now"]))  # batch 1 done; batch 2, join, wrap running
        v = self.play(ev, self.at(ev, "block", "done"))
        self.assertEqual(v["ZisK"], ("now", ["done", "now"]))  # the wrap follows the proof
        i = self.at(ev, "fold", "running")
        v = self.play(ev, i)
        self.assertEqual(v["ZisK"], ("now", ["done", "now"]))
        self.assertEqual(self.r.view(inflight.ts(ev[i]["ts"]) + 0.5)["panels"]["zisk"]["stage"], "wrapping")  # the fold window is the wrap
        v = self.play(ev, self.at(ev, "airbender", "done"))
        self.assertEqual(v["Airbender"], ("done", ["done", "done", "done", "done"]))
        self.assertEqual(v["Posted"][0], "todo")
        v = self.play(ev, self.at(ev, "settle", "queued"))
        self.assertEqual((v["ZisK"][0], v["Posted"][0], v["Settled 2 of 2"][0]), ("done", "now", "todo"))
        v = self.play(ev, self.at(ev, "settle", "running"))
        self.assertEqual((v["state"], v["Posted"][0]), ("settling", "now"))
        with open(os.path.join(self.dir, "settle_journal.json"), "w") as fh:
            json.dump({"txs": [{"hash": "0x" + "ab" * 32}]}, fh)
        os.utime(os.path.join(self.dir, "settle_journal.json"), (inflight.ts(ev[-1]["ts"]) - 10,) * 2)
        self.r.journal = (None, None)
        v = self.play(ev, self.at(ev, "settle", "running"))
        self.assertEqual((v["Posted"][0], v["Settled 2 of 2"][0]), ("done", "now"))  # posted, confirming
        v = self.play(ev, self.at(ev, "settle", "done"))
        self.assertEqual((v["state"], v["Settled 2 of 2"][0]), ("settled", "done"))
        later = self.r.view(inflight.ts(ev[-1]["ts"]) + inflight.LINGER_S + 1)
        self.assertEqual([i for i in later["items"] if i["first"] == ev[0]["from"]], [])

    def test_eez_source_settles_on_registry_acceptance(self):
        ev = load("inflight_10.jsonl")
        f, t, end = ev[0]["from"], ev[0]["to"], inflight.ts(ev[-1]["ts"])
        acc = {}
        self.r.accepted = lambda: acc
        v = self.play(ev, self.at(ev, "settle", "done"))
        self.assertEqual((v["state"], v["Settled 2 of 2"][0]), ("settling", "now"))  # standalone done, registry not yet
        self.assertEqual(len([i for i in self.r.view(end + inflight.LINGER_S + 1)["items"] if i["first"] == f]), 1)
        acc[(f, t)] = {"tx": "0xreg", "url": "https://e/tx/0xreg", "block": 9, "at": end + 30}
        it = next(i for i in self.r.view(end + 31)["items"] if i["first"] == f)
        self.assertEqual((it["state"], it["steps"][-1]["state"], it["steps"][-1]["tx"], it["settlement"]["tx"], it["settlement"]["via"]),
                         ("settled", "done", "0xreg", "0xreg", "eez"))
        self.assertEqual([i for i in self.r.view(end + 30 + inflight.LINGER_S + 1)["items"] if i["first"] == f], [])

    def test_eez_source_settled_panel_waits_for_the_registry(self):
        ev = load("inflight_10.jsonl")
        f, t, end = ev[0]["from"], ev[0]["to"], inflight.ts(ev[-1]["ts"])
        acc = {(f - 10, f - 1): {"tx": "0xold", "url": "https://e/tx/0xold", "block": 8, "at": end - 60}}
        self.r.accepted = lambda: acc
        self.play(ev, self.at(ev, "settle", "done"))
        p = self.r.view(end + 1)["panels"]["settle"]
        self.assertEqual((p["state"], p["first"], p["tx"], p["note"]), ("confirming", f, None, "in the EEZ registry"))  # no standalone tx here
        self.assertEqual((p["prev"]["first"], p["prev"]["tx"], p["prev"]["via"]), (f - 10, "0xold", "eez"))
        acc[(f, t)] = {"tx": "0xreg", "url": "https://e/tx/0xreg", "block": 9, "at": end + 30}
        p = self.r.view(end + 31)["panels"]["settle"]
        self.assertEqual((p["state"], p["prev"]["first"], p["prev"]["tx"], p["prev"]["block"]), ("idle", f, "0xreg", 9))

    def test_two_5_block_zisk_proofs(self):
        ev = load("inflight_5.jsonl")
        v = self.play(ev, self.at(ev, "block", "proven"))
        self.assertEqual(v["ZisK"], ("now", ["now", "todo", "todo"]))
        it = self.item(ev)
        self.assertEqual(it["steps"][1]["subs"][0]["name"], "block proofs 1 of 10")
        self.play(ev, self.at(ev, "block", "proven", 4))
        self.assertEqual(self.item(ev)["steps"][1]["subs"][0]["name"], "block proofs 5 of 10")
        i = self.at(ev, "block", "done")
        v = self.play(ev, i)
        self.assertEqual(v["ZisK"], ("now", ["done", "todo", "todo"]))
        self.assertEqual([x["name"] for x in self.item(ev)["steps"][1]["subs"]], ["5-block proofs", "fold", "wrap"])
        self.assertEqual(self.r.view(inflight.ts(ev[i]["ts"]) + 0.5)["panels"]["zisk"]["stage"], "folding")  # two proofs: a real fold
        v = self.play(ev, self.at(ev, "settle", "waiting"))
        self.assertEqual((v["ZisK"][0], v["Airbender"][0], v["Posted"][0]), ("done", "now", "now"))
        self.assertEqual(self.item(ev)["steps"][3]["note"], "waiting for the Airbender proof")
        v = self.play(ev, self.at(ev, "settle", "done"))
        self.assertEqual(v["state"], "settled")

    def item(self, ev):
        return next(i for i in self.r.view(inflight.ts(ev[self.done - 1]["ts"]) + 0.5)["items"] if i["first"] == ev[0]["from"])

    def test_no_step_is_done_before_its_event_and_running_steps_carry_their_start(self):
        for name in ("inflight_10.jsonl", "inflight_5.jsonl"):
            self.setUp()
            ev = load(name)
            for i, e in enumerate(ev):
                self.play(ev, i)
                for st in self.item(ev)["steps"]:
                    for x in [st] + (st.get("subs") or []):
                        if x["state"] == "now" and x is not st:
                            self.assertIsNotNone(x["start"], (name, i, x))
                        if x["state"] == "done" and x.get("end") is not None:
                            self.assertLessEqual(x["end"], inflight.ts(e["ts"]) + 1e-3, (name, i, x))
                names = [s["name"] for s in self.item(ev)["steps"]]
                self.assertEqual(names, ["Blocks", "ZisK", "Airbender", "Posted", "Settled 2 of 2"])


class Tailing(unittest.TestCase):
    def test_tail_starts_near_the_end_and_follows_appends_and_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "e.jsonl")
            with open(p, "w") as f:
                f.write("".join(json.dumps({"n": i}) + "\n" for i in range(1000)))
            t = inflight.Tail(p, back=200)
            got = t.read()
            self.assertEqual(got[-1], {"n": 999})
            self.assertLess(len(got), 30)
            with open(p, "a") as f:
                f.write('{"n": 1000}\n{"n": 10')
            self.assertEqual(t.read(), [{"n": 1000}])
            with open(p, "a") as f:
                f.write('01}\n')
            self.assertEqual(t.read(), [{"n": 1001}])
            os.replace(p, p + ".old")
            with open(p, "w") as f:
                f.write('{"n": 0}\n')
            self.assertEqual(t.read(), [{"n": 0}])


class PanelReplay:
    """Three ranges in file order, status.json as the range prover writes it."""

    def __init__(self, tc, name):
        self.ev = load(name)
        self.td = tempfile.TemporaryDirectory()
        tc.addCleanup(self.td.cleanup)
        self.dir = self.td.name
        open(os.path.join(self.dir, "events.jsonl"), "w").close()
        self.r = inflight.Ranges(self.dir)
        f0 = min(e["from"] for e in self.ev if "from" in e)
        self.tip, self.nxt, self.term, self.done = None, f0, f0 - 1, 0

    def at(self, rng, stage, status):
        return next(i for i, e in enumerate(self.ev) if (e.get("range", "").endswith(rng), e["stage"], e["status"]) == (True, stage, status))

    def play(self, upto):
        with open(os.path.join(self.dir, "events.jsonl"), "a") as fh:
            for e in self.ev[self.done:upto + 1]:
                fh.write(json.dumps(e) + "\n")
                self.tip = max(self.tip or 0, e.get("tipBlock") or 0) or None
                if (e["stage"], e["status"]) == ("range", "open"):
                    self.nxt = max(self.nxt, e["to"] + 1)  # noqa
                if (e["stage"], e["status"]) == ("settle", "done"):
                    self.term = max(self.term, e["to"])
        self.done = upto + 1
        with open(os.path.join(self.dir, "status.json"), "w") as fh:
            json.dump({"chainTip": self.tip, "settledTerminal": self.term, "nextFrom": self.nxt, "updatedAt": self.ev[upto]["ts"],
                       "chainBlockTimeS": 5}, fh)
        return self.r.view(inflight.ts(self.ev[upto]["ts"]) + 0.5)["panels"]


def lane(p):
    return (p["state"], p.get("first"), p.get("stage"))


class Panels(unittest.TestCase):
    """Blocks, the two provers and settlement, each on its own clock."""

    def test_a_range_settling_stays_in_the_lanes_when_the_terminal_moves_first(self):
        R = PanelReplay(self, "inflight_overlap.jsonl")
        A = 49720641
        R.play(R.at("20650", "wrap", "done") - 1)
        R.term = A + 9  # status.json can pass the range before its settle event
        p = R.play(R.at("20650", "settle", "queued"))
        self.assertEqual((p["zisk"]["state"], p["zisk"]["prev"]["first"]), ("idle", A))
        self.assertNotEqual(p["settle"]["state"], "idle")

    def test_three_panels_follow_their_own_events_through_the_overlap(self):
        R = PanelReplay(self, "inflight_overlap.jsonl")
        A, B, C = 49720641, 49720651, 49720661
        for i in range(len(R.ev)):
            p = R.play(i)
            self.assertEqual(sorted(p), ["airbender", "blocks", "settle", "zisk"], i)
            for k in ("zisk", "airbender"):
                self.assertIn(p[k]["state"], ("running", "idle"), (i, k))
        R = PanelReplay(self, "inflight_overlap.jsonl")
        p = R.play(R.at("20650", "block", "running"))
        self.assertEqual((p["blocks"]["first"], p["blocks"]["have"]), (A, 9))
        self.assertEqual((lane(p["zisk"]), lane(p["airbender"])), (("running", A, "proving"), ("running", A, "batch 1")))
        self.assertEqual((p["zisk"]["last"], p["airbender"]["last"], p["airbender"]["range"]), (A + 9, A + 4, [A, A + 9]))  # batch 1 is its own five blocks
        self.assertEqual((p["settle"]["state"], p["settle"]["prev"]), ("idle", None))
        p = R.play(R.at("20650", "airbender", "running"))
        self.assertEqual((lane(p["airbender"]), p["airbender"]["last"], p["airbender"]["note"]), (("running", A + 5, "batch 2"), A + 9, "join, wrap next"))
        p = R.play(R.at("20650", "fold", "running"))  # blocks of the next range arrive while this one folds
        self.assertEqual((p["blocks"]["first"], p["blocks"]["have"], p["blocks"]["tip"]), (B, 5, 49720655))
        self.assertEqual(lane(p["zisk"]), ("running", A, "wrapping"))  # one 10-block proof: no fold
        self.assertEqual((lane(p["airbender"]), p["airbender"]["last"], p["airbender"]["prev"]["first"]), (("running", B, "batch 1"), B + 4, A))
        p = R.play(R.at("20650", "settle", "running"))
        self.assertEqual((p["settle"]["state"], p["settle"]["first"], p["settle"]["tx"]), ("sending", A, None))
        self.assertEqual((p["zisk"]["state"], p["zisk"]["prev"]["first"]), ("idle", A))
        p = R.play(R.at("20650", "settle", "done"))
        self.assertEqual((p["settle"]["state"], p["settle"]["prev"]["first"], p["settle"]["prev"]["legs"], p["settle"]["prev"]["threshold"]), ("idle", A, 2, 2))
        self.assertTrue(p["settle"]["prev"]["tx"].startswith("0x"))
        p = R.play(R.at("20670", "block", "running"))  # C proving, B posting, the range after C collecting
        self.assertEqual((p["blocks"]["first"], p["blocks"]["have"], p["blocks"]["tip"]), (C + 10, 0, 49720670))
        self.assertEqual((lane(p["zisk"]), lane(p["airbender"]), p["airbender"]["last"]), (("running", C, "proving"), ("running", C, "batch 1"), C + 4))
        self.assertEqual((p["settle"]["state"], p["settle"]["first"], p["settle"]["prev"]["first"]), ("sending", B, A))
        with open(os.path.join(R.dir, "settle_journal.json"), "w") as fh:
            json.dump({"txs": [{"hash": "0x" + "cd" * 32}]}, fh)
        R.r.journal = (None, None)
        p = R.play(R.at("20670", "block", "running"))
        self.assertEqual((p["settle"]["state"], p["settle"]["tx"]), ("confirming", "0x" + "cd" * 32))  # the tx as soon as it exists
        p = R.play(R.at("20660", "settle", "done"))
        self.assertEqual((p["settle"]["state"], p["settle"]["prev"]["first"]), ("idle", B))
        self.assertEqual(lane(p["zisk"]), ("running", C, "proving"))
        p = R.play(len(R.ev) - 1)
        self.assertEqual((p["zisk"]["state"], p["airbender"]["state"], p["settle"]["prev"]["first"]), ("idle", "idle", C))
        self.assertIsNotNone(p["airbender"]["prev"]["ms"])

    def test_lanes_show_the_blocks_each_proof_covers(self):
        R = PanelReplay(self, "inflight_5.jsonl")
        f = min(e["from"] for e in R.ev if "from" in e)
        seen = set()
        for i, e in enumerate(R.ev):
            z = R.play(i)["zisk"]
            if z["state"] == "running" and z["stage"].startswith("block proofs"):
                seen.add((z["first"], z["last"]))
        self.assertIn((f + 5, f + 9), seen)  # the second 5-block proof, after the first is proven
        R = PanelReplay(self, "inflight_overlap.jsonl")  # an uneven split shows as recorded
        for e in R.ev:
            if e["stage"] == "airbender" and e.get("batch") == "49720641-49720645":
                e["batch"] = "49720641-49720646"
        p = R.play(R.at("20650", "block", "running"))
        self.assertEqual((p["airbender"]["first"], p["airbender"]["last"]), (49720641, 49720646))
        p = R.play(R.at("20650", "airbender", "running"))
        self.assertEqual((p["airbender"]["first"], p["airbender"]["last"]), (49720647, 49720650))

    def test_no_panel_shows_a_stage_before_its_event(self):
        R = PanelReplay(self, "inflight_overlap.jsonl")
        for i, e in enumerate(R.ev):
            p = R.play(i)
            for k in ("zisk", "airbender"):
                if p[k]["state"] == "running":
                    self.assertLessEqual(p[k]["start"], inflight.ts(e["ts"]) + 0.01, (i, k))
            last = p["settle"]["prev"]
            if last:
                self.assertTrue(any(x["stage"] == "settle" and x["status"] == "done" and x["from"] == last["first"] for x in R.ev[:i + 1]), i)


if __name__ == "__main__":
    unittest.main()
