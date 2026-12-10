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
        self.assertEqual((v["state"], v["Blocks"][0], v["ZisK"], v["Airbender"]), ("collecting", "now", ("todo", ["todo", "todo", "todo"]), ("wait", ["wait", "todo", "todo", "todo"])))
        v = self.play(ev, self.at(ev, "block", "running"))
        self.assertEqual((v["state"], v["Blocks"][0], v["ZisK"]), ("proving", "done", ("now", ["now", "todo", "todo"])))
        v = self.play(ev, self.at(ev, "airbender", "running"))
        self.assertEqual(v["Airbender"], ("now", ["done", "now"]))  # batch 1 done; batch 2, join, wrap running
        v = self.play(ev, self.at(ev, "block", "done"))
        self.assertEqual(v["ZisK"], ("now", ["done", "todo", "todo"]))
        v = self.play(ev, self.at(ev, "fold", "running"))
        self.assertEqual(v["ZisK"], ("now", ["done", "now", "todo"]))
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

    def test_two_5_block_zisk_proofs(self):
        ev = load("inflight_5.jsonl")
        v = self.play(ev, self.at(ev, "block", "proven"))
        self.assertEqual(v["ZisK"], ("now", ["now", "todo", "todo"]))
        it = self.item(ev)
        self.assertEqual(it["steps"][1]["subs"][0]["name"], "block proofs 1 of 10")
        self.play(ev, self.at(ev, "block", "proven", 4))
        self.assertEqual(self.item(ev)["steps"][1]["subs"][0]["name"], "block proofs 5 of 10")
        v = self.play(ev, self.at(ev, "block", "done"))
        self.assertEqual(v["ZisK"], ("now", ["done", "todo", "todo"]))
        self.assertEqual(self.item(ev)["steps"][1]["subs"][0]["name"], "5-block proofs")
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


if __name__ == "__main__":
    unittest.main()
