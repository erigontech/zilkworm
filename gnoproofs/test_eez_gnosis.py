#!/usr/bin/env python3
"""Unit tests for the Gnosis feed of the EEZ registry: python3 -m unittest test_eez_gnosis."""
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eez_gnosis as g  # noqa: E402

REG, MGR = "0x" + "5f" * 20, "0x" + "cf" * 20
ZPS, APS = "0x" + "84" * 20, "0x" + "13" * 20
H = lambda n: "0x%064x" % n
FROM = "0x" + "ab" * 20


def connect(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db


def blk(n):
    return (n, H(1000 + n), H(2000 + n))


def root(n):
    return g.root_of(*blk(n))


class Chain:
    def __init__(self, logs, head=50):
        self.logs, self.head, self.calls = logs, head, []

    def rpc(self, url, method, params, timeout=4):
        self.calls.append(method)
        if method == "eth_blockNumber":
            return hex(self.head)
        if method == "eth_call":
            return "0x" + "00" * 12 + "cf" * 20 + (root(109)[2:] if params[1] == "latest" else H(77)[2:])
        if method == "eth_getLogs":
            f = params[0]
            lo, hi = int(f["fromBlock"], 16), int(f["toBlock"], 16)
            assert f["topics"][1] == "0x%064x" % 7 and f["address"] == REG
            return [x for x in self.logs if lo <= int(x["blockNumber"], 16) <= hi]
        if method == "eth_getBlockByNumber":
            return {"timestamp": hex(1_800_000_000 + int(params[0], 16))}
        if method == "eth_getTransactionReceipt":
            return {"gasUsed": hex(210000), "from": FROM.upper().replace("0X", "0x")}
        raise AssertionError(method)


def log(block, idx, sig, new_root, tx):
    data = new_root[2:] + ("%064x" % 5 if sig == g.EXEC_SIG else "")
    return {"blockNumber": hex(block), "logIndex": hex(idx), "transactionHash": tx, "topics": [g.topic(sig), "0x%064x" % 7], "data": "0x" + data}


class Feed(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.path = os.path.join(td.name, "t.sqlite")
        self.cfg = {"db": self.path, "eez_gnosis": {"registry": REG, "rollup_id": 7, "manager": MGR, "l1_rpc": "http://l1", "start_block": 10,
                                                    "max_blocks_per_step": 20, "explorer_tx": "https://x/tx/{tx}",
                                                    "proof_systems": [{"name": "zisk", "address": ZPS}, {"name": "airbender", "address": APS}]}}
        db = connect(self.path)
        db.executescript("""CREATE TABLE block(number INTEGER PRIMARY KEY, hash TEXT, parent_hash TEXT, state_root TEXT, timestamp INTEGER, gas_used INTEGER, tx_count INTEGER, fetched_at REAL);
          CREATE TABLE aggregate(prover_id TEXT, range_from INTEGER, range_to INTEGER, is_mock INTEGER, status TEXT);""")
        for n in (99, 109, 119):
            db.execute("INSERT INTO block(number, hash, state_root) VALUES(?,?,?)", (n, H(1000 + n), H(2000 + n)))
        for f, t in ((100, 109), (110, 119)):
            db.execute("INSERT INTO aggregate VALUES('p', ?, ?, 0, 'done')", (f, t))
        db.commit()
        db.close()
        self.feed = g.Feed(self.cfg, connect)
        self.real, g.rpc = g.rpc, None
        self.addCleanup(setattr, g, "rpc", self.real)

    def run_feed(self, chain):
        g.rpc = chain.rpc
        self.feed.step()
        db = connect(self.path)
        try:
            return g.model(db, self.cfg, self.feed.state)
        finally:
            db.close()

    def test_root_matches_abi_encoding(self):
        n, h, s = blk(5)
        want = g.keccak256(b"\x00" * 31 + b"\x05" + bytes.fromhex(h[2:]) + bytes.fromhex(s[2:]))
        self.assertEqual(g.root_of(n, h, s), "0x" + want.hex())

    def test_batches_map_to_ranges_and_anchor_is_marked(self):
        chain = Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(15, 1, g.EXEC_SIG, root(119), "0xbb")])
        m = self.run_feed(chain)
        self.assertEqual((m["rollup_id"], m["threshold"], m["total"], m["label"]), (7, 2, 2, "Gnosis Chain as an EEZ rollup (GIP-153)"))
        new, old = m["rows"]
        self.assertEqual((old["first"], old["last"], old["blocks"], old["kind"], old["accepted"], old["root_before"], old["root_after"]),
                         (100, 109, 10, "batch", True, H(77), root(109)))
        self.assertEqual((new["first"], new["last"], new["root_before"], new["tx"], new["l1_block"], new["gas_used"], new["from_address"], new["at"]),
                         (110, 119, root(109), "0xbb", 15, 210000, FROM, 1_800_000_015))
        self.assertEqual([s["address"] for s in new["proof_systems"]], [ZPS, APS])
        self.assertTrue(all(s["verified"] for s in new["proof_systems"]))

    def test_accepted_batches_become_settlement_rows_of_their_range(self):
        chain = Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(14, 0, g.ROOT_SIG, root(109), "0xcc"), log(16, 0, g.EXEC_SIG, H(5), "0xdd")])
        g.rpc = chain.rpc
        self.feed.step(now=1_800_000_100)
        db = connect(self.path)
        rows = [dict(r) for r in db.execute("SELECT * FROM eez_gnosis_settlement")]
        db.close()
        self.assertEqual([(r["tx_hash"], r["anchor_number"], r["terminal_number"], r["anchor_hash"], r["terminal_hash"], r["status"],
                           r["proof_system"], r["chain_id"], r["rollup_id"], r["explorer_url"], r["anvil_time"]) for r in rows],
                         [("0xaa", 99, 109, H(1099), H(1109), "confirmed", "2of2", 11155111, 7, "https://x/tx/0xaa", 1_800_000_012)])

    def test_reanchor_row_is_not_proved_and_changes_root_before(self):
        chain = Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(14, 0, g.ROOT_SIG, root(109), "0xcc"), log(16, 0, g.EXEC_SIG, root(119), "0xdd")])
        rows = self.run_feed(chain)["rows"]
        self.assertEqual([r["kind"] for r in rows], ["batch", "anchor", "batch"][::-1])
        a = rows[1]
        self.assertEqual((a["proved"], a["first"], a["anchor_block"], a["proofs"]), (False, 110, 109, 0))

    def test_cursor_steps_and_resumes_without_duplicates(self):
        chain = Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(35, 0, g.EXEC_SIG, root(119), "0xbb")], head=40)
        self.assertEqual(self.run_feed(chain)["total"], 1)  # first step covers 10..29
        self.assertEqual(self.run_feed(chain)["total"], 2)
        self.assertEqual(self.run_feed(chain)["total"], 2)

    def test_no_write_lock_is_held_across_an_rpc_call(self):
        chain = Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(13, 0, g.EXEC_SIG, root(119), "0xbb")])
        free = []

        def rpc(url, method, params, timeout=4):
            other = sqlite3.connect(self.path, timeout=0, isolation_level=None)
            try:
                other.execute("BEGIN IMMEDIATE")
                other.execute("ROLLBACK")
                free.append(method)
            except sqlite3.OperationalError:
                free.append("LOCKED " + method)
            finally:
                other.close()
            return chain.rpc(url, method, params, timeout)
        g.rpc = rpc
        self.feed.step()
        self.assertTrue(free and all(not m.startswith("LOCKED") for m in free), free)

    def test_failing_rpc_mid_scan_keeps_the_logs_read_and_resumes_there(self):
        chain = Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(14, 0, g.EXEC_SIG, root(119), "0xbb")])
        broken = [True]

        def rpc(url, method, params, timeout=4):
            if broken[0] and method == "eth_getTransactionReceipt" and params[0] == "0xbb":
                raise OSError("reset")
            return chain.rpc(url, method, params, timeout)
        import contextlib
        import io
        g.rpc = rpc
        with contextlib.redirect_stderr(io.StringIO()):
            self.feed.step()
        db = connect(self.path)
        self.assertEqual([r["block"] for r in db.execute("SELECT block FROM eez_gnosis_event")], [12])
        self.assertEqual(db.execute("SELECT value FROM eez_gnosis_kv WHERE name='next'").fetchone()[0], "14")
        db.close()
        broken[0] = False
        self.assertEqual(self.run_feed(chain)["total"], 2)

    def test_rpc_error_keeps_cursor_and_reports_down(self):
        def bad(url, method, params, timeout=4):
            raise OSError("down")
        g.rpc = bad
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()):
            self.feed.step()
        self.assertEqual(self.feed.state["l1_up"], False)
        self.assertEqual(self.run_feed(Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa")]))["total"], 1)

    def test_unknown_root_has_no_span_and_absent_section_is_off(self):
        m = self.run_feed(Chain([log(12, 0, g.EXEC_SIG, H(99), "0xaa")]))
        self.assertEqual((m["rows"][0]["first"], m["rows"][0]["last"]), (None, None))
        db = connect(self.path)
        self.assertEqual(g.model(db, {}, {}), {"off": True})

    def test_keep_bounds_rows(self):
        self.cfg["eez_gnosis"]["keep"] = 1
        m = self.run_feed(Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(15, 0, g.EXEC_SIG, root(119), "0xbb")]))
        self.assertEqual([r["tx"] for r in m["rows"]], ["0xbb"])

    def test_follower_compares_node_blocks_and_reads_registry_root(self):
        db = connect(self.path)
        db.execute("UPDATE block SET state_root=? WHERE number=119", (H(5),))  # no known range has the batch root
        db.commit()
        db.close()
        m = self.run_feed(Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(15, 0, g.EXEC_SIG, root(119), "0xbb")]))
        new, old = m["rows"]
        self.assertEqual((old["node_match"], old["node_root"], new["node_match"], old["root_before"]), (True, root(109), None, H(77)))
        f = m["follower"]
        self.assertEqual((f["matches"], f["mismatches"], f["last_range_checked"], f["l1_block_read"], f["l1_head"], f["behind_l1_blocks"],
                          f["registry_root"], f["registry_root_matches_node"]), (1, 0, 109, 29, 50, 21, root(109), True))
        self.assertFalse(f["registry_root_current"])
        self.assertEqual(f["block_source"], "Lighthouse, Engine API newPayload")

    def test_follower_is_never_blank_while_a_row_is_checked_and_a_mismatch_shows(self):
        m = self.run_feed(Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(15, 0, g.EXEC_SIG, H(99), "0xbb")]))  # newest row unknown to the node yet
        db = connect(self.path)
        young = g.model(db, self.cfg, self.feed.state, now=1_800_000_015 + 600)["follower"]
        old = g.model(db, self.cfg, self.feed.state, now=1_800_000_015 + 601)["follower"]
        self.assertEqual((m["follower"]["registry_root_matches_node"], young["registry_root_matches_node"], young["last_range_checked"]), (True, True, 109))
        self.assertEqual((old["registry_root_matches_node"], old["last_range_checked"], old["registry_root_current"]), (False, None, False))

    def test_follower_is_null_only_when_no_row_is_checked(self):
        m = self.run_feed(Chain([log(12, 0, g.EXEC_SIG, H(99), "0xaa")]))
        self.assertIsNone(m["follower"]["registry_root_matches_node"])

    def test_scan_clamps_to_the_head_a_lagging_backend_reports(self):
        chain = Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa")])
        asked = []

        def rpc(url, method, params, timeout=4):
            if method == "eth_getLogs":
                to = int(params[0]["toBlock"], 16)
                asked.append(to)
                if to > 24:
                    raise RuntimeError("eth_getLogs: {'code': -32602, 'message': 'block range extends beyond current head block: requested %d, head 24'}" % to)
            return chain.rpc(url, method, params, timeout)
        g.rpc = rpc
        self.feed.step()
        self.assertEqual((asked, self.feed.state["l1_up"], self.feed.state["l1_block_read"]), ([29, 24], True, 24))

    def test_true_batch_count_and_checked_window_past_the_fetch_cap(self):
        self.run_feed(Chain([log(12, 0, g.EXEC_SIG, root(109), "0xaa"), log(15, 0, g.EXEC_SIG, root(119), "0xbb")]))
        db = connect(self.path)
        full, capped = g.model(db, self.cfg, {}), g.model(db, self.cfg, {}, limit=1)
        self.assertEqual((full["batches"], full["total"], len(full["rows"])), (2, 2, 2))
        self.assertEqual((capped["batches"], capped["total"], len(capped["rows"])), (2, 2, 1))
        self.assertEqual([(m["follower"]["checked"], m["follower"]["matches"]) for m in (full, capped)], [(2, 2), (1, 1)])

    def test_follower_falls_back_to_node_rpc_and_is_null_without_block(self):
        db = connect(self.path)
        n, h, s = blk(109)
        self.assertIsNone(g.node_root(db, 500, None))
        self.assertNotEqual(g.node_root(db, 109, None), g.root_of(109, h, H(5)))
        self.assertEqual(g.node_root(db, 500, lambda k: {"hash": h, "stateRoot": s}), g.root_of(500, h, s))
        self.assertIsNone(g.node_root(db, 500, lambda k: 1 / 0))

    def test_unmatched_batch_root_is_a_mismatch_once_older_than_600s(self):
        self.run_feed(Chain([log(12, 0, g.EXEC_SIG, H(99), "0xaa")]))  # block time 1_800_000_012
        db = connect(self.path)
        young = g.model(db, self.cfg, {}, now=1_800_000_012 + 600)
        old = g.model(db, self.cfg, {}, now=1_800_000_012 + 601)
        self.assertEqual((young["rows"][0]["node_match"], young["follower"]["mismatches"]), (None, 0))
        self.assertEqual((old["rows"][0]["node_match"], old["follower"]["mismatches"]), (False, 1))


if __name__ == "__main__":
    unittest.main()
