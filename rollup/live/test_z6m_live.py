#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Config tests for z6m_live.py: python3 -m unittest rollup/live/test_z6m_live.py"""
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import z6m_live  # noqa: E402

EXAMPLE = Path(__file__).resolve().parent / "config.example.json"


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.elf = self.dir / "z6m_guest.elf"
        self.elf.write_bytes(b"\x7fELF test")
        self.sha = hashlib.sha256(self.elf.read_bytes()).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def config(self, **over):
        with open(EXAMPLE) as f:
            cfg = json.load(f)
        cfg.update(run_dir=str(self.dir / "run"), elf=str(self.elf), elf_sha256=self.sha)
        for k, v in over.items():
            if v is None:
                cfg.pop(k, None)
            else:
                cfg[k] = v
        path = self.dir / "config.json"
        path.write_text(json.dumps(cfg))
        return ["--config", str(path)]

    def refused(self, argv):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as cm:
            z6m_live.parse_args(argv)
        self.assertEqual(cm.exception.code, 2)
        return err.getvalue()

    def test_example_is_gnosis_mainnet(self):
        a = z6m_live.parse_args(self.config())
        self.assertEqual((a.chain, a.chain_id), ("gnosis", 100))
        self.assertEqual((a.erigon_rpc, a.node_url), ("http://127.0.0.1:28545", "http://127.0.0.1:28572"))

    def test_gnosis_endpoints_default_per_chain(self):
        a = z6m_live.parse_args(self.config(erigon_rpc=None, node_url=None))
        self.assertEqual((a.erigon_rpc, a.node_url), ("http://127.0.0.1:28545", "http://127.0.0.1:28572"))

    def test_chiado_still_accepted(self):
        a = z6m_live.parse_args(self.config(chain="chiado", chain_id=10200, erigon_rpc=None, node_url=None))
        self.assertEqual((a.chain_id, a.node_url), (10200, "http://127.0.0.1:18572"))

    def test_mismatched_id_refused(self):
        self.assertIn("does not match --chain gnosis", self.refused(self.config(chain_id=10200)))
        self.assertIn("does not match --chain chiado", self.refused(self.config(chain="chiado", chain_id=100)))

    def test_unknown_chain_refused(self):
        self.assertIn("--chain must be", self.refused(self.config(chain="mainnet", chain_id=1)))

    def test_flag_overrides_config_and_is_checked(self):
        self.assertIn("does not match", self.refused(self.config() + ["--chain-id", "10200"]))

    def test_elf_pin_mismatch_refused(self):
        self.assertIn("differs from the pinned", self.refused(self.config(elf_sha256="00" * 32)))

    def test_missing_pin_refused_unless_dir(self):
        self.assertIn("--elf-sha256 is required", self.refused(self.config(elf_sha256=None)))
        a = z6m_live.parse_args(self.config(elf_sha256=None, witness_source="dir", witness_dir=str(self.dir), dir_from=5))
        self.assertEqual(a.elf_sha256, "")

    def test_dir_source_needs_dir_and_from(self):
        self.assertIn("needs --witness-dir", self.refused(self.config(witness_source="dir")))
        a = z6m_live.parse_args(self.config(witness_source="dir", witness_dir=str(self.dir), dir_from=5))
        self.assertEqual(a.witness_source, "dir")



class SettlementGuardTest(unittest.TestCase):
    """anvil_guard and ensure_deployment with a stubbed cast."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.loops = []

    def tearDown(self):
        for loop in self.loops:
            loop.events.close()
        self.tmp.cleanup()

    def loop(self, anvil="http://127.0.0.1:38595", chain_id="31337", chain="gnosis"):
        a = z6m_live.parse_args(["--run-dir", str(self.dir / "run"), "--chain", chain,
                                 "--chain-id", str(z6m_live.CHAINS[chain][0]), "--anvil-rpc", anvil,
                                 "--witness-source", "dir", "--witness-dir", str(self.dir), "--dir-from", "5"])
        loop = z6m_live.Loop(a)
        self.loops.append(loop)
        loop.calls = []

        def cast(*args, timeout=60):
            loop.calls.append(args)
            if args[0] == "chain-id":
                return chain_id
            if args[:2] == ("rpc", "--rpc-url"):
                return '["0x00000000000000000000000000000000000000aa"]'
            if args[0] == "code":
                return "0x6080"
            raise AssertionError("unexpected cast %s" % (args,))
        loop.cast = cast
        return loop

    def test_non_loopback_refused_before_any_call(self):
        loop = self.loop(anvil="http://10.0.0.5:8545")
        with self.assertRaisesRegex(z6m_live.Fatal, "not loopback"):
            loop.anvil_guard()
        self.assertEqual(loop.calls, [])

    def test_wrong_settlement_chain_id_refused(self):
        for cid in ("100", "10200", "1"):
            loop = self.loop(chain_id=cid)
            with self.assertRaisesRegex(z6m_live.Fatal, "only 31337 is allowed"):
                loop.anvil_guard()

    def test_local_chain_passes(self):
        self.loop().anvil_guard()

    def test_leftover_deployment_of_other_chain_refused(self):
        loop = self.loop()
        with open(loop.live / "deployment.json", "w") as f:
            json.dump({"chainId": 31337, "rangeVerifier": "0x" + "11" * 20, "chain": "chiado",
                       "sourceChainId": 10200}, f)
        with self.assertRaisesRegex(z6m_live.Fatal, "is for chain chiado \\(10200\\) but the config says gnosis \\(100\\)"):
            loop.ensure_deployment()
        self.assertFalse(any(c[0] == "send" for c in loop.calls))

    def test_matching_deployment_accepted(self):
        loop = self.loop()
        with open(loop.live / "deployment.json", "w") as f:
            json.dump({"chainId": 31337, "rangeVerifier": "0x" + "11" * 20, "chain": "gnosis",
                       "sourceChainId": 100}, f)
        loop.ensure_deployment()
        self.assertEqual(loop.rv, "0x" + "11" * 20)


class DirHeadTest(unittest.TestCase):
    def test_replay_advances_and_anchors(self):
        with tempfile.TemporaryDirectory() as t:
            for n in range(10, 16):
                os.makedirs(os.path.join(t, str(n)))
                with open(os.path.join(t, str(n), "block.json"), "w") as f:
                    json.dump({"result": {"number": hex(n), "hash": "0x%064x" % n, "stateRoot": "0x%064x" % (n + 100),
                                          "timestamp": hex(1000 + 5 * n)}}, f)
            a = z6m_live.parse_args(["--run-dir", os.path.join(t, "run"), "--chain", "gnosis", "--chain-id", "100",
                                     "--witness-source", "dir", "--witness-dir", t, "--dir-from", "10", "--dir-to", "14",
                                     "--chain-block-time-s", "1000"])
            loop = z6m_live.Loop(a)
            self.assertTrue(loop.poll_head())
            self.assertEqual(loop.tip, 12)
            self.assertEqual([h[0] for h in loop.head_history], [10, 11, 12])
            loop.dir_start -= 10000
            loop.poll_head()
            self.assertEqual(loop.tip, 14)
            loop.events.close()

    def test_malformed_block_json_stops_replay(self):
        with tempfile.TemporaryDirectory() as t:
            for n, body in ((10, {"number": hex(10), "hash": "0x0a", "stateRoot": "0x01", "timestamp": "0x10"}),
                            (11, {"number": hex(11), "hash": "0x0b"}), (12, {"number": "zz"})):
                os.makedirs(os.path.join(t, str(n)))
                with open(os.path.join(t, str(n), "block.json"), "w") as f:
                    json.dump({"result": body}, f)
            a = z6m_live.parse_args(["--run-dir", os.path.join(t, "run"), "--chain", "gnosis", "--chain-id", "100",
                                     "--witness-source", "dir", "--witness-dir", t, "--dir-from", "10",
                                     "--chain-block-time-s", "0.001"])
            loop = z6m_live.Loop(a)
            self.assertTrue(loop.poll_head())
            self.assertEqual(loop.tip, 10)
            loop.events.close()


if __name__ == "__main__":
    unittest.main()
