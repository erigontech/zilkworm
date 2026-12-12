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
import time
import types
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import z6m_live  # noqa: E402

EXAMPLE = Path(__file__).resolve().parent / "config.example.json"


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        env = unittest.mock.patch.dict(os.environ, {"Z6M_WITNESS_DUMP_DIR_GNOSIS": str(self.dir / "no_dump")})
        env.start()
        self.addCleanup(env.stop)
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
        self.assertEqual(a.node_url, "http://127.0.0.1:28572")

    def test_gnosis_endpoints_default_per_chain(self):
        a = z6m_live.parse_args(self.config(node_url=None))
        self.assertEqual(a.node_url, "http://127.0.0.1:28572")

    def test_chiado_still_accepted(self):
        a = z6m_live.parse_args(self.config(chain="chiado", chain_id=10200, node_url=None))
        self.assertEqual((a.chain_id, a.node_url), (10200, "http://127.0.0.1:18572"))

    def test_erigon_rpc_source_is_gone(self):
        self.assertIn("--witness-source must be", self.refused(self.config(witness_source="rpc")))
        self.assertIn("invalid choice", self.refused(self.config() + ["--witness-source", "rpc"]))
        self.assertIn("unknown config keys: erigon_rpc", self.refused(self.config(erigon_rpc="http://127.0.0.1:1")))
        self.assertIn("--erigon-rpc", self.refused(self.config() + ["--erigon-rpc", "http://127.0.0.1:1"]))

    def test_canonical_hash_is_unknown_without_dump_dir_or_beacon(self):
        loop = z6m_live.Loop(z6m_live.parse_args(self.config()))
        self.addCleanup(loop.events.close)
        self.assertIsNone(loop.canonical_hash(7))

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
        loop = self.loop(anvil="http://rpc.invalid:8545")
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


class DumpSourceTest(unittest.TestCase):
    """Node witness dump: head from index.jsonl, reorg lines replace proven blocks."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.t = Path(self.tmp.name)
        self.dump = self.t / "dump"
        self.dump.mkdir()
        self.loops = []

    def tearDown(self):
        for loop in self.loops:
            loop.events.close()
        self.tmp.cleanup()

    def line(self, n, h=None, removed=False):
        d = {"block": n, "removed": True} if removed else {"block": n, "hash": h or "0x%064x" % n, "bytes": 10,
                                                           "asm_us": 1, "dump_us": 1, "unix_ms": 1}
        with open(self.dump / "index.jsonl", "a") as f:
            f.write(json.dumps(d) + "\n")

    def base(self):
        elf = self.t / "z6m_guest.elf"
        elf.write_bytes(b"\x7fELF test")
        return ["--run-dir", str(self.t / "run"), "--chain", "gnosis", "--chain-id", "100", "--elf", str(elf),
                "--elf-sha256", hashlib.sha256(elf.read_bytes()).hexdigest()]

    def loop(self, *extra):
        loop = z6m_live.Loop(z6m_live.parse_args(self.base() + ["--dump-dir", str(self.dump), *extra]))
        self.loops.append(loop)
        return loop

    def parse(self, *argv):
        return z6m_live.parse_args(self.base() + list(argv))

    def test_auto_picks_the_dump_when_it_exists(self):
        with unittest.mock.patch.dict(os.environ, {"Z6M_WITNESS_DUMP_DIR_GNOSIS": str(self.dump)}):
            self.assertEqual(self.parse().witness_source, "node")
            self.line(5)
            self.assertEqual(self.parse().witness_source, "dump")
            self.assertEqual(self.parse("--witness-source", "node").witness_source, "node")

    def test_head_tails_the_index_and_driver_reads_the_dump(self):
        self.line(5)
        with open(self.dump / "index.jsonl", "a") as f:
            f.write('{"block": 6, "ha')  # partial line
        loop = self.loop()
        self.assertEqual(loop.a.witness_source, "dump")
        self.assertTrue(loop.poll_dump_head())
        self.assertEqual((loop.tip, loop.head_hash), (5, "0x%064x" % 5))
        with open(self.dump / "index.jsonl", "a") as f:
            f.write('sh": "0x%064x", "bytes": 10}\n' % 6)
        loop.note_root(6, "0x%064x" % 6, "0x" + "ee" * 32)
        self.assertTrue(loop.poll_dump_head())
        self.assertEqual((loop.tip, loop.head_root), (6, "0x" + "ee" * 32))
        self.line(5, removed=True)
        loop.poll_dump_head()
        self.assertIsNone(loop.dump.hashes[5])
        loop.program_vk = loop.root_c = loop.recurser_vk = "0x" + "01" * 32
        cmd = loop.driver_cmd(6, 6)
        self.assertEqual(cmd[cmd.index("--witness-source") + 1], "dir")
        self.assertEqual(cmd[cmd.index("--witness-dir") + 1], str(self.dump))
        self.assertEqual(cmd[cmd.index("--node") + 1], "http://127.0.0.1:28572")
        self.assertEqual(loop.sources()["witness"], "dump")
        self.assertEqual(loop.wbytes({"mfbdBytes": 7, "witnessBytes": 9}), 7)

    def test_missing_dump_is_an_outage(self):
        loop = self.loop("--witness-source", "dump")
        self.assertFalse(loop.poll_dump_head())
        self.assertFalse(loop.dump_ok)
        self.assertTrue(loop.last_error.startswith("dump:"))

    def test_reorg_line_replaces_a_proven_block(self):
        for n in (5, 6, 7):
            self.line(n)
        loop = self.loop()
        loop.poll_dump_head()
        removed = []
        loop.safe_rmtree = removed.append
        for n in (5, 6, 7):
            loop.blocks[n] = {"hash": "0x%064x" % n, "parentHash": "0x%064x" % (n - 1), "timestamp": n}
        loop.check_reorgs()
        self.assertEqual(sorted(loop.blocks), [5, 6, 7])
        self.line(6, "0x" + "ab" * 32)
        loop.poll_dump_head()
        loop.check_reorgs()
        self.assertEqual(sorted(loop.blocks), [5, 7])
        self.assertEqual(loop.reorgs, 1)
        self.assertEqual([p.name for p in removed], ["6"])
        ev = [json.loads(x) for x in (loop.live / "events.jsonl").read_text().splitlines()]
        self.assertTrue(any(e.get("status") == "reorged" and e.get("block") == 6 and e.get("hash") == "0x" + "ab" * 32
                            for e in ev))


    def test_tail_reads_in_chunks_and_tracks_the_head(self):
        for n in range(1, 40):
            self.line(n)
        tail = z6m_live.DumpTail(str(self.dump / "index.jsonl"))
        tail.CHUNK, tail.KEEP = 64, 8
        tail.refresh()
        self.assertEqual(tail.head(), (39, "0x%064x" % 39))
        self.assertLessEqual(min(tail.hashes), 39 - 8)
        self.line(39, removed=True)
        tail.refresh()
        self.assertEqual(tail.head()[0], 38)
        self.line(39, "0x" + "cd" * 32)
        tail.refresh()
        self.assertEqual(tail.head(), (39, "0x" + "cd" * 32))

    def test_auto_falls_back_to_the_node_while_the_dump_is_stale(self):
        self.line(5)
        loop = self.loop()
        self.assertTrue(loop.a.dump_auto)
        loop.node_head = 100
        self.assertEqual(loop.pick_auto_source(), "node")
        self.assertEqual(loop.sources()["witness"], "node")
        self.line(95)
        self.assertEqual(loop.pick_auto_source(), "dump")
        loop.node_head = None
        self.assertEqual(loop.pick_auto_source(), "dump")
        self.assertFalse(self.loop("--witness-source", "dump").a.dump_auto)

    def test_auto_switch_has_hysteresis(self):
        self.line(90)
        loop = self.loop()
        loop.node_head = 110
        self.assertEqual(loop.pick_auto_source(), "node")
        self.line(100)
        self.assertEqual(loop.pick_auto_source(), "node")  # lag 10: not back yet
        self.line(102)
        self.assertEqual(loop.pick_auto_source(), "dump")
        loop.node_head = 114
        self.assertEqual(loop.pick_auto_source(), "dump")  # lag 12: stays
        loop.node_head = 119
        self.assertEqual(loop.pick_auto_source(), "node")

    def test_legacy_dump_env_is_an_error(self):
        import contextlib
        import io
        with unittest.mock.patch.dict(os.environ, {"Z6M_WITNESS_DUMP_DIR": str(self.dump)}), \
                contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            self.parse()
        self.assertIn("Z6M_WITNESS_DUMP_DIR_GNOSIS", err.getvalue())

    def test_dump_env_is_per_chain(self):
        self.line(5)
        argv = self.base()
        argv[argv.index("gnosis")], argv[argv.index("100")] = "chiado", "10200"
        with unittest.mock.patch.dict(os.environ, {"Z6M_WITNESS_DUMP_DIR_GNOSIS": str(self.dump)}):
            a = z6m_live.parse_args(argv)
        self.assertEqual(a.witness_source, "node")
        self.assertEqual(a.dump_dir, "")


KEYS = {"zisk": "1.3.2-alpha", "hash": "poseidon1", "guestElfSha256": "0x" + hashlib.sha256(b"block").hexdigest(),
        "programVK": "0x" + "01" * 32, "rootC": "0x" + "02" * 32, "recurserVK": "0x" + "03" * 32}
PS_MOCK = "0x" + b"mock".hex() + "00" * 28
PS_ZISK = "0x" + b"zisk-plonk-v1.3.2-alpha".hex() + "00" * 9


class FailureKeepTest(unittest.TestCase):
    """A failed range leaves its witnesses, index lines and logs under <run>/failures."""
    setUp, tearDown, line, base = (DumpSourceTest.__dict__[k] for k in ("setUp", "tearDown", "line", "base"))

    def loop(self, *extra):
        loop = z6m_live.Loop(z6m_live.parse_args(self.base() + ["--dump-dir", str(self.dump), "--witness-source", "dump", *extra]))
        self.loops.append(loop)
        return loop

    def failed(self, loop, f, t, attempt=1, err="boom"):
        for n in range(f, t + 1):
            (self.dump / ("%d.mfbd" % n)).write_bytes(b"w%d" % n)
            self.line(n)
        loop.dump.refresh()
        job = z6m_live.Job("range", f, t, attempt, loop.store)
        job.log = loop.logs / ("range.%s.attempt%d.log" % (job.name, attempt))
        job.log.write_text("driver output\n")
        (Path(loop.store) / "events.jsonl").write_text('{"stage":"fold"}\n')
        loop.fail_job(job, 1, err)
        return loop.R / "failures" / ("%d-%d.%d" % (f, t, attempt))

    def test_failed_range_is_kept_with_witnesses_index_log_and_events(self):
        loop = self.loop()
        d = self.failed(loop, 5, 7)
        self.assertEqual(sorted(x.name for x in (d / "witness").iterdir()), ["5.mfbd", "6.mfbd", "7.mfbd"])
        self.assertEqual((d / "witness" / "6.mfbd").read_bytes(), b"w6")
        self.assertEqual([json.loads(x)["block"] for x in (d / "index.jsonl").read_text().splitlines()], [5, 6, 7])
        self.assertEqual((d / "driver.log").read_text(), "driver output\n")
        self.assertIn("fold", (d / "job_events.jsonl").read_text())
        fj = json.loads((d / "failure.json").read_text())
        self.assertEqual((fj["error"], fj["stage"], fj["range"], fj["hashes"]["5"]), ("boom", "witness", "5-7", "0x%064x" % 5))

    def test_only_the_newest_failure_keep_are_retained_and_zero_disables(self):
        loop = self.loop("--failure-keep", "2")
        for f in (10, 20, 30):
            self.failed(loop, f, f + 1)
            time.sleep(0.02)
        self.assertEqual(sorted(x.name for x in (loop.R / "failures").iterdir()), ["20-21.1", "30-31.1"])
        off = z6m_live.Loop(z6m_live.parse_args(self.base() + ["--dump-dir", str(self.dump), "--witness-source", "dump",
                                                               "--run-dir", str(self.t / "run2"), "--failure-keep", "0"]))
        self.loops.append(off)
        self.failed(off, 40, 41)
        self.assertFalse((off.R / "failures").exists())


class ZiskBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.keys = self.dir / "keys.json"
        self.keys.write_text(json.dumps(KEYS))
        self.elf = self.dir / "guest.elf"
        self.elf.write_bytes(b"block")
        self.loops = []

    def tearDown(self):
        for loop in self.loops:
            loop.events.close()
        self.tmp.cleanup()

    def argv(self, *extra, backend="zisk"):
        return ["--run-dir", str(self.dir / "run"), "--chain", "gnosis", "--chain-id", "100",
                "--witness-source", "dir", "--witness-dir", str(self.dir), "--dir-from", "5",
                "--backend", backend, "--elf", str(self.elf), *extra]

    TOOLS = ("--zisk-cli", "/z/cargo-zisk", "--zisk-dev-cli", "/z/cargo-zisk-dev", "--zisk-host", "/z/z6m_prover_zisk",
             "--aggregation-toml", "/z/gnosis.toml")

    def zisk_argv(self, *extra):
        return self.argv("--keys-json", str(self.keys), "--verifier-address", "0x" + "cc" * 20, *self.TOOLS, *extra)

    def refused(self, argv):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as cm:
            z6m_live.parse_args(argv)
        self.assertEqual(cm.exception.code, 2)
        return err.getvalue()

    def loop(self, argv, proof_system=PS_ZISK):
        loop = z6m_live.Loop(z6m_live.parse_args(argv))
        self.loops.append(loop)
        loop.calls, loop.emitted = [], []

        def cast(*args, timeout=60):
            loop.calls.append(args)
            if args[0] == "chain-id":
                return "31337"
            if args[:2] == ("rpc", "--rpc-url"):
                return '["0x00000000000000000000000000000000000000aa"]'
            if args[0] == "code":
                return "0x6080"
            if args[0] == "call" and args[2] == "proofSystem()(bytes32)":
                return proof_system
            raise AssertionError("unexpected cast %s" % (args,))
        loop.cast = cast
        orig = loop.emit

        def emit(stage, status, rg=None, **kw):
            loop.emitted.append(dict(kw, stage=stage, status=status))
            orig(stage, status, rg, **kw)
        loop.emit = emit
        return loop


class ZiskKeysTest(ZiskBase):
    def test_zisk_without_keys_refused(self):
        err = self.refused(self.argv("--verifier-address", "0x" + "cc" * 20))
        self.assertIn("no fallback to the example vector keys", err)

    def test_zisk_without_real_verifier_refused(self):
        self.assertIn("the mock verifier is refused", self.refused(self.argv("--keys-json", str(self.keys))))
        self.assertIn("exclusive", self.refused(self.zisk_argv("--deploy-verifier", "zisk")))
        self.assertIn("needs --keys-json", self.refused(self.argv(
            "--program-vk", "0x1", "--root-c", "0x2", "--recurser-vk", "0x3", "--deploy-verifier", "zisk")))
        self.assertIn("needs --backend zisk", self.refused(self.argv("--deploy-verifier", "zisk", backend="mock")))

    def test_zisk_keys_come_from_keys_json_not_vectors(self):
        loop = self.loop(self.zisk_argv())
        loop.load_keys()
        self.assertEqual((loop.program_vk, loop.root_c, loop.recurser_vk),
                         (KEYS["programVK"], KEYS["rootC"], KEYS["recurserVK"]))

    def test_bad_or_mismatched_keys_json_refused(self):
        self.keys.write_text(json.dumps(dict(KEYS, rootC="0x12")))
        with self.assertRaisesRegex(z6m_live.Fatal, "rootC is not a bytes32"):
            self.loop(self.zisk_argv()).load_keys()
        self.keys.write_text(json.dumps(KEYS))
        with self.assertRaisesRegex(z6m_live.Fatal, "differs from keys.json programVK"):
            self.loop(self.zisk_argv("--program-vk", "0x" + "09" * 32)).load_keys()

    def test_guest_elf_hashed_against_keys_json(self):
        loop = self.loop(self.zisk_argv())
        loop.a.elf_sha256 = "cd" * 32
        loop.load_keys()
        self.keys.write_text(json.dumps(dict(KEYS, guestElfSha256="0x" + "ab" * 32)))
        with self.assertRaisesRegex(z6m_live.Fatal, "differs from --guest-elf sha256"):
            self.loop(self.zisk_argv()).load_keys()

    def test_guest_elf_defaults_to_elf_and_must_match_it(self):
        self.assertEqual(z6m_live.parse_args(self.zisk_argv()).guest_elf, str(self.elf))
        same = self.dir / "same.elf"
        same.write_bytes(b"block")
        self.assertEqual(z6m_live.parse_args(self.zisk_argv("--guest-elf", str(same))).guest_elf, str(same))
        other = self.dir / "other.elf"
        other.write_bytes(b"other")
        self.assertIn("differs from --elf", self.refused(self.zisk_argv("--guest-elf", str(other))))
        self.assertIn("not found", self.refused(self.zisk_argv("--guest-elf", str(self.dir / "nope.elf"))))

    def test_zisk_tools_required(self):
        base = self.argv("--keys-json", str(self.keys), "--verifier-address", "0x" + "cc" * 20)
        err = self.refused(base)
        for f in ("--zisk-cli", "--zisk-dev-cli", "--zisk-host", "--aggregation-toml"):
            self.assertIn(f, err)
        self.assertIn("needs --zisk-host", self.refused(base + ["--zisk-cli", "a", "--zisk-dev-cli", "b",
                                                                "--aggregation-toml", "c"]))
        path = self.dir / "tools.json"
        path.write_text(json.dumps({"zisk_cli": "a", "zisk_dev_cli": "b", "zisk_host": "c", "aggregation_toml": "d"}))
        self.assertEqual(z6m_live.parse_args(base + ["--config", str(path)]).zisk_host, "c")

    def test_mock_still_falls_back_to_vectors(self):
        vec = self.dir / "vec.json"
        vec.write_text(json.dumps({"constants": {"example_keys": {
            "program_vk": "0xaa", "root_c_vadcop_final": "0xbb", "recurser_vk": "0xcc"}}}))
        loop = self.loop(self.argv("--vectors", str(vec), backend="mock"))
        loop.load_keys()
        self.assertEqual(loop.root_c, "0xbb")


class ZiskDriverArgvTest(ZiskBase):
    FLAGS = {"zisk_cli": "/z/cargo-zisk", "zisk_dev_cli": "/z/cargo-zisk-dev", "zisk_host": "/z/z6m_prover_zisk",
             "guest_elf": "/z/guest.elf", "aggregation_toml": "/z/gnosis.toml", "proving_key": "/z/pk",
             "proving_key_snark": "/z/pks", "gpu": True, "zisk_timeout_s": 900}

    def test_config_passthrough_builds_driver_argv(self):
        elf = self.elf
        cfg = dict(self.FLAGS, guest_elf=str(elf), keys_json=str(self.keys), verifier_address="0x" + "cc" * 20)
        path = self.dir / "cfg.json"
        path.write_text(json.dumps(cfg))
        loop = self.loop(self.argv("--config", str(path)))
        loop.load_keys()
        cmd = loop.driver_cmd(7, 9)
        tail = cmd[cmd.index("--witness-dir") + 2:]
        self.assertEqual(tail, ["--zisk-cli", "/z/cargo-zisk", "--zisk-dev-cli", "/z/cargo-zisk-dev",
                                "--zisk-host", "/z/z6m_prover_zisk", "--guest-elf", str(elf),
                                "--aggregation-toml", "/z/gnosis.toml", "--proving-key", "/z/pk",
                                "--proving-key-snark", "/z/pks", "--keys-json", str(self.keys), "--gpu",
                                "--zisk-timeout-s", "900"])
        self.assertEqual(cmd[cmd.index("--backend") + 1], "zisk")
        self.assertEqual(cmd[cmd.index("--program-vk") + 1], KEYS["programVK"])

    def test_flags_override_config_and_unset_paths_are_omitted(self):
        path = self.dir / "cfg.json"
        path.write_text(json.dumps({"zisk_cli": "/cfg/cargo-zisk"}))
        loop = self.loop(self.zisk_argv("--config", str(path), "--zisk-cli", "/flag/cargo-zisk"))
        loop.load_keys()
        cmd = loop.driver_cmd(7, 7)
        self.assertEqual(cmd[cmd.index("--zisk-cli") + 1], "/flag/cargo-zisk")
        self.assertEqual(cmd[cmd.index("--guest-elf") + 1], str(self.elf))
        for absent in ("--gpu", "--proving-key", "--proving-key-snark"):
            self.assertNotIn(absent, cmd)

    def test_block_jobs_stop_after_block_range_jobs_run_through(self):
        for loop in (self.loop(self.zisk_argv()), self.loop(self.argv(backend="mock"))):
            loop.load_keys()
            started = []

            class Proc:
                def __init__(self, cmd, **kw):
                    started.append(cmd)
            with unittest.mock.patch.object(z6m_live.subprocess, "Popen", Proc):
                loop.start_job("block", 7, 7)
                loop.start_job("range", 7, 9)
            block, rng = started
            self.assertEqual(block[block.index("--stop-after") + 1], "block")
            self.assertNotIn("--stop-after", rng)
            self.assertNotIn("--stop-after", loop.driver_cmd(7, 9))

    def test_mock_argv_has_no_zisk_flags(self):
        vec = self.dir / "vec.json"
        vec.write_text(json.dumps({"constants": {"example_keys": {
            "program_vk": "0xaa", "root_c_vadcop_final": "0xbb", "recurser_vk": "0xcc"}}}))
        loop = self.loop(self.argv("--vectors", str(vec), "--zisk-cli", "/z/cargo-zisk", backend="mock"))
        loop.load_keys()
        cmd = loop.driver_cmd(7, 7)
        self.assertFalse([c for c in cmd if c.startswith("--zisk") or c in ("--gpu", "--keys-json")])
        self.assertEqual(cmd[cmd.index("--guest-timeout") + 1], "100")


class TimeoutTest(ZiskBase):
    def job(self, kind, f, t):
        return z6m_live.Job(kind, f, t, 1, "")

    def test_mock_keeps_todays_values(self):
        loop = self.loop(self.argv(backend="mock"))
        a = loop.a
        self.assertEqual((a.block_timeout_s, a.fold_timeout_s, a.wrap_timeout_s), (100, 0, 0))
        self.assertEqual(loop.watchdog_s(self.job("range", 1, 4)), 120.0)
        loop.job_ms.extend([20000, 20000])
        self.assertEqual(loop.watchdog_s(self.job("range", 1, 4)), 800.0)

    def test_zisk_defaults_and_scaled_watchdog(self):
        loop = self.loop(self.zisk_argv())
        a = loop.a
        self.assertEqual((a.block_timeout_s, a.fold_timeout_s, a.wrap_timeout_s, a.zisk_timeout_s),
                         (1800, 1800, 3600, 3600))
        self.assertEqual(loop.watchdog_s(self.job("block", 5, 5)), 300 + 1800 + 3600)
        self.assertEqual(loop.watchdog_s(self.job("range", 5, 8)), 300 + 4 * (1800 + 3600) + 3 * 3600 + 3600 + 3600)
        loop.load_keys()
        cmd = loop.driver_cmd(5, 5)
        self.assertEqual(cmd[cmd.index("--guest-timeout") + 1], "1800")

    def test_overrides_by_flag_and_config(self):
        path = self.dir / "cfg.json"
        path.write_text(json.dumps({"block_timeout_s": 600, "wrap_timeout_s": 1200}))
        loop = self.loop(self.zisk_argv("--config", str(path), "--fold-timeout-s", "60"))
        a = loop.a
        self.assertEqual((a.block_timeout_s, a.fold_timeout_s, a.wrap_timeout_s, a.zisk_timeout_s),
                         (600, 60, 1200, 1200))
        self.assertEqual(loop.watchdog_s(self.job("range", 1, 2)), 300 + 2 * (600 + 1200) + 1200 + 1200 + 1200)
        loop = self.loop(self.zisk_argv("--fold-timeout-s", "5000", "--zisk-timeout-s", "100"))
        self.assertEqual(loop.watchdog_s(self.job("range", 1, 2)), 300 + 2 * (1800 + 100) + 5000 + 3600 + 100)
        loop = self.loop(self.zisk_argv("--watchdog-s", "42"))
        self.assertEqual(loop.watchdog_s(self.job("range", 1, 2)), 42.0)
        loop = self.loop(self.argv("--block-timeout-s", "7", backend="mock"))
        self.assertEqual(loop.a.block_timeout_s, 7)


class ForwardTest(ZiskBase):
    def ev(self, kind, res="done", **kw):
        return dict({"event": "job", "kind": kind, "result": res, "backend": "zisk", "durationMs": 10,
                     "startedAt": "2026-12-04T00:00:00.000Z", "endedAt": "2026-12-04T00:00:01.000Z"}, **kw)

    def range_loop(self):
        loop = self.loop(self.zisk_argv())
        return loop, z6m_live.Job("range", 5, 6, 1, loop.store)

    def done(self, loop, stage):
        return [e for e in loop.emitted if e["stage"] == stage and e["status"] == "done"][-1]

    def test_new_fields_forwarded_per_stage(self):
        loop, job = self.range_loop()
        hw = {"hardwareId": "host:h/gpu:L40Sx1/cuda:12.4", "tool": "cargo-zisk 1.3.2-alpha"}
        loop.blocks[5] = {"blockFwd": dict(hw, backend="zisk", proveMs=1000, proofBytes=500000)}
        loop.blocks[6] = {"blockFwd": dict(hw, backend="zisk", proveMs=2000, proofBytes=500001)}
        for e in (self.ev("block", "skipped", block=5, **hw), self.ev("block", "skipped", block=6, **hw),
                  self.ev("fold", proveMs=700, proofBytes=90000, **hw),
                  self.ev("wrap", proveMs=3000, proofBytes=1200, **hw), self.ev("calldata", **hw)):
            loop.handle_driver_event(job, e)
        for k in ("block", "fold", "wrap", "calldata"):
            loop.stage_done(job, k)
        blk = self.done(loop, "block")
        self.assertEqual((blk["proveMs"], blk["proofBytes"], blk["tool"], blk["hardwareId"], blk["backend"]),
                         (3000, 500001, hw["tool"], hw["hardwareId"], "zisk"))
        fold = self.done(loop, "fold")
        self.assertEqual((fold["proveMs"], fold["proofBytes"], fold["tool"]), (700, 90000, hw["tool"]))
        self.assertEqual(self.done(loop, "wrap")["proofBytes"], 1200)
        self.assertNotIn("proveMs", self.done(loop, "calldata"))
        with open(loop.live / "events.jsonl") as f:
            written = [json.loads(l) for l in f]
        self.assertEqual([e for e in written if e["stage"] == "fold"][-1]["hardwareId"], hw["hardwareId"])

    def test_range_done_carries_work_apart_from_the_span_and_the_wait(self):
        loop, job = self.range_loop()
        loop.blocks[5], loop.blocks[6] = {"timestamp": 1000}, {"timestamp": 1045}
        for e in (self.ev("witness", block=5, durationMs=153, witnessWaitMs=136), self.ev("witness", block=6, durationMs=4883, witnessWaitMs=4863),
                  self.ev("block", block=6, firstBlock=5, lastBlock=6, uploadMs=281, queueMs=9822, proveMs=18913, durationMs=20775),
                  self.ev("fold", foldMs=174, proveMs=171), self.ev("wrap", wrapMs=3737, proveMs=3830)):
            loop.handle_driver_event(job, e)
        w = loop.range_work(job)
        self.assertEqual(w, {"v": 1, "chainMs": 45000, "witnessMs": 37, "uploadMs": 281, "queueMs": 9822, "blockMs": 18913,
                             "blockProofs": [{"first": 5, "last": 6, "proveMs": 18913}], "foldMs": 174, "wrapMs": 3737})
        loop.terminal = 6
        loop.finish_range(job, None, "already settled")
        rd = self.done(loop, "range")
        self.assertEqual(rd["work"], w)
        self.assertIn("durations", rd)
        loop2, job2 = self.range_loop()
        self.assertEqual(loop2.range_work(job2), {"v": 1})

    def test_airbender_work_splits_batches_join_and_wrap(self):
        loop, job = self.range_loop()
        loop.blocks[5], loop.blocks[6] = {"timestamp": 1000}, {"timestamp": 1005}
        ab = {"uploadMs": 106, "batchMs": [8682, 8596],
              "stageMs": {"aggregation": 890, "recursion": 1815, "compression": 1479, "l1Wrap": 12705, "batch": 8596}}
        self.assertEqual(loop.ab_work(job, ab), {"v": 1, "chainMs": 5000, "uploadMs": 106, "batchMs": [8682, 8596], "joinMs": 890, "wrapMs": 15999})
        self.assertEqual(loop.ab_work(job, {}), {"v": 1, "chainMs": 5000})

    def test_wrap_tags_reach_calldata_and_settle(self):
        loop, job = self.range_loop()
        hw = {"hardwareId": "host:h/gpu:L40Sx1", "tool": "cargo-zisk 1.3.2-alpha"}
        loop.handle_driver_event(job, self.ev("wrap", proveMs=3, proofBytes=768, **hw))
        loop.handle_driver_event(job, self.ev("calldata"))
        loop.stage_done(job, "calldata")
        cd = self.done(loop, "calldata")
        self.assertEqual((cd["tool"], cd["hardwareId"]), (hw["tool"], hw["hardwareId"]))
        self.assertNotIn("proofBytes", cd)
        loop.terminal = 6
        loop.finish_range(job, None, "already settled")
        st = self.done(loop, "settle")
        self.assertEqual((st["tool"], st["hardwareId"]), (hw["tool"], hw["hardwareId"]))
        loop2, job2 = self.range_loop()
        loop2.finish_range(job2, None, "already settled")
        self.assertNotIn("tool", self.done(loop2, "settle"))

    def test_retried_range_forwards_skipped_sizes_not_prove_ms(self):
        loop, job = self.range_loop()
        hw = {"hardwareId": "host:h/gpu:L40Sx1", "tool": "cargo-zisk 1.3.2-alpha"}
        for e in (self.ev("fold", "skipped", proveMs=0, proofBytes=90000, **hw),
                  self.ev("wrap", "skipped", proveMs=0, proofBytes=2950, **hw), self.ev("calldata", "skipped", **hw)):
            loop.handle_driver_event(job, e)
        for k in ("fold", "wrap", "calldata"):
            loop.stage_done(job, k)
        fold, wrap = self.done(loop, "fold"), self.done(loop, "wrap")
        self.assertEqual((fold["proofBytes"], wrap["proofBytes"], wrap["tool"]), (90000, 2950, hw["tool"]))
        self.assertNotIn("proveMs", fold)
        self.assertNotIn("proveMs", wrap)

    def test_multi_fold_sums_prove_ms(self):
        loop, job = self.range_loop()
        loop.handle_driver_event(job, self.ev("fold", proveMs=100, proofBytes=9))
        loop.handle_driver_event(job, self.ev("fold", proveMs=200, proofBytes=9))
        loop.stage_done(job, "fold")
        self.assertEqual(self.done(loop, "fold")["proveMs"], 300)

    def test_absent_and_malformed_fields_do_not_break(self):
        loop, job = self.range_loop()
        for e in (self.ev("block", block=5, steps=10), self.ev("block", block=6, proveMs="x", proofBytes=None),
                  {"event": "job", "kind": "fold", "result": "done"}, self.ev("wrap", tool=7)):
            loop.handle_driver_event(job, e)
        for k in ("block", "fold", "wrap"):
            loop.stage_done(job, k)
        for k in ("block", "fold", "wrap"):
            e = self.done(loop, k)
            for f in ("tool", "hardwareId", "proveMs", "proofBytes"):
                self.assertNotIn(f, e)
        with open(loop.live / "events.jsonl") as f:
            self.assertTrue(all(json.loads(l)["backend"] == "zisk" for l in f))

    def test_block_job_block_fields_reach_block_and_range(self):
        loop = self.loop(self.zisk_argv())
        job = z6m_live.Job("block", 5, 5, 1, loop.store)
        loop.handle_driver_event(job, self.ev("block", block=5, proveMs=1234, proofBytes=777, tool="fake"))
        self.assertEqual(job.block_fwd[5], {"backend": "zisk", "tool": "fake", "proveMs": 1234, "proofBytes": 777})

    def test_hardware_in_status(self):
        loop = self.loop(self.zisk_argv())
        loop.write_status()
        self.assertIsNone(json.loads((loop.live / "status.json").read_text())["hardware"])
        hw = {"hostname": "h", "cpuModel": "c", "cpuCores": 32, "memGiB": 128, "gpus": [], "cuda": None, "zisk": "1.3.2"}
        (Path(loop.store) / "hardware.json").write_text(json.dumps(hw))
        loop.write_status()
        self.assertEqual(json.loads((loop.live / "status.json").read_text())["hardware"], hw)
        (Path(loop.store) / "hardware.json").write_text("{bad")
        loop.write_status()
        self.assertIsNone(json.loads((loop.live / "status.json").read_text())["hardware"])


class RemoteProverTest(ZiskBase):
    URL = ("--prover-url", "http://127.0.0.1:8080")

    def test_remote_needs_no_local_tools_and_passes_flags(self):
        loop = self.loop(self.argv("--keys-json", str(self.keys), "--verifier-address", "0x" + "cc" * 20, *self.URL,
                                   "--prover-poll-ms", "500"))
        loop.load_keys()
        cmd = loop.driver_cmd(7, 9)
        self.assertEqual(cmd[cmd.index("--prover-url") + 1], "http://127.0.0.1:8080")
        self.assertEqual(cmd[cmd.index("--prover-poll-ms") + 1], "500")
        self.assertNotIn("--prover-url-allow-remote", cmd)
        self.assertFalse([c for c in cmd if c in ("--zisk-cli", "--zisk-host", "--aggregation-toml")])
        loop.write_status()
        self.assertEqual(json.loads((loop.live / "status.json").read_text())["proverUrl"], "http://127.0.0.1:8080")

    def test_non_loopback_and_mock_refused(self):
        self.assertIn("not loopback", self.refused(self.zisk_argv("--prover-url", "http://rpc.invalid:8080")))
        self.assertIn("http://HOST", self.refused(self.zisk_argv("--prover-url", "https://127.0.0.1:8080")))
        self.assertIn("needs --backend zisk", self.refused(self.argv(*self.URL, backend="mock")))
        self.assertIn("needs --prover-url", self.refused(self.zisk_argv("--prover-url-allow-remote")))
        self.assertIn("needs --prover-url", self.refused(self.zisk_argv("--remote-no-local-inspect")))
        loop = self.loop(self.zisk_argv("--prover-url", "http://rpc.invalid:8080", "--prover-url-allow-remote",
                                        "--remote-no-local-inspect"))
        loop.load_keys()
        cmd = loop.driver_cmd(7, 7)
        self.assertIn("--prover-url-allow-remote", cmd)
        self.assertIn("--remote-no-local-inspect", cmd)

    def test_watchdog_adds_the_remote_margin(self):
        local = self.loop(self.zisk_argv())
        remote = self.loop(self.zisk_argv(*self.URL))
        job = z6m_live.Job("range", 5, 8, 1, "")
        a = remote.a
        z = a.zisk_timeout_s + z6m_live.REMOTE_MARGIN_S
        want = (z6m_live.WITNESS_MARGIN_S + 4 * (a.block_timeout_s + z) + 3 * max(a.fold_timeout_s, 2 * z) +
                max(a.wrap_timeout_s, 2 * z) + z)
        self.assertEqual(z6m_live.REMOTE_MARGIN_S, 300)
        self.assertEqual(remote.watchdog_s(job), want)
        self.assertGreater(remote.watchdog_s(job), local.watchdog_s(job))
        blk = z6m_live.Job("block", 5, 5, 1, "")
        self.assertEqual(remote.watchdog_s(blk) - local.watchdog_s(blk), z6m_live.REMOTE_MARGIN_S)

    def test_remote_fields_forwarded(self):
        loop = self.loop(self.zisk_argv(*self.URL))
        job = z6m_live.Job("range", 5, 6, 1, loop.store)
        r = {"tool": "fake", "hardwareId": "host:gpu/gpu:L40Sx2/cuda:12.8", "remoteJob": "ab" * 32, "gpu": 1,
             "remoteStageMs": {"execute": 4, "prove": 90}, "localInspect": True}
        ev = lambda kind, res="done", **kw: dict(dict({"event": "job", "kind": kind, "result": res, "backend": "zisk"}, **r), **kw)
        for e in (ev("block", block=5, proveMs=90, proofBytes=1000, remoteJob="01" * 32, remoteStageMs={"execute": 1, "prove": 10}),
                  ev("block", block=6, proveMs=80, proofBytes=1001, remoteJob="02" * 32, remoteStageMs={"prove": 20, "queue": 5}),
                  ev("fold", proveMs=70, proofBytes=900), ev("wrap", proveMs=60, proofBytes=768), ev("calldata")):
            loop.handle_driver_event(job, e)
        for k in ("block", "fold", "wrap", "calldata"):
            loop.stage_done(job, k)
        done = lambda st: [e for e in loop.emitted if e["stage"] == st and e["status"] == "done"][-1]
        for st in ("fold", "wrap"):
            e = done(st)
            self.assertEqual((e["remoteJob"], e["gpu"], e["hardwareId"], e["tool"]), (r["remoteJob"], 1, r["hardwareId"], "fake"))
            self.assertIs(e["localInspect"], True)
        blk = done("block")
        self.assertEqual(blk["remoteJobs"], ["01" * 32, "02" * 32])
        self.assertNotIn("remoteJob", blk)
        self.assertEqual(blk["remoteStageMs"], {"execute": 1, "prove": 30, "queue": 5})
        self.assertEqual((blk["gpu"], blk["tool"], blk["localInspect"]), (1, "fake", True))
        self.assertEqual(done("fold")["remoteStageMs"], {"execute": 4, "prove": 90})
        self.assertEqual(done("calldata")["gpu"], 1)

    def test_loopback_hosts(self):
        for h in ("localhost", "127.0.0.1", "127.9.8.7", "::1"):
            self.assertTrue(z6m_live.is_loopback_host(h), h)
        for h in ("localhost.evil.com", "127.0.0.1.evil.com", "::ffff:127.0.0.1", "10.0.0.1", "0.0.0.0"):
            self.assertFalse(z6m_live.is_loopback_host(h), h)


class RangeJobTest(ZiskBase):
    """--range-job: one driver per range, blocks recorded from its block events, next range fed ahead."""
    URL = ("--prover-url", "http://127.0.0.1:8080")

    def range_loop(self, *extra):
        loop = self.loop(self.zisk_argv(*self.URL, "--range-job", *extra))
        loop.load_keys()
        return loop

    def facts(self, loop, n, parent=None):
        d = loop.chain_dir() / "jobs" / "block" / str(n)
        d.mkdir(parents=True, exist_ok=True)
        (d / "facts.json").write_text(json.dumps({"number": n, "hash": "0x%064x" % n,
                                                  "parentHash": parent or "0x%064x" % (n - 1), "timestamp": 1000 + n,
                                                  "txCount": 1, "gasUsed": 21000, "mfbdBytes": 10}))

    def test_needs_a_prover_url(self):
        self.assertIn("--range-job needs", self.refused(self.zisk_argv("--range-job")))

    def test_range_runs_pass_the_flag_block_runs_do_not(self):
        loop = self.range_loop()
        self.assertIn("--range-job", loop.driver_cmd(5, 14))
        self.assertNotIn("--range-job", loop.driver_cmd(5, 5, "block"))

    def test_range_starts_at_its_first_block_and_records_block_events(self):
        loop = self.range_loop("--range-size", "3")
        started = []
        loop.start_job = lambda kind, f, t: started.append((kind, f, t))
        loop.tip, loop.terminal, loop.proven_head = 4, 4, 4
        loop.next_job(0)
        self.assertEqual(started, [])
        loop.tip = 5
        loop.next_job(0)
        self.assertEqual(started, [("range", 5, 7)])
        job = z6m_live.Job("range", 5, 7, 1, loop.store)
        for n in (5, 6, 7):
            self.facts(loop, n)
            loop.handle_driver_event(job, {"event": "job", "kind": "block", "result": "done", "block": n, "rangeId": "ab" * 32,
                                           "gpu": n % 2, "proveMs": 7000, "durationMs": 10})
        self.assertEqual(job.range_id, "ab" * 32)
        self.assertEqual(sorted(loop.blocks), [5, 6, 7])
        proven = [e for e in loop.emitted if e["stage"] == "block" and e["status"] == "proven"]
        self.assertEqual([e["rangeProgress"] for e in proven], ["1/3", "2/3", "3/3"])
        self.assertEqual(proven[1]["gpu"], 0)
        self.assertEqual(proven[0]["rangeId"], "ab" * 32)
        loop.canonical_hash = lambda n: loop.blocks[n]["hash"] if n in loop.blocks else None
        # Settlement waits for the depth past the range's last block.
        loop.tip = 8
        self.assertFalse(loop.range_chain_ok(job))
        loop.tip = 9
        self.assertTrue(loop.range_chain_ok(job))
        loop.blocks[6]["hash"] = "0x" + "ee" * 32
        self.assertFalse(loop.range_chain_ok(job))
        loop.job = job
        loop.write_status()
        st = json.loads((loop.live / "status.json").read_text())
        self.assertEqual(st["inFlight"][0]["rangeId"], "ab" * 32)
        self.assertEqual(st["inFlight"][0]["blocksProven"], 3)

    def test_next_range_is_fed_while_this_one_wraps(self):
        import http.server
        import threading
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, body):
                b = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                self.reply(200, {"guestElfSha256": "0x11", "provers": [{"name": "zisk", "keysFingerprint": "0x22"}]})

            def do_POST(self):
                seen.append(("POST", self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                self.reply(202, {"rangeId": "cd" * 32, "state": "open"})

            def do_PUT(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                seen.append(("PUT", self.path, self.headers["X-Block-Hash"], body))
                self.reply(202, {"jobId": "ef" * 32})

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        dump = self.dir / "dump"
        dump.mkdir()
        with open(dump / "index.jsonl", "w") as f:
            for n in (8, 9):
                f.write(json.dumps({"block": n, "hash": "0x%064x" % n, "bytes": 4}) + "\n")
                (dump / ("%d.mfbd" % n)).write_bytes(b"MFBD%d" % n)
        url = "http://127.0.0.1:%d" % srv.server_address[1]
        loop = self.loop(self.zisk_argv("--prover-url", url, "--range-job", "--range-size", "3", "--witness-source", "dump",
                                        "--dump-dir", str(dump), "--elf-sha256", hashlib.sha256(b"block").hexdigest()))
        loop.load_keys()
        loop.dump.refresh()
        job = z6m_live.Job("range", 5, 7, 1, loop.store)
        loop.prefeed_next(job)
        self.assertEqual(seen, [])  # block proofs still running
        job.counts["block"] = 3
        for _ in range(4):
            loop.prefeed_next(job)
        self.assertEqual(seen[0][:2], ("POST", "/v1/range"))
        self.assertEqual(seen[0][2], {"chainId": 100, "first": 8, "size": 3, "elfSha256": "0x11", "keysFingerprint": "0x22",
                                      "prover": "zisk"})
        self.assertEqual([x[1:] for x in seen[1:]], [("/v1/range/%s/block/8" % ("cd" * 32), "0x%064x" % 8, b"MFBD8"),
                                                     ("/v1/range/%s/block/9" % ("cd" * 32), "0x%064x" % 9, b"MFBD9")])
        self.assertEqual(loop.prefeed["put"], {8, 9})


class TipLagTest(ZiskBase):
    """Proving slower than the chain: the tip runs 300 blocks ahead and the first range still settles."""
    def lag_loop(self, *extra):
        loop = self.loop(self.zisk_argv("--range-size", "10", *extra))
        loop.load_keys()
        loop.started, loop.settled = [], []
        loop.start_job = lambda kind, f, t: loop.started.append((kind, f, t))
        loop.settle_job = lambda job: loop.settled.append(job)
        loop.tip, loop.terminal = 304, 4
        return loop

    def prove(self, loop, upto):
        for n in range(5, upto + 1):
            loop.blocks[n] = {"hash": "0x%064x" % n, "parentHash": "0x%064x" % (n - 1), "provenAt": 0}
        loop.proven_head = upto

    def test_full_range_starts_before_more_tip_blocks(self):
        loop = self.lag_loop()
        (self.dir / "14").mkdir()
        (self.dir / "14" / "block.json").write_text(json.dumps({"number": hex(14), "hash": "0x%064x" % 14}))
        self.prove(loop, 9)
        loop.next_job(0)
        self.assertEqual(loop.started, [("block", 10, 10)])
        self.prove(loop, 14)
        loop.next_job(0)
        self.assertEqual(loop.started[-1], ("range", 5, 14))
        # A range proof waiting to settle goes before the next block.
        job = z6m_live.Job("range", 5, 14, 1, loop.store)
        loop.pending = job
        loop.next_job(0)
        self.assertEqual(loop.settled, [job])
        # Needs the source hash at the range end.
        self.assertTrue(loop.settle_ready(job))
        loop.tip = 14 + loop.a.settle_depth - 1
        self.assertFalse(loop.settle_ready(job))
        loop.tip = 304
        (self.dir / "14" / "block.json").write_text(json.dumps({"number": hex(14), "hash": "0x" + "ee" * 32}))
        self.assertFalse(loop.settle_ready(job))

    def test_unconfirmed_range_keeps_proving_blocks(self):
        loop = self.lag_loop()
        (self.dir / "14").mkdir()
        (self.dir / "14" / "block.json").write_text(json.dumps({"number": hex(14), "hash": "0x" + "ee" * 32}))
        self.prove(loop, 14)
        loop.next_job(0)
        self.assertEqual(loop.started, [("block", 15, 15)])

    def test_range_job_settles_after_its_ten_blocks(self):
        loop = self.lag_loop("--prover-url", "http://127.0.0.1:8080", "--range-job")
        loop.proven_head = 4
        loop.next_job(0)
        self.assertEqual(loop.started, [("range", 5, 14)])
        job = z6m_live.Job("range", 5, 14, 1, loop.store)
        self.prove(loop, 14)
        job.hashes = {n: loop.blocks[n]["hash"] for n in range(5, 15)}
        (self.dir / "14").mkdir(exist_ok=True)
        (self.dir / "14" / "block.json").write_text(json.dumps({"number": hex(14), "hash": "0x%064x" % 14}))
        self.assertTrue(loop.range_chain_ok(job))
        loop.pending = job
        loop.next_job(0)
        self.assertEqual(loop.settled, [job])

    def test_range_job_does_not_settle_after_a_tip_reorg(self):
        loop = self.lag_loop("--prover-url", "http://127.0.0.1:8080", "--range-job")
        self.prove(loop, 14)
        job = z6m_live.Job("range", 5, 14, 1, loop.store)
        job.hashes = {n: loop.blocks[n]["hash"] for n in range(5, 15)}
        (self.dir / "14").mkdir(exist_ok=True)
        (self.dir / "14" / "block.json").write_text(json.dumps({"number": hex(14), "hash": "0x" + "ee" * 32}))
        self.assertFalse(loop.range_chain_ok(job))
        self.assertFalse(loop.settle_ready(job))

    def test_range_job_dump_removed_line_is_a_mismatch(self):
        loop = self.lag_loop("--prover-url", "http://127.0.0.1:8080", "--range-job")
        self.prove(loop, 14)
        job = z6m_live.Job("range", 5, 14, 1, loop.store)
        job.hashes = {n: loop.blocks[n]["hash"] for n in range(5, 15)}
        loop.dump = types.SimpleNamespace(hashes={14: None})
        self.assertFalse(loop.range_chain_ok(job))


class MultiBlockProofEventsTest(ZiskBase):
    """A block proof that covers several blocks arrives as one block event with its first and last block."""
    URL = RangeJobTest.URL
    range_loop = RangeJobTest.range_loop
    facts = RangeJobTest.facts

    def block_event(self, **kw):
        return dict({"event": "job", "kind": "block", "result": "done", "backend": "zisk", "rangeId": "ab" * 32, "tool": "fake"}, **kw)

    def setUp(self):
        super().setUp()
        self.loop_ = self.range_loop("--range-size", "5")
        self.job = z6m_live.Job("range", 5, 9, 1, self.loop_.store)
        for n in range(5, 10):
            self.facts(self.loop_, n)

    def test_helpers(self):
        self.assertEqual(z6m_live.span_of({"block": 7}), (7, 7))
        self.assertEqual(z6m_live.span_of({"block": 9, "firstBlock": 6, "lastBlock": 9}), (6, 9))
        self.assertEqual(z6m_live.span_of({"block": 9, "firstBlock": 10, "lastBlock": 9}), (9, 9))
        self.assertEqual(z6m_live.span_blocks({"block": 9, "firstBlock": 6, "lastBlock": 9, "blocks": 4}), 4)
        self.assertEqual([z6m_live.share_of(10, 3, i) for i in range(3)], [3, 3, 4])
        self.assertEqual(sum(z6m_live.share_of(7001, 4, i) for i in range(4)), 7001)

    def test_a_batch_counts_every_block_and_keeps_totals(self):
        loop, job = self.loop_, self.job
        loop.handle_driver_event(job, self.block_event(block=5, proveMs=8000, durationMs=40, steps=11, proofBytes=9,
                                                remoteJob="a" * 64, remoteStageMs={"prove": 7000, "queue": 10}))
        loop.handle_driver_event(job, self.block_event(block=9, firstBlock=6, lastBlock=9, blocks=4, proveMs=12001, durationMs=82,
                                                steps=40, blockSteps=[10, 10, 10, 10], proofBytes=9, remoteJob="b" * 64,
                                                remoteStageMs={"prove": 11000, "queue": 3}))
        self.assertEqual(job.counts["block"], 5)
        self.assertEqual(job.block_spans, [[5, 5], [6, 9]])
        self.assertEqual(sorted(loop.blocks), [5, 6, 7, 8, 9])
        self.assertEqual(job.block_steps[7], 10)
        proven = [e for e in loop.emitted if e["stage"] == "block" and e["status"] == "proven"]
        self.assertEqual([e["block"] for e in proven], [5, 6, 7, 8, 9])
        self.assertEqual([e["rangeProgress"] for e in proven], ["1/5", "2/5", "3/5", "4/5", "5/5"])
        self.assertEqual([e.get("proofBlocks") for e in proven], [None, 4, 4, 4, 4])
        self.assertEqual(sum(e["proveMs"] for e in proven[1:]), 12001)
        self.assertEqual(proven[1]["proofProveMs"], 12001)
        self.assertEqual(proven[1]["proofFirst"], 6)
        out = loop.forwarded(job, "block")
        self.assertEqual(out["proveMs"], 20001)
        self.assertEqual(out["remoteStageMs"], {"prove": 18000, "queue": 13})
        self.assertEqual(out["remoteJobs"], ["a" * 64, "b" * 64])
        loop.stage_done(job, "block")
        blk = [e for e in loop.emitted if e["stage"] == "block" and e["status"] == "done"][-1]
        self.assertEqual((blk["blocks"], blk["proofs"]), (5, 2))
        self.assertEqual(blk["proofSpans"], [[5, 5], [6, 9]])
        self.assertEqual(blk["stepsTotal"], 11 + 40)

    def test_one_proof_for_the_whole_range_and_no_folds(self):
        loop, job = self.loop_, self.job
        loop.handle_driver_event(job, self.block_event(block=9, firstBlock=5, lastBlock=9, blocks=5, proveMs=20000, durationMs=100))
        self.assertEqual(job.counts["block"], loop.expected(job, "block"))
        self.assertEqual(len(job.hashes), 5)
        loop.handle_driver_event(job, dict(self.block_event(), kind="wrap", proveMs=1))
        job.counts["fold"] = 0
        loop.stage_done(job, "fold")
        fold = [e for e in loop.emitted if e["stage"] == "fold" and e["status"] == "done"][-1]
        self.assertEqual(fold["folds"], 0)
        loop.handle_driver_event(job, dict(self.block_event(), kind="fold", result="done"))
        self.assertEqual(job.fold_events, 1)

    def test_a_skipped_batch_fills_every_block_without_prove_ms(self):
        loop, job = self.loop_, self.job
        loop.handle_driver_event(job, self.block_event(result="skipped", block=7, firstBlock=5, lastBlock=7, blocks=3, proveMs=99, proofBytes=701))
        self.assertEqual(sorted(job.block_fwd), [5, 6, 7])
        self.assertNotIn("proveMs", job.block_fwd[6])
        self.assertEqual(job.block_fwd[6]["proofBytes"], 701)


class SkippedBlockForwardTest(ZiskBase):
    def test_skipped_block_fills_block_fwd_without_prove_ms(self):
        loop = self.loop(self.zisk_argv())
        job = z6m_live.Job("range", 5, 6, 1, loop.store)
        hw = {"tool": "fake", "hardwareId": "host:h/cpu:x"}
        for n, b in ((5, 700), (6, 701)):
            loop.handle_driver_event(job, dict({"event": "job", "kind": "block", "result": "skipped", "backend": "zisk",
                                                "block": n, "proveMs": 99, "proofBytes": b}, **hw))
        self.assertEqual(job.block_fwd[6], {"backend": "zisk", "tool": "fake", "hardwareId": "host:h/cpu:x", "proofBytes": 701})
        loop.stage_done(job, "block")
        blk = [e for e in loop.emitted if e["stage"] == "block" and e["status"] == "done"][-1]
        self.assertEqual((blk["proofBytes"], blk["tool"]), (701, "fake"))
        self.assertNotIn("proveMs", blk)

    def test_skipped_after_done_keeps_prove_ms(self):
        loop = self.loop(self.zisk_argv())
        job = z6m_live.Job("range", 5, 5, 1, loop.store)
        base = {"event": "job", "kind": "block", "backend": "zisk", "block": 5, "tool": "fake"}
        loop.handle_driver_event(job, dict(base, result="done", proveMs=50, proofBytes=10))
        loop.handle_driver_event(job, dict(base, result="skipped", proveMs=0, proofBytes=10))
        self.assertEqual(job.block_fwd[5]["proveMs"], 50)


class DeploymentRecordTest(ZiskBase):
    def existing(self, loop, **d):
        with open(loop.live / "deployment.json", "w") as f:
            json.dump(dict({"chainId": 31337, "rangeVerifier": "0x" + "11" * 20, "chain": "gnosis",
                            "sourceChainId": 100}, **d), f)

    def test_old_mock_verifier_field_is_read(self):
        loop = self.loop(self.argv(backend="mock"))
        self.existing(loop, mockVerifier="0x" + "22" * 20)
        loop.ensure_deployment()
        self.assertEqual((loop.verifier, loop.verifier_kind), ("0x" + "22" * 20, "mock"))
        loop = self.loop(self.zisk_argv())
        self.existing(loop, mockVerifier="0x" + "22" * 20)
        loop.ensure_deployment()
        self.assertEqual((loop.verifier, loop.verifier_kind), ("0x" + "22" * 20, "zisk"))

    def test_new_fields_read(self):
        loop = self.loop(self.zisk_argv())
        self.existing(loop, verifier="0x" + "33" * 20, verifierKind="zisk")
        loop.ensure_deployment()
        self.assertEqual((loop.verifier, loop.verifier_kind), ("0x" + "33" * 20, "zisk"))

    def test_proof_system_must_be_zisk_and_readable(self):
        loop = self.loop(self.zisk_argv(), proof_system="0x" + "00" * 32)
        with self.assertRaisesRegex(z6m_live.Fatal, "not zisk"):
            loop.require_real_verifier("0x" + "cc" * 20)
        loop = self.loop(self.zisk_argv(), proof_system="garbage")
        with self.assertRaisesRegex(z6m_live.Fatal, "not zisk"):
            loop.require_real_verifier("0x" + "cc" * 20)
        loop = self.loop(self.zisk_argv())
        orig = loop.cast

        def cast(*args, timeout=60):
            if args[0] == "call":
                raise RuntimeError("execution reverted")
            return orig(*args, timeout=timeout)
        loop.cast = cast
        with self.assertRaisesRegex(z6m_live.Fatal, "cannot read proofSystem"):
            loop.deploy_forge(10, "0x" + "aa" * 32, "0x" + "bb" * 32)

    def test_range_verifier_checked_on_reuse(self):
        loop = self.loop(self.zisk_argv())
        self.existing(loop, verifier="0x" + "33" * 20, verifierKind="zisk")
        loop.ensure_deployment()
        checked = [c[1] for c in loop.calls if c[0] == "call"]
        self.assertEqual(checked, ["0x" + "33" * 20, "0x" + "11" * 20])

    def test_missing_deploy_script_refused(self):
        self.assertIn("not an executable file", self.refused(self.argv(
            "--keys-json", str(self.keys), "--deploy-verifier", "zisk", "--deploy-script", str(self.dir / "nope.sh"))))

    def test_zisk_refuses_mock_verifier(self):
        loop = self.loop(self.zisk_argv())
        self.existing(loop, verifier="0x" + "33" * 20, verifierKind="mock")
        with self.assertRaisesRegex(z6m_live.Fatal, "zisk needs the real verifier"):
            loop.ensure_deployment()
        loop = self.loop(self.zisk_argv(), proof_system=PS_MOCK)
        self.existing(loop, mockVerifier="0x" + "22" * 20)
        with self.assertRaisesRegex(z6m_live.Fatal, "proofSystem 'mock', not zisk"):
            loop.ensure_deployment()
        loop = self.loop(self.zisk_argv(), proof_system=PS_MOCK)
        with self.assertRaisesRegex(z6m_live.Fatal, "proofSystem 'mock', not zisk"):
            loop.deploy_forge(10, "0x" + "aa" * 32, "0x" + "bb" * 32)

    def fresh(self, loop, rv):
        loop.load_keys()
        loop.tip = 12
        loop.head_history.append((10, "0x" + "aa" * 32, "0x" + "bb" * 32))

        def read_terminal():
            loop.terminal = 10
            return 10
        loop.read_terminal = read_terminal

    def test_deploy_verifier_zisk_runs_wrapper_and_writes_new_fields(self):
        script = self.dir / "deploy.sh"
        argv_log = self.dir / "deploy.argv"
        script.write_text("#!/usr/bin/env bash\nprintf '%%s\\n' \"$@\" > %s\n"
                          "while [ $# -gt 0 ]; do [ \"$1\" = --out ] && out=$2; shift; done\n"
                          "printf '{\"rangeVerifier\":\"0x%s\",\"verifier\":\"0x%s\",\"ziskVerifier\":\"0x%s\","
                          "\"verifierKind\":\"zisk-plonk-v1.3.2-alpha\"}' > \"$out\"\n" % (argv_log, "44" * 20, "55" * 20, "66" * 20))
        script.chmod(0o755)
        loop = self.loop(self.argv("--keys-json", str(self.keys), "--deploy-verifier", "zisk",
                                   "--deploy-script", str(script), *self.TOOLS))
        self.fresh(loop, "0x" + "44" * 20)
        loop.ensure_deployment()
        d = json.loads((loop.live / "deployment.json").read_text())
        self.assertEqual((d["rangeVerifier"], d["verifier"], d["verifierKind"], d["ziskVerifier"]),
                         ("0x" + "44" * 20, "0x" + "55" * 20, "zisk-plonk-v1.3.2-alpha", "0x" + "66" * 20))
        self.assertNotIn("mockVerifier", d)
        args = argv_log.read_text().split("\n")
        for flag, want in (("--keys-json", str(self.keys)), ("--anchor-number", "10"), ("--chain-id", "100"),
                           ("--anchor-hash", "0x" + "aa" * 32), ("--kind", "zisk")):
            self.assertEqual(args[args.index(flag) + 1], want)

    def test_mock_deploy_records_verifier_kind_mock(self):
        loop = self.loop(self.argv(backend="mock"))
        self.fresh(loop, None)
        loop.load_keys = lambda: None
        loop.program_vk = loop.root_c = loop.recurser_vk = "0x" + "01" * 32
        loop.deploy_forge = lambda *_: ("0x" + "44" * 20, "0x" + "55" * 20, "mock", {})
        loop.ensure_deployment()
        d = json.loads((loop.live / "deployment.json").read_text())
        self.assertEqual((d["verifier"], d["verifierKind"]), ("0x" + "55" * 20, "mock"))


class TestModeTest(ZiskBase):
    """--mode test: starts at the head, skips failures, jumps to the head past --test-max-lag."""
    def tloop(self, *extra, driver=None):
        argv = self.argv("--mode", "test", "--test-max-lag", "30", *extra, backend="mock")
        if driver:
            argv += ["--driver", str(driver)]
        loop = self.loop(argv)
        loop.program_vk = loop.root_c = loop.recurser_vk = "0x" + "01" * 32
        loop.deployed = []

        def deploy_forge(anchor, ahash, aroot):
            rv = "0x%040x" % (0x100 + len(loop.deployed))
            loop.deployed.append((anchor, rv))
            return rv, "0x" + "55" * 20, "mock", {}
        loop.deploy_forge = deploy_forge

        def read_terminal():
            loop.terminal = loop.deployed[-1][0] if loop.deployed else None
            loop.terminal_hash = None if loop.terminal is None else "0x%064x" % loop.terminal
            loop.last_terminal_read = 0
            return loop.terminal
        loop.read_terminal = read_terminal
        return loop

    def head(self, loop, n):
        loop.tip = n
        loop.head_history.append((n - 2, "0x%064x" % (n - 2), "0x" + "bb" * 32))

    def anchor(self, loop, n):
        self.head(loop, n)
        self.assertTrue(loop.reanchor())
        loop.anchored_at = 0

    def test_refuses_public_settlement_and_remote_anvil(self):
        self.assertIn("needs --legs zisk,airbender", self.refused(self.zisk_argv(
            "--mode", "test", "--settle-chain", "sepolia")))
        self.assertIn("loopback --anvil-rpc", self.refused(self.argv(
            "--mode", "test", "--anvil-rpc", "http://rpc.invalid:8545", backend="mock")))
        self.assertIn("at least 1", self.refused(self.argv("--mode", "test", "--test-max-lag", "0", backend="mock")))
        self.assertEqual(z6m_live.parse_args(self.argv(backend="mock")).mode, "strict")

    def test_events_carry_the_mode_only_in_test_mode(self):
        loop = self.tloop()
        loop.loop_event("started")
        strict = self.loop(self.argv(backend="mock"))
        strict.loop_event("started")
        lines = [json.loads(l) for l in (loop.live / "events.jsonl").read_text().splitlines()]
        self.assertEqual(lines[0]["mode"], "test")
        self.assertNotIn("mode", lines[1])

    def test_lag_jump_reanchors_a_fresh_contract_and_records_the_gap(self):
        loop = self.tloop()
        self.anchor(loop, 52)
        self.assertEqual((loop.terminal, loop.rv), (50, "0x%040x" % 0x100))
        first = json.loads((loop.live / "deployment.json").read_text())["rangeVerifier"]
        for n in range(51, 61):
            loop.blocks[n] = {"hash": "0x%064x" % n, "parentHash": "0x%064x" % (n - 1), "provenAt": 0}
        loop.check_reorgs()
        self.assertEqual(loop.proven_head, 60)
        loop.tip = 90
        loop.check_lag(1e9)
        self.assertFalse(loop.need_anchor)
        loop.tip = 91
        loop.check_lag(1e9)
        self.assertTrue(loop.need_anchor)
        self.assertEqual((loop.terminal, loop.rv, loop.blocks, loop.jumps), (None, None, {}, 1))
        self.assertTrue(list((loop.live / "old").glob("deployment.*.json")))
        loop.next_job(1e9)
        loop.state = "proving"
        self.assertEqual(loop.compute_state(), "anchoring")
        self.anchor(loop, 100)
        self.assertEqual((loop.terminal, loop.proven_head), (98, 98))
        second = json.loads((loop.live / "deployment.json").read_text())
        self.assertNotEqual(second["rangeVerifier"], first)
        self.assertEqual(second["anchor"]["number"], 98)
        sk = [e for e in loop.emitted if e["status"] == "skipped"]
        self.assertEqual(len(sk), 1)
        self.assertEqual((sk[0]["from"], sk[0]["to"], sk[0]["blocks"], sk[0]["oldContract"]), (61, 98, 38, first))

    def aligned(self, *extra):
        return self.tloop("--range-align", "10", *extra)

    def feed(self, loop, n):
        """The head reaches block n; every block's history entry is kept, as the poller does."""
        loop.tip = n
        loop.head_history.append((n, "0x%064x" % n, "0x" + "bb" * 32))

    def test_range_align_rule(self):
        self.assertEqual(z6m_live.parse_args(self.argv("--range-align", "10", backend="mock")).range_align, 10)
        self.assertEqual(z6m_live.parse_args(self.argv("--range-align", "5", backend="mock")).range_align, 5)
        self.assertEqual(z6m_live.parse_args(self.argv(backend="mock")).range_align, 0)
        self.assertIn("must be 0 or divide", self.refused(self.argv("--range-align", "20", backend="mock")))
        self.assertIn("must be 0 or divide", self.refused(self.argv("--range-align", "-1", backend="mock")))

    def test_aligned_start_waits_for_a_multiple_and_records_the_gap(self):
        loop = self.aligned()
        for n in range(46, 62):
            self.feed(loop, n)
            if n >= 53:
                self.assertFalse(loop.reanchor())
        self.assertIn("divisible by 10", loop.last_error)
        self.assertEqual((loop.deployed, loop.anchor_base), ([], 51))
        self.feed(loop, 62)
        self.assertTrue(loop.reanchor())
        self.assertEqual((loop.terminal, loop.proven_head, loop.deployed[-1][0]), (60, 60, 60))
        sk = [e for e in loop.emitted if e["status"] == "skipped"]
        self.assertEqual(len(sk), 1)
        self.assertEqual((sk[0]["from"], sk[0]["to"], sk[0]["reason"], sk[0]["anchor"]), (52, 60, "range alignment", 60))
        self.assertIsNone(loop.anchor_base)
        self.assertEqual((loop.terminal + 1, loop.terminal + loop.a.range_size), (61, 70))

    def test_aligned_start_on_a_multiple_records_no_gap(self):
        loop = self.aligned()
        for n in range(48, 53):
            self.feed(loop, n)
        self.assertTrue(loop.reanchor())
        self.assertEqual(loop.terminal, 50)
        self.assertEqual([e for e in loop.emitted if e["status"] == "skipped"], [])

    def test_aligned_jump_reanchors_on_a_multiple_and_records_the_gap(self):
        loop = self.aligned()
        for n in range(48, 63):
            self.feed(loop, n)
        self.assertTrue(loop.reanchor())
        self.assertEqual(loop.terminal, 60)
        loop.proven_head = 65
        loop.jump("proven lag")
        self.assertIsNone(loop.anchor_base)
        for n in range(63, 105):
            self.feed(loop, n)
            if loop.reanchor():
                break
        self.assertEqual(loop.terminal, 70)
        sk = [e for e in loop.emitted if e["status"] == "skipped"][-1]
        self.assertEqual((sk["from"], sk["to"], sk["reason"]), (66, 70, "proven lag"))

    def test_align_zero_anchors_as_before(self):
        loop = self.tloop()
        self.anchor(loop, 52)
        self.assertEqual(loop.terminal, 50)
        self.assertEqual([e for e in loop.emitted if e["status"] == "skipped"], [])

    def test_no_lag_jump_during_the_grace_after_an_anchor(self):
        loop = self.tloop()
        self.anchor(loop, 52)
        loop.anchored_at = 1000.0
        loop.tip = 200
        loop.check_lag(1000.0 + 30 * 5.0 - 1)
        self.assertFalse(loop.need_anchor)
        loop.check_lag(1000.0 + 30 * 5.0)
        self.assertTrue(loop.need_anchor)

    def test_failed_range_from_the_fake_driver_is_skipped_not_retried(self):
        drv = self.dir / "fake_driver.sh"
        drv.write_text("#!/usr/bin/env bash\necho 'error: fake prover failed' >&2\nexit 1\n")
        drv.chmod(0o755)
        loop = self.tloop(driver=drv)
        self.anchor(loop, 52)
        loop.start_job("range", 51, 60)
        loop.job.proc.wait(10)
        loop.check_job()
        self.assertTrue(loop.need_anchor)
        self.assertEqual(loop.retry_at, {})
        failed = [e for e in loop.emitted if e["stage"] == "range" and e["status"] == "failed"]
        self.assertEqual(len(failed), 1)
        self.anchor(loop, 70)
        sk = [e for e in loop.emitted if e["status"] == "skipped"][-1]
        self.assertEqual((sk["from"], sk["to"]), (51, 68))
        self.assertIn("failed", sk["reason"])

    def test_failure_after_a_witness_was_replaced_is_a_reorg(self):
        loop = self.tloop()
        self.anchor(loop, 52)
        job = z6m_live.Job("range", 51, 60, 1, loop.store)
        job.log, job.started = self.dir / "none.log", time.time() - 5
        loop.dump = z6m_live.DumpTail(str(self.dir / "index.jsonl"))
        with open(self.dir / "index.jsonl", "w") as f:
            f.write(json.dumps({"block": 55, "hash": "0x" + "aa" * 32}) + "\n")
        loop.dump.refresh()
        with open(self.dir / "index.jsonl", "a") as f:
            f.write(json.dumps({"block": 55, "hash": "0x" + "bb" * 32}) + "\n")
        loop.fail_job(job, 1, error="server range failed: blocks 51..55 failed: guest executor exit_nonzero")
        failed = [e for e in loop.emitted if e["stage"] == "range" and e["status"] == "failed"][-1]
        self.assertTrue(failed["error"].startswith("reorg_detected: block 55 was replaced (0x" + "aa" * 32))

    def test_strict_failure_still_retries(self):
        loop = self.loop(self.argv(backend="mock"))
        job = z6m_live.Job("range", 51, 60, 1, loop.store)
        job.log = self.dir / "none.log"
        loop.fail_job(job, 1, error="boom")
        self.assertIn(("range", 51), loop.retry_at)
        self.assertFalse(loop.need_anchor)

    def test_halt_and_drop_jump_instead_of_stopping(self):
        loop = self.tloop()
        self.anchor(loop, 52)
        loop.halt("contract terminal conflict")
        self.assertFalse(loop.halted)
        self.assertTrue(loop.need_anchor)
        self.anchor(loop, 60)
        job = z6m_live.Job("range", 59, 68, 1, loop.store)
        loop.drop_range(job, "terminal moved")
        self.assertTrue(loop.need_anchor)

    def test_restart_records_the_blocks_since_the_last_run(self):
        loop = self.tloop()
        (loop.live / "status.json").write_text(json.dumps({"mode": "test", "provenHead": 40, "rangeVerifier": "0x" + "11" * 20}))
        loop.restart_skip()
        self.anchor(loop, 52)
        sk = [e for e in loop.emitted if e["status"] == "skipped"]
        self.assertEqual((sk[0]["from"], sk[0]["to"], sk[0]["reason"], sk[0]["oldContract"]), (41, 50, "restart", "0x" + "11" * 20))
        strict = self.tloop()
        (strict.live / "status.json").write_text(json.dumps({"provenHead": 40}))
        strict.restart_skip()
        self.assertIsNone(strict.jump_info)

    def test_restart_does_not_resume_the_old_deployment(self):
        loop = self.tloop()
        (loop.live / "deployment.json").write_text(json.dumps({"chainId": 31337, "rangeVerifier": "0x" + "11" * 20}))
        loop.retire_deployment()
        self.assertFalse((loop.live / "deployment.json").exists())
        self.anchor(loop, 52)
        self.assertEqual(loop.rv, "0x%040x" % 0x100)


class RetryReorgTest(ZiskBase):
    """--test-retry-reorg: a range read across a one-block reorg runs again on the same contract."""
    DRIVER = """#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
store, f, t = a[a.index("--store") + 1], int(a[a.index("--from") + 1]), int(a[a.index("--to") + 1])
runs = int(open(%(state)r).read()) + 1 if os.path.exists(%(state)r) else 1
open(%(state)r, "w").write(str(runs))
if runs <= %(fails)d:
    with open(%(index)r, "a") as fh:
        fh.write(json.dumps({"block": 55, "hash": "0x%%064x" %% (0xbb00 + runs)}) + "\\n")
    sys.stderr.write("error: server range failed: blocks 51..55 failed: guest executor exit_nonzero\\n")
    sys.exit(1)
d = os.path.join(store, "100", "ranges", "%%d-%%d" %% (f, t))
os.makedirs(d, exist_ok=True)
json.dump({"publicValues": "0x", "isAggregate": True}, open(os.path.join(d, "calldata.json"), "w"))
"""

    def rloop(self, fails, *extra):
        dump = self.dir / "dump"
        dump.mkdir(exist_ok=True)
        with open(dump / "index.jsonl", "w") as f:
            for n in range(45, 61):
                f.write(json.dumps({"block": n, "hash": "0x%064x" % n}) + "\n")
                (dump / ("%d.mfbd" % n)).write_bytes(b"MFBD")
        drv = self.dir / "fake_driver.py"
        drv.write_text(self.DRIVER % {"state": str(self.dir / "runs"), "fails": fails, "index": str(dump / "index.jsonl")})
        drv.chmod(0o755)
        loop = self.loop(self.zisk_argv("--prover-url", "http://127.0.0.1:9", "--range-job", "--mode", "test", "--witness-source",
                                        "dump", "--dump-dir", str(dump), "--elf-sha256", hashlib.sha256(b"block").hexdigest(),
                                        "--driver", str(drv), *extra))
        loop.load_keys()
        loop.dump.refresh()
        loop.deployed, loop.settled = [], []

        def deploy_forge(anchor, ahash, aroot):
            loop.deployed.append(anchor)
            return "0x%040x" % (0x100 + len(loop.deployed)), "0x" + "55" * 20, "zisk", {}
        loop.deploy_forge = deploy_forge

        def read_terminal():
            loop.terminal = loop.deployed[-1]
            loop.terminal_hash, loop.last_terminal_read = "0x%064x" % loop.terminal, 0
            return loop.terminal
        loop.read_terminal = read_terminal
        loop.settle_job = lambda job: loop.settled.append((job.name, job.attempt, loop.rv))
        loop.tip = 52
        loop.head_history.append((50, "0x%064x" % 50, "0x" + "bb" * 32))
        self.assertTrue(loop.reanchor())
        loop.anchored_at = time.time()
        return loop

    def run_range(self, loop):
        loop.next_job(time.time())
        self.assertIsNotNone(loop.job)
        loop.job.proc.wait(20)
        loop.check_job()

    def test_reorg_retry_keeps_the_contract_and_attempt_two_settles(self):
        loop = self.rloop(1, "--test-retry-reorg", "1")
        rv = loop.rv
        self.run_range(loop)
        self.assertFalse(loop.need_anchor)
        rt = [e for e in loop.emitted if e["stage"] == "range" and e["status"] == "retrying"]
        self.assertEqual(len(rt), 1)
        self.assertEqual((rt[0]["attempt"], rt[0]["block"], rt[0]["oldHash"], rt[0]["hash"]),
                         (2, 55, "0x%064x" % 55, "0x%064x" % 0xbb01))
        self.assertIn("reorg_detected", rt[0]["reason"])
        self.run_range(loop)
        self.assertEqual(loop.settled, [("51-60", 2, rv)])
        self.assertEqual((loop.deployed, loop.jumps), ([50], 0))
        self.assertEqual([e for e in loop.emitted if e["status"] == "skipped"], [])

    def test_retry_waits_for_the_replacement_witness(self):
        loop = self.rloop(0, "--test-retry-reorg", "1")
        job = z6m_live.Job("range", 51, 60, 1, loop.store)
        job.log = self.dir / "none.log"
        loop.attempts[("range", 51)] = 1
        loop.fail_job(job, 1, error="reorg_detected: block 60 is now 0x%064x; rerun to prove the new chain" % 0xcc)
        self.assertFalse(loop.need_anchor)
        started = []
        loop.start_job = lambda kind, f, t: started.append((kind, f, t))
        loop.next_job(time.time())
        self.assertEqual(started, [])
        with open(self.dir / "dump" / "index.jsonl", "a") as f:
            f.write(json.dumps({"block": 60, "hash": "0x%064x" % 0xcc}) + "\n")
        loop.next_job(time.time())
        self.assertEqual(started, [("range", 51, 60)])

    def test_retries_used_up_then_jump(self):
        loop = self.rloop(5, "--test-retry-reorg", "1")
        self.run_range(loop)
        self.assertFalse(loop.need_anchor)
        self.run_range(loop)
        self.assertTrue(loop.need_anchor)
        self.assertEqual(loop.jumps, 1)

    def test_default_keeps_the_jump(self):
        loop = self.rloop(1)
        self.assertEqual(loop.a.test_retry_reorg, 0)
        self.run_range(loop)
        self.assertTrue(loop.need_anchor)
        self.assertEqual([e for e in loop.emitted if e["status"] == "retrying"], [])

    def test_other_failures_still_jump(self):
        loop = self.rloop(0, "--test-retry-reorg", "3")
        job = z6m_live.Job("range", 51, 60, 1, loop.store)
        job.log = self.dir / "none.log"
        loop.fail_job(job, 1, error="server range failed: verify of block 55 failed")
        self.assertTrue(loop.need_anchor)

    def test_airbender_leg_forgets_the_range_and_drops_a_late_reply(self):
        import airbender_leg
        svc = FakeAirbenderService(self)
        d = Path(self.tmp.name)
        for n in (5, 6):
            (d / ("%d.mfbd" % n)).write_bytes(mfbd(n))
        leg = airbender_leg.AirbenderLeg(svc.url, str(d), AB_SHA, AB_VK, lambda *a, **k: None, {5: "0x05", 6: "0x06"}.get,
                                         start=False)
        leg.want(5, 6)
        leg.step()
        old = leg.get(5, 6)
        leg.reset(5, 6)
        self.assertIsNone(leg.get(5, 6))
        leg.want(5, 6)
        leg.poll(5, 6, old, leg.stamp(old))
        self.assertEqual(leg.get(5, 6)["state"], "waiting")
        leg.step()
        self.assertEqual(len(svc.posts), 2)
        leg.step()
        self.assertEqual(leg.get(5, 6)["state"], "done")


class ResumeTest(ZiskBase):
    """--test-resume: a restart keeps the recorded contract when it fits and is within the lag."""
    RV = "0x" + "11" * 20
    tloop, head = TestModeTest.tloop, TestModeTest.head

    def resume_loop(self, *extra, tip=70, terminal=60):
        loop = self.tloop("--test-resume", *extra)
        (loop.live / "deployment.json").write_text(json.dumps({
            "chainId": 31337, "chain": "gnosis", "sourceChainId": 100, "backend": "mock", "rangeVerifier": self.RV,
            "verifier": "0x" + "55" * 20, "verifierKind": "mock", "anchor": {"number": 50}}))
        (loop.live / "status.json").write_text(json.dumps({"mode": "test", "provenHead": 64, "rangeVerifier": self.RV}))
        loop.restart_skip()
        loop.onchain = {"poster": "0x" + "00" * 19 + "aa", "terminal": terminal, "hash": "0x%064x" % terminal,
                        "root": "0x" + "66" * 32, "keys": ("0x" + "01" * 32,) * 3}
        loop.read_anvil_contract = lambda c: dict(loop.onchain)
        for n in (terminal, terminal + 1):
            (self.dir / str(n)).mkdir(exist_ok=True)
            (self.dir / str(n) / "block.json").write_text(json.dumps({"number": hex(n), "hash": "0x%064x" % n}))
        self.head(loop, tip)
        return loop

    def test_resume_keeps_the_contract_within_the_lag(self):
        loop = self.resume_loop()
        loop.ensure_deployment()
        loop.record_skip()
        self.assertEqual((loop.rv, loop.terminal, loop.terminal_hash, loop.deployed), (self.RV, 60, "0x%064x" % 60, []))
        ev = [e for e in loop.emitted if e["status"] == "resumed"]
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0]["contract"], ev[0]["terminal"], ev[0]["blocksLost"], ev[0]["reproved"]), (self.RV, 60, 0, 4))
        self.assertEqual([e for e in loop.emitted if e["status"] == "skipped"], [])
        self.assertTrue((loop.live / "deployment.json").exists())

    def refused_resume(self, loop, why):
        loop.ensure_deployment()
        self.assertEqual(len(loop.deployed), 1)
        self.assertNotEqual(loop.rv, self.RV)
        warn = [e for e in loop.emitted if e["status"] == "warning" and "not resuming" in e.get("message", "")]
        self.assertEqual(len(warn), 1)
        self.assertIn(why, warn[0]["message"])
        self.assertEqual(json.loads((loop.live / "deployment.json").read_text())["rangeVerifier"], loop.rv)
        self.assertTrue(list((loop.live / "old").glob("deployment.*.json")))

    def test_resume_redeploys_beyond_the_lag(self):
        self.refused_resume(self.resume_loop(tip=91), "over --test-max-lag 30")

    def test_resume_redeploys_when_keys_differ(self):
        loop = self.resume_loop()
        loop.onchain["keys"] = ("0x" + "02" * 32,) * 3
        self.refused_resume(loop, "legs or keys differ")

    def test_resume_redeploys_on_a_fresh_anvil(self):
        loop = self.resume_loop()
        cast = loop.cast
        loop.cast = lambda *a, **k: "0x" if a[0] == "code" else cast(*a, **k)
        self.refused_resume(loop, "no code at")

    def test_resume_redeploys_after_a_reorg_of_the_terminal(self):
        loop = self.resume_loop()
        loop.onchain["hash"] = "0x" + "ee" * 32
        self.refused_resume(loop, "the source has")

    def test_resume_waits_for_the_head(self):
        loop = self.resume_loop()
        loop.tip = None
        with self.assertRaises(z6m_live.ResumeWait):
            loop.ensure_deployment()
        self.head(loop, 70)
        loop.ensure_deployment()
        self.assertEqual(loop.rv, self.RV)

    def test_resume_is_off_by_default_and_in_strict_mode(self):
        self.assertFalse(self.tloop().resume)
        self.assertFalse(self.loop(self.argv("--test-resume", backend="mock")).resume)


class LagGrowthTest(ZiskBase):
    """The proven lag warning: a range job's sawtooth is not growth."""
    def lag_loop(self, *extra):
        loop = self.loop(self.zisk_argv("--mode", "test", "--chain-block-time-s", "5", *extra))
        loop.tip, loop.terminal = 100, 90
        return loop

    def saw(self, loop, base_old, base_new):
        """A 4..14 sawtooth over 10 minutes; the newer half starts base_new - base_old higher."""
        for i in range(61):
            t = 1000.0 + 10 * i
            loop.lags = lambda i=i: ((base_old if i < 30 else base_new) + (i * 2) % 11, 0)
            loop.update_behind(t)
        return [e["message"] for e in loop.emitted if e["status"] == "warning" and "growing" in e.get("message", "")]

    def test_range_job_sawtooth_noise_is_not_growth(self):
        loop = self.lag_loop("--prover-url", "http://127.0.0.1:9", "--range-job")
        self.assertEqual(self.saw(loop, 4, 4), [])
        self.assertEqual(self.saw(self.lag_loop("--prover-url", "http://127.0.0.1:9", "--range-job"), 4, 7), [])

    def test_range_job_growth_of_half_a_range_warns(self):
        loop = self.lag_loop("--prover-url", "http://127.0.0.1:9", "--range-job")
        msgs = self.saw(loop, 4, 9)
        self.assertEqual(len(msgs), 1)
        self.assertNotIn("no timing data", msgs[0])
        self.assertTrue(msgs[0].endswith("over the newer half."), msgs[0])

    def test_block_jobs_keep_the_two_block_rule(self):
        self.assertEqual(len(self.saw(self.lag_loop(), 4, 6)), 1)

    def test_range_recommendation_uses_the_range_work(self):
        loop = self.lag_loop("--prover-url", "http://127.0.0.1:9", "--range-job", "--range-size", "10")
        self.assertEqual(loop.recommend(), "")
        job = z6m_live.Job("range", 91, 100, 1, loop.store)
        job.work = {"foldMs": 3000, "wrapMs": 4000}
        now = time.time()
        loop.blocks = {n: {"hash": "0x%064x" % n, "timestamp": now - 20 - 5 * (100 - n)} for n in range(91, 101)}
        loop.finish_range(job, None, None)
        rec = loop.recommend()
        self.assertIn("a 10-block range is proved 20 s after its last block (fold 3 s, wrap 4 s) against 50 s", rec)
        self.assertIn("40% of one sequential driver; proving capacity is not the limit", rec)


class RetentionTests(unittest.TestCase):
    def test_broadcast_and_remote_work_are_pruned(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            logs, bc = d / "logs", d / "logs" / "x.broadcast" / "S.s.sol" / "31337"
            remote = d / "chain" / "work" / "remote"
            bc.mkdir(parents=True)
            remote.mkdir(parents=True)
            for i in range(z6m_live.BROADCAST_KEEP_FILES + 5):
                f = bc / ("run-%d.json" % i)
                f.write_text("{}")
                os.utime(f, (1000 + i, 1000 + i))
            (bc / "run-latest.json").write_text("{}")
            (remote / "block-100.proof.bin").write_text("x")
            (remote / "wrap-190-199.snark").write_text("x")
            (remote / "block-500.proof.bin").write_text("x")
            me = types.SimpleNamespace(logs=logs, terminal=300, chain_dir=lambda: d / "chain",
                                       a=types.SimpleNamespace(backend="zisk"))
            z6m_live.Loop.prune_broadcast(me)
            z6m_live.Loop.prune_store(me)
            names = sorted(f.name for f in bc.iterdir())
            self.assertEqual(len(names), z6m_live.BROADCAST_KEEP_FILES + 1)
            self.assertIn("run-latest.json", names)
            self.assertNotIn("run-0.json", names)
            self.assertEqual(sorted(f.name for f in remote.iterdir()), ["block-500.proof.bin"])


if __name__ == "__main__":
    unittest.main()


AB_VK = "0x" + "46" * 32
AB_SHA = "ab" * 32


def mfbd(n):
    body = b"B%d" % n
    return b"MFBD" + (1).to_bytes(4, "little") + (1).to_bytes(8, "little") + body


class FakeAirbenderService:
    """The proving service's Airbender range job: POST /v1/program, GET /v1/jobs/{id}, /result."""

    def __init__(self, test, pv="0x" + "77" * 256, vk=AB_VK, refuse=None, fail=False):
        import http.server
        import threading
        svc = self
        self.posts, self.pv, self.vk, self.refuse, self.fail = [], pv, vk, refuse, fail

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, body):
                b = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                svc.posts.append((self.path, body))
                if svc.refuse:
                    return self.reply(400, {"error": svc.refuse})
                self.reply(202, {"jobId": "j%d" % len(svc.posts), "state": "queued"})

            def do_GET(self):
                if self.path.endswith("/result"):
                    return self.reply(200, {"programVk": svc.vk, "publicValues": svc.pv, "proofBytes": "0xc0de", "proveMs": 30000,
                                            "cycles": 100, "blocks": 2, "calldataBytes": 2, "tool": "fake", "real": False})
                if svc.fail:
                    return self.reply(200, {"state": "failed", "error": "fake airbender failed", "gpu": 1})
                self.reply(200, {"state": "done", "gpu": 1, "stageMs": {"l1Wrap": 13}})

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        test.addCleanup(self.srv.shutdown)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]


class AirbenderLegTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dump = Path(self.tmp.name)
        for n in (5, 6):
            (self.dump / ("%d.mfbd" % n)).write_bytes(mfbd(n))
        self.events = []

    def leg(self, svc, hashes=None):
        import airbender_leg
        hs = {5: "0x05", 6: "0x06"} if hashes is None else hashes
        return airbender_leg.AirbenderLeg(svc.url, str(self.dump), AB_SHA, AB_VK, lambda *a, **k: self.events.append((a, k)),
                                          hs.get, max_blocks=20, start=False)

    def test_envelope_frames_k_bundles(self):
        import airbender_leg
        env = airbender_leg.frame_envelope([mfbd(5), mfbd(6)])
        self.assertEqual(env[:16], b"MFBD" + (1).to_bytes(4, "little") + (2).to_bytes(8, "little"))
        self.assertEqual(env[16:], b"B5" + b"\0" * 6 + b"B6" + b"\0" * 6)
        with self.assertRaises(ValueError):
            airbender_leg.frame_envelope([b"MFBD" + (1).to_bytes(4, "little") + (2).to_bytes(8, "little") + b"x"])

    def test_range_is_submitted_once_every_witness_is_in_and_kept_when_done(self):
        svc = FakeAirbenderService(self)
        leg = self.leg(svc, hashes={5: "0x05"})
        leg.want(5, 6)
        leg.step()
        self.assertEqual(svc.posts, [])
        leg.hashes = {5: "0x05", 6: "0x06"}.get
        leg.step()
        self.assertEqual(svc.posts[0][0], "/v1/program?prover=airbender&elfSha256=0x" + AB_SHA)
        self.assertEqual(int.from_bytes(svc.posts[0][1][8:16], "little"), 2)
        leg.step()
        r = leg.get(5, 6)
        self.assertEqual((r["state"], r["publicValues"], r["proof"], r["gpu"]), ("done", svc.pv, "0xc0de", 1))
        self.assertEqual([a[1] for a, _ in self.events], ["submitted", "done"])

    def test_refused_failed_or_foreign_proofs_fail_the_range(self):
        for kw, want in (({"refuse": "too many blocks"}, "submit refused"), ({"fail": True}, "fake airbender failed"),
                         ({"vk": "0x" + "99" * 32}, "program key"), ({"pv": "0x1234"}, "256-byte")):
            leg = self.leg(FakeAirbenderService(self, **kw))
            leg.want(5, 6)
            leg.step()
            leg.step()
            self.assertEqual(leg.get(5, 6)["state"], "failed", kw)
            self.assertIn(want, leg.get(5, 6)["error"])
            leg.forget(5, 6)
            self.assertIsNone(leg.get(5, 6))

    def test_clear_drops_results_of_the_old_epoch(self):
        svc = FakeAirbenderService(self)
        leg = self.leg(svc)
        leg.want(5, 6)
        leg.step()
        r = leg.get(5, 6)
        leg.clear()
        leg.want(5, 6)
        leg.poll(5, 6, r, 0)
        self.assertEqual(leg.get(5, 6)["state"], "waiting")


class TwoOfTwoTest(ZiskBase):
    def two_argv(self, *extra):
        dump = self.dir / "dump"
        dump.mkdir(exist_ok=True)
        (dump / "index.jsonl").touch()
        return self.argv("--keys-json", str(self.keys), *self.TOOLS, "--prover-url", "http://127.0.0.1:9", "--range-job",
                         "--witness-source", "dump",
                              "--dump-dir", str(dump), "--elf-sha256", hashlib.sha256(b"block").hexdigest(),
                              "--deploy-verifier", "zisk", *extra)

    LEGS = ("--legs", "zisk,airbender", "--airbender-program-vk", AB_VK, "--airbender-elf-sha256", AB_SHA)

    def two_loop(self, *extra):
        loop = self.loop(self.two_argv(*self.LEGS, *extra))
        loop.ab.stop()
        self.addCleanup(loop.ab_events.close)
        loop.load_keys()
        return loop

    def test_two_legs_need_the_range_job_pins_and_size(self):
        self.assertIn("--airbender-program-vk", self.refused(self.two_argv("--legs", "zisk,airbender")))
        self.assertIn("needs --range-job", self.refused(self.zisk_argv(*self.LEGS)))
        self.assertIn("over --airbender-max-blocks", self.refused(self.two_argv(*self.LEGS, "--range-size", "12",
                                                                                "--airbender-max-blocks", "10")))
        self.assertEqual(z6m_live.parse_args(self.two_argv()).legs, "zisk")

    def settle_loop(self, ab_state, pv="0x" + "77" * 256, ready_ago=5):
        loop = self.two_loop("--mode", "test")
        job = z6m_live.Job("range", 5, 6, 1, loop.store)
        job.hashes = {5: "0x05", 6: "0x06"}
        loop.blocks = {5: {"hash": "0x05"}, 6: {"hash": "0x06"}}
        loop.anvil_guard = loop.set_anvil = lambda *a: None
        loop.read_terminal = lambda: 4
        loop.poll_head = loop.settle_ready = lambda *a: True
        loop.wrap_tags = lambda job: {}
        state = {"f": 5, "t": 6, "state": ab_state, "publicValues": pv, "proof": "0xc0de", "gpu": 1, "proveMs": 30000,
                 "jobMs": 31000, "doneAt": 0, "readyAt": time.time() - ready_ago, "jobId": "j1", "error": "boom"}
        loop.ab = types.SimpleNamespace(get=lambda f, t: dict(state), want=lambda f, t: None, forget=lambda f, t: None,
                                        clear=lambda: None, summary=lambda: [])
        loop.failed = []
        loop.fail_job = lambda job, rc, error=None: loop.failed.append(error)
        return loop, job

    def test_settlement_waits_for_the_airbender_leg_and_fails_with_it(self):
        loop, job = self.settle_loop("running")
        loop.settle_job(job)
        self.assertIs(loop.pending, job)
        self.assertEqual(loop.emitted[-1]["waitingFor"], "airbender")
        loop, job = self.settle_loop("failed")
        loop.settle_job(job)
        self.assertIn("airbender leg: boom", loop.failed[0])
        loop, job = self.settle_loop("running", ready_ago=601)
        loop.settle_job(job)
        self.assertIn("no range proof 600 s", loop.failed[0])

    def test_both_wraps_go_to_the_multi_contract_with_matching_public_values(self):
        import ethtx
        loop, job = self.settle_loop("done")
        sent = []
        topic = "0x60be8f266e0335c62521b62dec8d655fe4add5d6e6053f090d89043305897116"

        def send_tx(to, data, gas=None):
            sent.append((to, data))
            return {"status": "0x1", "transactionHash": "0x" + "aa" * 32, "gasUsed": "0x10",
                    "logs": [{"topics": [topic], "data": "0x" + "00" * 96 + "%064x" % 3 + "00" * 32}]}
        loop.send_tx, loop.rv = send_tx, "0x" + "dd" * 20
        cd = {"publicValues": "0x" + "77" * 256, "isAggregate": True}
        rc = loop.settle_two(job, cd, "0xbeef", loop.ab.get(5, 6))
        self.assertEqual(sent[0], ("0x" + "dd" * 20, ethtx.submit_multi_calldata(
            ethtx.hexb(cd["publicValues"]), [ethtx.hexb("0xbeef"), ethtx.hexb("0xc0de")], 1)))
        self.assertEqual(rc["verifiedLegs"], 3)
        with self.assertRaisesRegex(RuntimeError, "public values differ"):
            loop.settle_two(job, dict(cd, publicValues="0x" + "78" * 256), "0xbeef", loop.ab.get(5, 6))

    def test_airbender_events_are_rotated_like_the_loop_events(self):
        loop = self.two_loop()
        path = loop.live / "airbender_events.jsonl"
        loop.emit_ab("block", "done", 5, 6)
        with unittest.mock.patch.object(z6m_live, "EVENTS_ROTATE_BYTES", 1000), \
                unittest.mock.patch.object(z6m_live, "EVENTS_KEEP_BYTES", 400):
            for i in range(30):
                loop.emit_ab("block", "done", 5, 6, note="x" * 40 + str(i))
            big = path.stat().st_size
            loop.rotate_events()
            self.assertLess(path.stat().st_size, big)
            self.assertLessEqual(path.stat().st_size, 400)
            loop.emit_ab("wrap", "done", 5, 6)
        rows = [json.loads(x) for x in path.read_text().splitlines()]
        self.assertEqual(rows[-1]["stage"], "wrap")

    def test_airbender_proof_lands_in_its_own_prover_feed(self):
        loop = self.two_loop()
        loop.dump.hashes.update({5: "0x05", 6: "0x06"})
        loop.emit_leg("airbender", "done", range="5-6", **{"from": 5, "to": 6}, proveMs=30000, cycles=100, gpu=1, jobId="j1",
                      real=True, tool="z6m_prover_airbender")
        rows = [json.loads(x) for x in (loop.live / "airbender_events.jsonl").read_text().splitlines()]
        self.assertEqual([(r["stage"], r.get("block")) for r in rows], [("block", 5), ("block", 6), ("wrap", None)])
        self.assertEqual((rows[0]["proofFirst"], rows[0]["proofLast"], rows[0]["prover"]), (5, 6, "airbender"))
        self.assertEqual(rows[2]["range"], "5-6")
        loop.write_status()
        st = json.loads((loop.live / "status.json").read_text())
        self.assertEqual((st["legs"], st["threshold"]), (["zisk", "airbender"], 2))

    def test_batched_airbender_proof_writes_a_batch_event_per_batch(self):
        loop = self.two_loop()
        loop.dump.hashes.update({n: "0x%02x" % n for n in range(11, 21)})
        pvs = ["0x" + "%02x" % i * 256 for i in (1, 2, 3)]
        batches = [{"from": 11, "to": 14, "jobId": "j1", "publicValues": pvs[1], "proveMs": 7, "cycles": 40},
                   {"from": 15, "to": 20, "jobId": "j2", "publicValues": pvs[2], "proveMs": 9, "cycles": 60}]
        loop.emit_leg("airbender", "done", range="11-20", **{"from": 11, "to": 20}, proveMs=30000, jobId="j2", real=True,
                      tool="t", publicValues=pvs[0], batches=batches)
        rows = [json.loads(x) for x in (loop.live / "airbender_events.jsonl").read_text().splitlines()]
        done = [r for r in rows if r["stage"] == "batch" and r["status"] == "done"]
        self.assertEqual([(r["from"], r["to"], r["remoteJob"], r["publicValues"]) for r in done],
                         [(11, 14, "j1", pvs[1]), (15, 20, "j2", pvs[2])])
        blocks = [r for r in rows if r["stage"] == "block"]
        self.assertEqual(len(blocks), 10)
        for r in blocks:
            span = (11, 14) if r["block"] <= 14 else (15, 20)
            self.assertEqual((r["proofFirst"], r["proofLast"], r["rangeFirst"], r["rangeLast"]), span + (11, 20))
        wrap = rows[-1]
        self.assertEqual((wrap["stage"], wrap["status"], wrap["publicValues"], wrap["aggregated"], wrap["batchJobs"]),
                         ("wrap", "done", pvs[0], True, ["j1", "j2"]))


class PublicTestModeTest(TwoOfTwoTest):
    """Test mode on a public chain: one Multi per anchor over reused legs; posts queue, the local terminal moves on."""
    REUSE = {k: "0x%040x" % (i + 1) for i, k in enumerate(("ziskVerifier", "ziskAdapter", "airbenderSetupData",
                                                            "airbenderRegistry", "airbenderWrapVerifier", "airbenderAdapter"))}

    def pub_argv(self, *extra, chain="local"):
        dump = self.dir / "dump"
        dump.mkdir(exist_ok=True)
        (dump / "index.jsonl").touch()
        key = self.dir / "poster.key"
        key.write_text("00" * 32)
        key.chmod(0o600)
        reuse = self.dir / "reuse.json"
        reuse.write_text(json.dumps(self.REUSE))
        return self.argv("--keys-json", str(self.keys), *self.TOOLS, "--prover-url", "http://127.0.0.1:9", "--range-job",
                         "--witness-source", "dump", "--dump-dir", str(dump), "--elf-sha256", hashlib.sha256(b"block").hexdigest(),
                         *self.LEGS, "--mode", "test", "--settle-chain", chain, "--settle-rpc", "http://127.0.0.1:9",
                         "--poster-key-file", str(key), "--settle-reuse", str(reuse), *extra)

    def test_public_test_mode_config(self):
        a = z6m_live.parse_args(self.pub_argv())
        self.assertEqual((a.mode, a.settle_chain, a.settle_reuse_map["airbenderAdapter"]), ("test", "local", "0x" + "0" * 39 + "6"))
        self.assertIn("drop --settle-contract", self.refused(self.pub_argv("--settle-contract", "0x" + "cc" * 20)))
        self.assertIn("is local only", self.refused(self.pub_argv("--settle-rpc", "http://rpc.invalid:8545")))
        reuse = self.dir / "bad.json"
        reuse.write_text(json.dumps(dict(self.REUSE, airbenderAdapter="0x12")))
        self.assertIn("airbenderAdapter", self.refused(self.pub_argv("--settle-reuse", str(reuse))))
        self.assertIn("needs --legs", self.refused(self.zisk_argv("--mode", "test", "--settle-chain", "local")))

    def pub_loop(self):
        loop = self.loop(self.pub_argv())
        loop.ab.stop()
        self.addCleanup(loop.ab_events.close)
        loop.load_keys()
        self.assertIsNone(loop.settle)
        loop.pub.emit = loop.emit
        loop.pub.check = lambda: {"airbenderRootC": "0x" + "ee" * 32}
        loop.pub.address = lambda: "0x" + "aa" * 20
        loop.pub.start = lambda: None
        loop.check_airbender_server = lambda: None
        return loop

    def anchor(self, loop, n, reason=None):
        loop.tip = n
        loop.head_history.append((n - 2, "0x%064x" % (n - 2), "0x" + "bb" * 32))
        loop.jump_info = {"reason": reason} if reason else None
        loop.ensure_deployment()

    def test_start_and_jump_deploy_nothing_and_drop_old_posts(self):
        loop = self.pub_loop()
        loop.pub.deploy = lambda *a: self.fail("deployed before a range was ready")
        self.anchor(loop, 12)
        self.assertEqual((list(loop.pub.q), loop.pub.epoch), ([], 1))
        self.assertEqual((loop.terminal, loop.read_terminal(), loop.terminal_hash), (10, 10, "0x%064x" % 10))
        loop.pub.post(loop.epoch, {"name": "11-20", "from": 11, "to": 20, "pv": "0x", "data": b""})
        loop.jump("proven lag 31 blocks exceeds 30")
        self.assertFalse((loop.live / "old").exists())
        self.anchor(loop, 52, loop.jump_info["reason"])
        self.assertEqual((list(loop.pub.q), loop.pub.epoch, loop.terminal), ([], 2, 50))
        self.assertIn("proven lag", [e for e in loop.emitted if e["status"] == "anchored"][-1]["message"])
        skipped = [e for e in loop.emitted if e["stage"] == "settle" and e["status"] == "skipped"]
        self.assertEqual((skipped[0]["range"], skipped[0]["skip"]), ("11-20", "abandoned"))

    def test_aligned_public_anchor_and_redeploy_land_on_multiples(self):
        loop = self.loop(self.pub_argv("--range-align", "10"))
        loop.ab.stop()
        self.addCleanup(loop.ab_events.close)
        loop.load_keys()
        loop.pub.emit = loop.emit
        loop.pub.check = lambda: {"airbenderRootC": "0x" + "ee" * 32}
        loop.pub.address = lambda: "0x" + "aa" * 20
        loop.pub.start = lambda: None
        loop.check_airbender_server = lambda: None

        def feed(n):
            loop.tip = n
            loop.head_history.append((n, "0x%064x" % n, "0x" + "bb" * 32))
        for n in range(48, 56):
            feed(n)
        with self.assertRaisesRegex(RuntimeError, "divisible by 10"):
            loop.ensure_deployment()
        for n in range(56, 63):
            feed(n)
        loop.ensure_deployment()
        loop.record_skip()
        self.assertEqual((list(loop.pub.q), loop.terminal), ([], 60))
        sk = [e for e in loop.emitted if e["status"] == "skipped"]
        self.assertEqual((sk[0]["from"], sk[0]["to"]), (54, 60))
        loop.proven_head = 62
        loop.jump("proven lag 31 blocks exceeds 30")
        for n in range(63, 73):
            feed(n)
        loop.ensure_deployment()
        loop.record_skip()
        self.assertEqual(loop.terminal, 70)
        sk = [e for e in loop.emitted if e["status"] == "skipped"][-1]
        self.assertEqual((sk["from"], sk["to"]), (63, 70))

    def test_restart_deploys_only_when_a_range_posts(self):
        old = "0x" + "77" * 20
        loop = self.pub_loop()
        (loop.live / "deployment.json").write_text(json.dumps({"chainId": loop.pub.chain_id, "poster": loop.pub.wallet,
                                                              "rangeVerifier": old, "anchor": {"number": 3}}))
        loop.pub.load_shown()
        deploys = []

        def deploy(anchor, reason, epoch):
            deploys.append(anchor["number"])
            loop.pub.contract = "0x" + "dd" * 20
            return loop.pub.contract
        loop.pub.deploy = deploy
        loop.pub.gate = lambda: None
        loop.pub.terminal = lambda c: (3, "0x" + "00" * 32)
        loop.pub.send = lambda epoch, data, to=None, create=None, what="": {"ok": True, "txHash": "0x" + "ab" * 32}
        loop.pub.verified_log = lambda tx: {"data": "0x" + "00" * 128}
        self.anchor(loop, 12)
        loop.write_status()
        self.assertEqual((deploys, json.loads((loop.live / "status.json").read_text())["rangeVerifier"]), ([], old))
        pv = bytearray(256)
        pv[12:20], pv[84:92] = (10).to_bytes(8, "little"), (20).to_bytes(8, "little")
        loop.pub.post_item({"kind": "post", "epoch": loop.epoch, "name": "11-20", "from": 11, "to": 20, "pv": bytes(pv),
                            "data": b"", "queuedAt": time.time(), "ab": {}, "store": str(self.dir)})
        loop.write_status()
        self.assertEqual((deploys, json.loads((loop.live / "status.json").read_text())["rangeVerifier"]), ([10], "0x" + "dd" * 20))

    def test_range_is_queued_and_the_local_terminal_moves_on(self):
        import ethtx
        import settle_public
        loop = self.pub_loop()
        self.anchor(loop, 6)
        loop.pub.q.clear()
        job = z6m_live.Job("range", 5, 6, 1, loop.store)
        job.hashes = {5: "0x%064x" % 5, 6: "0x%064x" % 6}
        loop.blocks = {5: {"hash": job.hashes[5]}, 6: {"hash": job.hashes[6]}}
        loop.poll_head = loop.settle_ready = lambda *a: True
        loop.wrap_tags = lambda job: {"real": True}
        pv = bytearray(256)
        pv[12:20], pv[20:52] = (4).to_bytes(8, "little"), bytes.fromhex("%064x" % 4)
        pv[84:92], pv[92:124], pv[124:156] = (6).to_bytes(8, "little"), bytes.fromhex(job.hashes[6][2:]), b"\x66" * 32
        pv = "0x" + pv.hex()
        loop.ab = types.SimpleNamespace(get=lambda f, t: {"state": "done", "publicValues": pv, "proof": "0xc0de", "jobId": "j1",
                                                          "real": True}, want=lambda f, t: None, forget=lambda f, t: None,
                                        clear=lambda: None, summary=lambda: [])
        cd = Path(loop.calldata_path(job))
        cd.parent.mkdir(parents=True, exist_ok=True)
        cd.write_text(json.dumps({"publicValues": pv, "proofBytes": "0xbeef", "isAggregate": True}))
        loop.terminal, loop.terminal_hash = 4, "0x%064x" % 4
        loop.settle_job(job)
        it = loop.pub.q[0]
        self.assertEqual((it["kind"], it["epoch"], it["name"], it["data"]), ("post", 1, "5-6", ethtx.submit_multi_calldata(
            ethtx.hexb(pv), [ethtx.hexb("0xbeef"), ethtx.hexb("0xc0de")], 1)))
        self.assertEqual((loop.terminal, loop.terminal_hash, loop.terminal_root), (6, job.hashes[6], "0x" + "66" * 32))
        self.assertEqual(settle_public.pv_fields(pv)["anchorNumber"], 4)
        st = [(e["stage"], e["status"]) for e in loop.emitted]
        self.assertIn(("settle", "queued"), st)
        self.assertIn(("range", "done"), st)
        loop.public_done(it, {"txHash": "0x" + "ab" * 32, "gasUsed": 4625304, "explorerUrl": None, "terminalHash": job.hashes[6]})
        rows = [json.loads(x) for x in (loop.live / "airbender_events.jsonl").read_text().splitlines()]
        self.assertEqual([(r["stage"], r["status"]) for r in rows], [("range", "done"), ("settle", "done")])
        self.assertEqual(rows[1]["txHash"], "0x" + "ab" * 32)
        loop.write_status()
        s = json.loads((loop.live / "status.json").read_text())
        self.assertEqual((s["settleChain"], s["settleChainId"], s["publicSettle"]["maxFeeWei"]), ("local", 31337, 5 * 10 ** 9))


class PublicResumeTest(ZiskBase):
    """--test-resume on a public chain: the recorded Multi is kept, no deploy is queued."""
    C = "0x" + "77" * 20
    REUSE, LEGS, pub_argv = PublicTestModeTest.REUSE, TwoOfTwoTest.LEGS, PublicTestModeTest.pub_argv

    def resume_pub(self, pending=0):
        loop = self.loop(self.pub_argv("--test-resume"))
        loop.ab.stop()
        self.addCleanup(loop.ab_events.close)
        loop.load_keys()
        loop.pub.emit = loop.emit
        loop.pub.check = lambda: {"airbenderRootC": "0x" + "ee" * 32}
        loop.pub.address = lambda: "0x" + "aa" * 20
        loop.pub.start = lambda: None
        loop.pub.ab_root, loop.pub.wallet = "0x" + "ee" * 32, "0x" + "aa" * 20
        loop.check_airbender_server = lambda: None
        loop.pub.keys.update(programVK=loop.program_vk, rootC=loop.root_c, recurserVK=loop.recurser_vk)
        (loop.live / "deployment.json").write_text(json.dumps({
            "chainId": loop.pub.chain_id, "settleChain": loop.pub.name, "rangeVerifier": self.C, "threshold": 2,
            "legs": ["zisk", "airbender"], "reused": loop.pub.reuse, "poster": loop.pub.wallet, "sourceChainId": 100,
            "airbender": {"programVK": AB_VK, "rootC": "0x" + "ee" * 32}, "anchor": {"number": 50}, "deployTx": "0x" + "dd" * 32}))
        loop.read_public_contract = lambda c: {"code": True, "legs": loop.pub.legs(), "threshold": 2, "legCount": 2,
                                               "poster": loop.pub.wallet, "chainId": 100, "terminal": 60, "hash": "0x%064x" % 60,
                                               "root": "0x" + "66" * 32, "pendingTxs": pending}
        loop.dump.hashes.update({60: "0x%064x" % 60, 61: "0x%064x" % 61})
        (self.dir / "dump" / "61.mfbd").write_bytes(b"MFBD")
        loop.tip = 70
        return loop

    def test_public_resume_keeps_the_multi_and_queues_no_deploy(self):
        loop = self.resume_pub()
        loop.ensure_deployment()
        self.assertEqual(list(loop.pub.q), [])
        self.assertEqual((loop.pub.contract, loop.pub.epoch, loop.terminal, loop.terminal_root), (self.C, loop.epoch, 60, "0x" + "66" * 32))
        self.assertEqual(loop.pub.snapshot()["contract"], self.C)
        ev = [e for e in loop.emitted if e["status"] == "resumed"][0]
        self.assertEqual((ev["contract"], ev["terminal"], ev["blocksLost"]), (self.C, 60, 0))

    def test_public_resume_waits_for_a_pending_tx_then_gives_up(self):
        loop = self.resume_pub(pending=1)
        for _ in range(z6m_live.RESUME_TRIES - 1):
            with self.assertRaisesRegex(RuntimeError, "still pending"):
                loop.ensure_deployment()
        loop.tip = 12
        loop.head_history.append((10, "0x%064x" % 10, "0x" + "bb" * 32))
        loop.ensure_deployment()
        self.assertEqual((list(loop.pub.q), loop.terminal), ([], 10))
