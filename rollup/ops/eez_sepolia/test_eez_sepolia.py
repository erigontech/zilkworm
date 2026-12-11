#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""EEZ Sepolia ops: keygen, fund guards, forge launcher, poster guard, script syntax."""
import argparse
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent.parent / "live"))
import ethlite  # noqa: E402
import ethtx  # noqa: E402
import fund  # noqa: E402
import gnosis_eez_poster as gp  # noqa: E402
import keygen  # noqa: E402
import poster_guard as pg  # noqa: E402
import settle_signer as ss  # noqa: E402

GWEI, ETH = 10 ** 9, 10 ** 18
KEY = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF
ADDR = ethlite.address_of_secret(KEY)


def signed(t, secret=KEY, chain=11155111, fee=GWEI // 100, gas=100000, value=0, blobs=0, bfee=1, wrap=False, prio=0):
    to = bytes(20)
    if t == 0:
        pre = [1, fee, gas, to, value, b""]
        d = ethlite.keccak256(ethlite.rlp_encode(pre + [chain, 0, 0]))
        r, s, rec = ethlite.sign_digest(secret, d, 12345)
        return "0x" + ethlite.rlp_encode(pre + [chain * 2 + 35 + rec, r, s]).hex()
    if t == 2:
        body = [chain, 1, prio, fee, gas, to, value, b"", []]
    else:
        body = [chain, 1, prio, fee, gas, to, value, b"", [], bfee, [bytes([1]) + bytes(31)] * blobs]
    d = ethlite.keccak256(bytes([t]) + ethlite.rlp_encode(body))
    r, s, rec = ethlite.sign_digest(secret, d, 12345)
    body = body + [rec, r, s]
    outer = [body, 1, [b"\1"] * blobs, [b"\2"] * blobs, [b"\3"] * blobs] if wrap else body
    return "0x" + (bytes([t]) + ethlite.rlp_encode(outer)).hex()


class Ethlite(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(ethlite.keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(ethlite.address_of_secret(1), "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")

    def test_rlp_roundtrip(self):
        x = [b"a" * 60, [b"", [b"\x01"]], b"\x7f"]
        self.assertEqual(ethlite.rlp_decode(ethlite.rlp_encode(x)), x)
        with self.assertRaises(ValueError):
            ethlite.rlp_decode(b"\xc3\x01")


class GnosisPoster(unittest.TestCase):
    def test_decode_submit_and_frame(self):
        pv = (b"GNV1" + (100).to_bytes(8, "little") + (10).to_bytes(8, "little") + b"\x01" * 32 + b"\x02" * 32 +
              (20).to_bytes(8, "little") + b"\x03" * 32 + b"\x04" * 32).ljust(256, b"\0")
        data = ethtx.submit_multi_calldata(pv, [b"z" * 70, b"a" * 33], 1)
        got_pv, proofs, mask = gp.decode_submit(data)
        self.assertEqual((got_pv, proofs, mask), (pv, [b"z" * 70, b"a" * 33], 1))
        fr = gp.frame_range(pv)
        self.assertEqual((fr["chainId"], fr["anchorNumber"], fr["terminalNumber"]), (100, 10, 20))
        self.assertEqual(fr["terminalStateRoot"], "0x" + "04" * 32)
        with self.assertRaises(ValueError):
            gp.decode_submit(b"\0" * 4 + data[4:])

    def test_root_is_abi_encoded_triple(self):
        h, s = "0x" + "11" * 32, "0x" + "22" * 32
        want = ethlite.keccak256((7).to_bytes(32, "big") + bytes.fromhex("11" * 32) + bytes.fromhex("22" * 32))
        self.assertEqual(gp.root(7, h, s), "0x" + want.hex())


class PruneRuns(unittest.TestCase):
    def test_keeps_latest_and_newest_runs(self):
        with tempfile.TemporaryDirectory() as d:
            for n in range(1, 31):
                (Path(d) / ("run-%d.json" % (n * 1000))).write_text("{}")
            (Path(d) / "post-latest.json").write_text("{}")
            gp.prune_runs(d)
            left = sorted(p.name for p in Path(d).iterdir())
            self.assertEqual(len(left), 21)
            self.assertIn("post-latest.json", left)
            self.assertNotIn("run-10000.json", left)
            self.assertIn("run-11000.json", left)
            gp.prune_runs(Path(d) / "missing")


class PosterFees(unittest.TestCase):
    def test_tip_follows_recent_blocks_with_a_floor(self):
        self.assertEqual(gp.pick_tip([2, 2, 7515, 200000, 120000, 1000000]), 200000)
        self.assertEqual(gp.pick_tip([2, 2, 2, 5000]), gp.TIP_FLOOR_WEI)
        self.assertEqual(gp.pick_tip([]), gp.TIP_FLOOR_WEI)
        self.assertEqual(gp.pick_tip([10 ** 9] * 3), 10 ** 9)  # choose_fees caps it
        self.assertEqual(gp.choose_fees(30000, gp.pick_tip([10 ** 9]))[1], gp.TIP_CAP_WEI)

    def test_bump_of_the_new_tip_stays_under_the_cap(self):
        self.assertEqual(gp.choose_fees(30000, 200000, prev=(260000, 200000)), (325001, 250001))
        self.assertEqual(gp.choose_fees(30000, 200000, prev=(20_000_000, 9_000_000)), (25_000_001, gp.TIP_CAP_WEI))
        self.assertIsNone(gp.choose_fees(30000, 200000, prev=(20_000_000, 9_500_000)))  # tip cap leaves under 10%

    def test_priced_like_the_standalone_poster(self):
        self.assertEqual(gp.choose_fees(311068, 2), (622138, 2))
        self.assertEqual(gp.choose_fees(311068, 0), (622137, 1))
        self.assertEqual(gp.choose_fees(10 ** 6, 10 ** 9), (2 * 10 ** 6 + 10 ** 7, 10 ** 7))  # tip capped
        self.assertEqual(gp.choose_fees(3 * 10 ** 7, 2), (gp.FEE_CAP_WEI, 2))  # max fee capped
        self.assertIsNone(gp.choose_fees(gp.FEE_CAP_WEI, 2))  # base fee at the cap: nothing fits

    def test_bump_raises_both_by_a_quarter_under_the_cap(self):
        self.assertEqual(gp.choose_fees(311068, 2, prev=(622138, 2)), (777673, 3))
        self.assertEqual(gp.choose_fees(10 ** 6, 2, prev=(10 ** 6 * 3, 10 ** 6)), (3_750_001, 1_250_001))
        self.assertEqual(gp.choose_fees(10 ** 6, 2, prev=(44_000_000, 2)), (gp.FEE_CAP_WEI, 3))
        self.assertIsNone(gp.choose_fees(10 ** 6, 2, prev=(48_000_000, 2)))  # under 10% room: wait

    def poster(self, results, nonces):
        class Rpc:
            def call(s, m, p, tries=4):
                if m == "eth_getTransactionCount":
                    return hex(nonces[0] if p[1] == "latest" else nonces[1])
                if m == "eth_getBlockByNumber":
                    return {"baseFeePerGas": hex(311068)}
                if m == "eth_feeHistory":
                    return {"reward": [["0x2"], ["0x30d40"], ["0x30d40"]]}
                raise AssertionError(m)
        po = gp.Poster.__new__(gp.Poster)
        d = tempfile.mkdtemp()
        po.a = argparse.Namespace(launcher="L", guard_url="G", forge="F", contracts=d, chain_id="11155111", include_s=60,
                                  fee_cap_wei=gp.FEE_CAP_WEI, poster="0x" + "aa" * 20)
        po.rpc, po.last, calls = Rpc(), None, []
        Path(d, "broadcast/GnosisEez.s.sol/11155111").mkdir(parents=True)
        Path(d, "broadcast/GnosisEez.s.sol/11155111/post-latest.json").write_text(json.dumps(
            {"receipts": [{"status": "0x1", "transactionHash": "0x" + "cd" * 32, "gasUsed": hex(4727704), "effectiveGasPrice": hex(311070)}]}))

        def run(cmd, **kw):
            calls.append((kw["env"]["MAX_FEE_WEI"], kw["env"]["PRIORITY_FEE_WEI"], kw["timeout"], "--start-fresh" in cmd))
            r = results.pop(0)
            if r == "timeout":
                nonces[1] = nonces[0] + 1  # sent, still pending
                raise subprocess.TimeoutExpired(cmd, kw["timeout"])
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return po, calls, run

    def test_not_included_is_replaced_at_the_same_nonce_with_a_bump(self):
        po, calls, run = self.poster(["timeout", "ok"], [7, 7])
        with mock.patch.dict(os.environ, {"EEZ_POSTER_KEY_FILE": "k"}), mock.patch.object(gp.subprocess, "run", run):
            with self.assertRaises(gp.NotIncluded):
                po.forge("post(address,address)")
            self.assertEqual(po.last, (7, 822136, 200000))
            h, gas, price = po.forge("post(address,address)")
        self.assertEqual(calls, [("822136", "200000", 60, True), ("1027671", "250001", 60, True)])
        self.assertEqual((price, po.last, po.sent["bumped"]), (311070, None, True))

    def test_a_pending_tx_it_did_not_send_waits(self):
        po, calls, run = self.poster(["ok"], [7, 8])
        with mock.patch.dict(os.environ, {"EEZ_POSTER_KEY_FILE": "k"}), mock.patch.object(gp.subprocess, "run", run):
            with self.assertRaises(RuntimeError):
                po.forge("post(address,address)")
        self.assertEqual(calls, [])

    def test_waits_until_the_rpc_shows_its_receipt(self):
        po, _, _ = self.poster([], [7, 7])
        po.nonce, roots, seen = 6, ["0xold", "0xold", "0xnew"], []
        po.eez_root = lambda: seen.append(1) or roots.pop(0)
        with mock.patch.object(gp.time, "sleep") as sl:
            po.wait_seen("0xnew")
        self.assertEqual((len(seen), sl.call_count), (3, 2))
        po.eez_root = lambda: "0xold"
        with mock.patch.object(gp.time, "sleep") as sl:
            po.wait_seen("0xnew", tries=4)  # gives up, the next tick decides
        self.assertEqual(sl.call_count, 4)


class Keygen(unittest.TestCase):
    def test_creates_600_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.key")
            addr = keygen.make_key(p)
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
            k = int(open(p).read().strip(), 16)
            self.assertEqual(ethlite.address_of_secret(k), addr)
            before = open(p).read()
            with self.assertRaises(FileExistsError):
                keygen.make_key(p)
            self.assertEqual(open(p).read(), before)

    def test_cli_prints_only_address(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.key")
            out = subprocess.run([sys.executable, "-I", str(HERE / "keygen.py"), p], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0)
            self.assertRegex(out.stdout.strip(), r"^0x[0-9a-f]{40}$")
            self.assertNotIn(open(p).read().strip()[2:], out.stdout + out.stderr)
            again = subprocess.run([sys.executable, "-I", str(HERE / "keygen.py"), p], capture_output=True, text=True)
            self.assertNotEqual(again.returncode, 0)


class FakeRpc:
    def __init__(self, chain=11155111, balance=3 * ETH, base=10 ** 7, pending=0, gas=207391, status=1):
        self.gas, self.status = gas, status
        self.chain, self.balance, self.base, self.pending, self.sent, self.mined = chain, balance, base, pending, [], False

    def __call__(self, m, *p):
        if m == "eth_chainId":
            return hex(self.chain)
        if m == "eth_getTransactionCount":
            return hex(5 + (self.pending if p[1] == "pending" else 0))
        if m == "eth_getBlockByNumber":
            return {"baseFeePerGas": hex(self.base)}
        if m == "eth_getBalance":
            return hex(self.balance if p[0] != "0x" + "11" * 20 else 0)
        if m == "eth_estimateGas":
            return hex(self.gas)
        if m == "eth_sendRawTransaction":
            self.sent.append(p[0])
            return "0x" + "ab" * 32
        if m == "eth_getTransactionReceipt":
            return {"status": hex(self.status)} if self.sent else None
        raise AssertionError(m)


class Fund(unittest.TestCase):
    def args(self, d, **kw):
        a = fund.parse(["--to", "0x" + "11" * 20, "--key-file", "k", "--work-dir", d])
        for k, v in kw.items():
            setattr(a, k, v)
        return a

    def run_fund(self, d, rpc=None, **kw):
        calls = []

        def signer(key, url, nonce, prio, max_fee, to, value, sender, gas):
            calls.append((nonce, value, max_fee, gas))
            return "0x02aa", "0x" + "cd" * 32
        wallet = ss.load_chain("sepolia")["wallet"]
        h = fund.run(self.args(d, **kw), rpc=rpc or FakeRpc(), signer=signer, read_key=lambda p: b"0x" + b"1" * 64,
                     key_address=lambda k: wallet, sleep=lambda s: None)
        return h, calls

    def test_one_transfer_then_marker_refuses(self):
        with tempfile.TemporaryDirectory() as d:
            rpc = FakeRpc()
            h, calls = self.run_fund(d, rpc)
            self.assertEqual(h, "0x" + "cd" * 32)
            self.assertEqual(calls, [(5, 2 * ETH // 10, 2 * 10 ** 7 + GWEI, 207391 * 6 // 5)])
            self.assertEqual(len(rpc.sent), 1)
            with self.assertRaises(ss.Stop):
                self.run_fund(d, rpc)
            self.assertEqual(len(rpc.sent), 1)

    def test_after_revert_retries_once(self):
        with tempfile.TemporaryDirectory() as d:
            rpc = FakeRpc(status=0)
            for kw in ({}, {}):
                with self.assertRaises(ss.Stop):
                    self.run_fund(d, rpc, **kw)
            rpc.status = 1
            with self.assertRaises(ss.Stop):
                self.run_fund(d, rpc, after_revert=True)
            self.assertEqual(len(rpc.sent), 1)
            rpc.status = 0
            with self.assertRaises(ss.Stop):
                self.run_fund(d, rpc, after_revert=True)
            self.assertTrue(os.path.exists(os.path.join(d, "fund_reverted_5.json")))
            self.assertEqual(len(rpc.sent), 2)

    def test_one_top_up_after_the_first(self):
        with tempfile.TemporaryDirectory() as d:
            rpc = FakeRpc(balance=4 * ETH)
            with self.assertRaises(ss.Stop):
                self.run_fund(d, rpc, top_up=True, value_wei=ETH)  # no first transfer yet
            self.run_fund(d, rpc)
            for kw in ({"value_wei": ETH + 1}, {"value_wei": ETH, "to": "0x" + "22" * 20}):
                with self.assertRaises(ss.Stop):
                    self.run_fund(d, rpc, top_up=True, **kw)
            h, calls = self.run_fund(d, rpc, top_up=True, value_wei=ETH)
            self.assertEqual(calls[0][1], ETH)
            with self.assertRaises(ss.Stop):
                self.run_fund(d, rpc, top_up=True, value_wei=ETH)
            self.assertEqual(len(rpc.sent), 2)
            self.assertTrue(os.path.exists(os.path.join(d, fund.TOPUP_MARKER)))

    def test_refusals_send_nothing(self):
        for kw, rpc in (({"value_wei": 3 * ETH // 10}, FakeRpc()), ({}, FakeRpc(chain=1)), ({}, FakeRpc(pending=1)),
                        ({}, FakeRpc(balance=ETH)), ({}, FakeRpc(base=10 * GWEI)),
                        ({}, FakeRpc(gas=300001))):
            with tempfile.TemporaryDirectory() as d:
                with self.assertRaises(ss.Stop):
                    self.run_fund(d, rpc, **kw)
                self.assertEqual(rpc.sent, [])
                self.assertFalse(os.path.exists(os.path.join(d, fund.MARKER)))


class Launcher(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        for n, body in (("cast", 'echo "$FAKE_CHAIN"\n'),
                        ("forge", 'echo "ARGS:$*"; echo "KEYS:${ETH_PRIVATE_KEY:+1}${PRIVATE_KEY:+1}${DEPLOYER_KEY:+1}"; echo "MOCK:${ALLOW_MOCK:-}"\n')):
            p = os.path.join(self.d, n)
            Path(p).write_text("#!/usr/bin/env bash\n" + body)
            os.chmod(p, 0o755)
        self.key = os.path.join(self.d, "k")
        with open(self.key, "w") as f:
            f.write("0x" + "ab" * 32 + "\n")
        os.chmod(self.key, 0o600)

    def launch(self, chain, *extra, env=None, key=None, rpc="http://127.0.0.1:18545"):
        e = dict(os.environ, FAKE_CHAIN=str(chain), CAST_BIN=os.path.join(self.d, "cast"), **(env or {}))
        return subprocess.run(["bash", str(HERE / "forge_launch.sh"), "--key-file", key or self.key, "--rpc-url", rpc,
                               "--forge", os.path.join(self.d, "forge"), "--"] + list(extra or ["script", "S.s.sol"]),
                              capture_output=True, text=True, env=e)

    def test_allowed_chains_get_key_in_env_only(self):
        for c in (11155111, 7331, 31337):
            r = self.launch(c)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("KEYS:111", r.stdout)
            self.assertNotIn("ab" * 32, r.stdout + r.stderr)

    def test_gas_flags_forced_and_rpc_must_be_guard(self):
        r = self.launch(31337)
        self.assertIn("--with-gas-price 50000000 --priority-gas-price 10000000", r.stdout)
        self.assertEqual(self.launch(31337, rpc="https://real.example/key").returncode, 2)
        self.assertEqual(self.launch(31337, env={"GUARD_URL": "http://127.0.0.1:9"}).returncode, 2)
        self.assertEqual(self.launch(31337, env={"PRIORITY_FEE_WEI": "10000001"}).returncode, 2)
        r = self.launch(31337, env={"MAX_FEE_WEI": "640802", "PRIORITY_FEE_WEI": "2"})
        self.assertIn("--with-gas-price 640802 --priority-gas-price 2", r.stdout)
        for env in ({"MAX_FEE_WEI": "50000001"}, {"MAX_FEE_WEI": "5", "PRIORITY_FEE_WEI": "6"}, {"MAX_FEE_WEI": "1e9"}):
            self.assertEqual(self.launch(31337, env=env).returncode, 2, env)
        for flag in ("--gas-price", "--with-gas-price", "--priority-gas-price", "--legacy", "--rpc-url"):
            self.assertEqual(self.launch(31337, "script", "S", flag, "1").returncode, 2, flag)

    def test_refusals(self):
        self.assertEqual(self.launch(1).returncode, 3)
        self.assertEqual(self.launch(11155111, env={"ALLOW_MOCK": "1"}).returncode, 3)
        self.assertEqual(self.launch(31337, env={"ALLOW_MOCK": "1"}).returncode, 0)
        self.assertEqual(self.launch(31337, "script", "--private-key", "0x1").returncode, 2)
        os.chmod(self.key, 0o644)
        self.assertEqual(self.launch(31337).returncode, 2)


class Composer(unittest.TestCase):
    def run_launcher(self, **over):
        d = tempfile.mkdtemp()
        key = os.path.join(d, "k")
        Path(key).write_text("0x" + "cd" * 32 + "\n")
        os.chmod(key, 0o600)
        fake = os.path.join(d, "composer")
        Path(fake).write_text("#!/usr/bin/env bash\nenv | sort\necho ARGV:$#\n")
        os.chmod(fake, 0o755)
        os.makedirs(os.path.join(d, "deploy"))
        Path(d, "deploy", "deployments.env").write_text("ZISK_PS=0x" + "01" * 20 + "\nAIRBENDER_PS=0x" + "02" * 20 +
                                                        "\nEEZ_REGISTRY_ADDRESS=0x" + "03" * 20 + "\nEEZ_GUEST_VKEY=0x" + "04" * 32 + "\n")
        vals = {"EEZ_PROVER_URL": "http://127.0.0.1:50083", "EEZ_HOME": d, "REPO": d, "UPSTREAM_RPC_FILE": d, "EEZ_POSTER_KEY_FILE": key, "EEZ_POSTER_ADDRESS": "0x0",
                "EEZ_COMPOSER_CMD": fake + " a", "EEZ_L1_CHAIN": "remote", "EEZ_L1_RPC_URL": "http://127.0.0.1:18545",
                "EEZ_L1_BUILDER_RPC_URL": "http://127.0.0.1:18545", "EEZ_L1_BEACON_URL": "http://127.0.0.1:18545", "EEZ_TIMELESS_ONLY": "1", "PROVER_IDENTITY": "/secret/id",
                "EEZ_L1_MAX_FEE_PER_GAS": "50000000", "EEZ_L1_MAX_HEAD_AGE_SECS": "24", "EEZ_L1_INCLUSION_WINDOW_BLOCKS": "8",
                "LAG_CMD": "x", "HOODI_KEY": "nope"}
        vals.update(over)
        envf = os.path.join(d, "env")
        Path(envf).write_text("".join("%s='%s'\n" % kv for kv in vals.items()))
        return subprocess.run(["env", "-i", "PATH=" + os.environ["PATH"], "HOME=" + d, "TMPDIR=" + d, "EEZ_SEPOLIA_ENV=" + envf,
                               "bash", str(HERE / "composer_launch.sh")], capture_output=True, text=True)

    def test_allowlisted_env_and_key(self):
        r = self.run_launcher()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("EEZ_L1_POSTER_KEY=0x" + "cd" * 32, r.stdout)
        for bad in ("PROVER_IDENTITY", "LAG_CMD", "HOODI_KEY", "EEZ_POSTER_KEY_FILE", "EEZ_COMPOSER_CMD", "UPSTREAM_RPC_FILE"):
            self.assertNotIn(bad + "=", r.stdout)
        self.assertNotIn("EEZ_L1_INCLUSION_WINDOW_BLOCKS=", r.stdout)
        self.assertIn("EEZ_TIMELESS_ONLY=1", r.stdout)
        self.assertIn("EEZ_REGISTRY_ADDRESS=0x" + "03" * 20, r.stdout)
        self.assertIn("EEZ_PROVERS=http://127.0.0.1:50083=0x%s=0x%s=snark,http://127.0.0.1:50083=0x%s=0x%s=snark"
                      % ("01" * 20, "01" * 20, "02" * 20, "02" * 20), r.stdout)
        self.assertNotIn("EEZ_GUEST_VKEY=", r.stdout)
        self.assertIn("ARGV:1", r.stdout)

    def test_refusals(self):
        self.assertNotEqual(self.run_launcher(EEZ_L1_RPC_URL="https://real.example").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_BUILDER_RPC_URL="").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_TRACE_RPC_URL="https://real.example").returncode, 0)
        self.assertEqual(self.run_launcher(EEZ_L1_TRACE_RPC_URL="http://127.0.0.1:18545").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_BEACON_URL="https://beacon.example").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_BEACON_URL="").returncode, 0)
        self.assertEqual(self.run_launcher(EEZ_L1_BEACON_URL="http://127.0.0.1:18545/").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_CHAIN="local").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_CHAIN="Remote").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_TIMELESS_ONLY="true").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_TIMELESS_ONLY="").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_MAX_FEE_PER_GAS="").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_MAX_FEE_PER_GAS="0.05gwei").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_MAX_FEE_PER_GAS="50000001").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_MAX_HEAD_AGE_SECS="").returncode, 0)
        self.assertNotEqual(self.run_launcher(EEZ_L1_MAX_HEAD_AGE_SECS="24s").returncode, 0)


class Upstream:
    def __init__(self, balance=ETH // 10, base=10 ** 7, chain=11155111):
        self.balance, self.base, self.chain, self.sent = balance, base, chain, []

    def __call__(self, method, params):
        r = {"eth_getBalance": hex(self.balance), "eth_chainId": hex(self.chain),
             "eth_getBlockByNumber": {"baseFeePerGas": hex(self.base)}, "eth_blockNumber": "0x1"}
        if method == "eth_sendRawTransaction":
            self.sent.append(params[0])
            return {"jsonrpc": "2.0", "id": 1, "result": "0x" + "ee" * 32}
        return {"jsonrpc": "2.0", "id": 1, "result": r[method]}


class GuardTests(unittest.TestCase):
    def make(self, allow_to=(), **kw):
        d = tempfile.mkdtemp()
        self.events = os.path.join(d, "ev.jsonl")
        self.pause = os.path.join(d, "PAUSE")
        self.stop = os.path.join(d, "STOP")
        g = pg.Guard(lambda: "http://unused", ADDR, 11155111, self.events, GWEI // 20, ETH // 20, 5 * ETH // 1000,
                     pause_file=self.pause, backoff=(), stop_file=self.stop, allow_to=allow_to)
        g.up = Upstream(**kw)
        g.rpc = g.up
        return g

    def ev(self):
        return [json.loads(x) for x in open(self.events)] if os.path.exists(self.events) else []

    def send(self, g, raw, method="eth_sendRawTransaction"):
        params = [raw] if method == "eth_sendRawTransaction" else [{"txs": [raw], "blockNumber": "0x2"}]
        return g.handle({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})

    def test_decode_all_types(self):
        for t, kw in ((0, {}), (2, {}), (3, {"blobs": 1}), (3, {"blobs": 2, "wrap": True})):
            tx = pg.decode_tx(bytes.fromhex(signed(t, **kw)[2:]))
            self.assertEqual(tx["sender"], ADDR)
            self.assertEqual((tx["chain_id"], tx["max_fee"], tx["gas"]), (11155111, GWEI // 100, 100000))
            self.assertEqual(tx["blobs"], kw.get("blobs", 0))

    def test_allows_within_limits_raw_and_bundle(self):
        g = self.make()
        r = self.send(g, signed(3, blobs=1, wrap=True))
        self.assertEqual(r["result"], "0x" + "ee" * 32)
        r = self.send(g, signed(2), "eth_sendBundle")
        self.assertIn("bundleHash", r["result"])
        self.assertEqual(len(g.up.sent), 2)

    def test_fee_above_cap_skips_and_records_slot(self):
        g = self.make()
        r = self.send(g, signed(2, fee=GWEI // 20 + 1))
        self.assertIn("error", r)
        self.assertEqual(g.up.sent, [])
        e = self.ev()[0]
        self.assertEqual(e["event"], "skip")
        self.assertIn("slot", e)

    def test_base_fee_above_cap_skips(self):
        g = self.make(base=GWEI)
        self.assertIn("error", self.send(g, signed(2)))
        self.assertEqual(self.ev()[0]["event"], "skip")

    def test_cost_cap(self):
        g = self.make()
        self.assertIn("error", self.send(g, signed(2, fee=GWEI // 20, gas=2 * 10 ** 9)))
        self.assertIn("error", self.send(g, signed(3, fee=GWEI // 100, blobs=6, bfee=10 ** 13, wrap=True)))
        self.assertIn("result", self.send(g, signed(3, fee=GWEI // 100, blobs=1, bfee=10 ** 6, wrap=True)))

    def test_balance_floor_stops_once_and_resumes(self):
        g = self.make(balance=4 * ETH // 1000)
        self.assertIn("error", self.send(g, signed(2)))
        self.assertIn("error", self.send(g, signed(2)))
        self.assertEqual([e["event"] for e in self.ev()], ["stop"])
        self.assertTrue(os.path.exists(self.stop))
        g.up.balance = ETH // 10
        self.assertIn("result", self.send(g, signed(2)))
        self.assertEqual([e["event"] for e in self.ev()][:2], ["stop", "resume"])
        self.assertFalse(os.path.exists(self.stop))

    def test_floor_counts_the_tx_cost(self):
        g = self.make(balance=5 * ETH // 1000 + 10 ** 12)
        self.assertIn("error", self.send(g, signed(2, fee=GWEI // 100, gas=10 ** 6)))  # cost 1e13 > margin
        self.assertIn("result", self.send(g, signed(2, fee=GWEI // 100, gas=1000)))

    def test_watcher_writes_and_clears_stop(self):
        g = self.make(balance=ETH // 1000)
        g.watch_once()
        self.assertTrue(os.path.exists(self.stop))
        g.up.balance = ETH
        g.watch_once()
        self.assertFalse(os.path.exists(self.stop))

    def test_other_send_methods_and_malformed_refused(self):
        g = self.make()
        for m in ("eth_sendRawTransactionSync", "eth_sendRawTransactionConditional", "eth_sendPrivateTransaction",
                  "mev_sendBundle", "eth_sendTransaction", "eth_sign"):
            self.assertEqual(g.handle({"id": 1, "method": m, "params": ["0x00"]})["error"]["code"], -32601, m)
        for params in ([], [{}], [{"txs": []}], [{"txs": [5]}], [{"txs": ["zz"]}], ["x"]):
            self.assertIn("error", g.handle({"id": 1, "method": "eth_sendBundle", "params": params}))
        self.assertIn("error", g.handle({"id": 1, "method": "eth_sendRawTransaction", "params": []}))
        self.assertEqual(g.up.sent, [])

    def test_pre_eip155_refused(self):
        g = self.make()
        d = ethlite.keccak256(ethlite.rlp_encode([1, GWEI // 100, 100000, bytes(20), 0, b""]))
        r, s_, rec = ethlite.sign_digest(KEY, d, 777)
        raw = "0x" + ethlite.rlp_encode([1, GWEI // 100, 100000, bytes(20), 0, b"", 27 + rec, r, s_]).hex()
        self.assertIn("error", self.send(g, raw))
        self.assertEqual(g.up.sent, [])

    def test_to_allowlist(self):
        g = self.make(allow_to=["0x" + "00" * 20])
        self.assertIn("result", self.send(g, signed(2)))
        g = self.make(allow_to=["0x" + "11" * 20])
        self.assertIn("error", self.send(g, signed(2)))

    def test_already_known_returns_tx_hash(self):
        g = self.make()
        g.rpc = lambda m, p: ({"error": {"message": "already known"}} if m == "eth_sendRawTransaction" else g.up(m, p))
        raw = signed(2)
        r = self.send(g, raw)
        self.assertEqual(r["result"], "0x" + ethlite.keccak256(bytes.fromhex(raw[2:])).hex())

    def test_wrong_sender_chain_and_pause(self):
        g = self.make()
        self.assertIn("error", self.send(g, signed(2, secret=KEY + 1)))
        self.assertIn("error", self.send(g, signed(2, chain=1)))
        self.assertIn("error", self.send(g, signed(0, chain=1)))
        open(self.pause, "w").close()
        self.assertIn("error", self.send(g, signed(2)))
        self.assertEqual(g.up.sent, [])

    def test_bundle_all_or_nothing(self):
        g = self.make()
        r = g.handle({"id": 1, "method": "eth_sendBundle", "params": [{"txs": [signed(2), signed(2, fee=GWEI)]}]})
        self.assertIn("error", r)
        self.assertEqual(g.up.sent, [])

    def test_passthrough_and_chain_check(self):
        g = self.make()
        self.assertEqual(g.handle({"id": 3, "method": "eth_blockNumber", "params": []})["result"], "0x1")
        g.check_chain()
        g.up.chain = 1
        with self.assertRaises(ValueError):
            g.check_chain()
        with self.assertRaises(ValueError):
            pg.Guard(lambda: "", ADDR, 1, self.events, 1, 1, 1)


class Pool(unittest.TestCase):
    def serve(self, close_after=0):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        conns, seen = set(), []

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_POST(self):
                conns.add(self.client_address)
                seen.append(self.rfile.read(int(self.headers["Content-Length"])))
                code = 429 if self.path == "/busy" else 200
                b = b'{"ok": 1}'
                self.send_response(code)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                if close_after and len(seen) % close_after == 0:
                    self.close_connection = True
                    self.connection.shutdown(2)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return "http://127.0.0.1:%d" % srv.server_address[1], conns, seen

    def test_reuses_one_connection(self):
        url, conns, seen = self.serve()
        pool = ethlite.HttpPool(timeout=5)
        for i in range(5):
            self.assertEqual(json.loads(pool.post(url + "/?k=1", b"%d" % i)), {"ok": 1})
        self.assertEqual((len(conns), seen), (1, [b"0", b"1", b"2", b"3", b"4"]))

    def test_reconnects_after_the_server_closes(self):
        url, conns, seen = self.serve(close_after=1)
        pool = ethlite.HttpPool(timeout=5)
        for i in range(3):
            pool.post(url, b"x")
        self.assertEqual(len(seen), 3)

    def test_http_errors_keep_their_code(self):
        import urllib.error
        url, _, _ = self.serve()
        with self.assertRaises(urllib.error.HTTPError) as ex:
            ethlite.HttpPool(timeout=5).post(url + "/busy", b"x")
        self.assertEqual(ex.exception.code, 429)

    def test_guard_relays_through_the_pool(self):
        url, conns, seen = self.serve()
        g = pg.Guard(lambda: url, ADDR, 11155111, os.path.join(tempfile.mkdtemp(), "ev"), GWEI // 20, ETH // 20,
                     5 * ETH // 1000, backoff=())
        for _ in range(3):
            self.assertEqual(g.rpc("eth_blockNumber", []), {"ok": 1})
        self.assertEqual(len(conns), 1)


class Beacon(unittest.TestCase):
    make, ev = GuardTests.make, GuardTests.ev

    def blob_tx(self, wrap_version=True, n=2):
        body = ethlite.rlp_decode(bytes.fromhex(signed(3)[4:]))
        blobs = [bytes([i + 1]) * 64 for i in range(n)]
        commits = [bytes([i + 7]) * 48 for i in range(n)]
        outer = [body, 1] if wrap_version else [body]
        raw = bytes([3]) + ethlite.rlp_encode(outer + [blobs, commits, [b"\3" * 48] * n])
        vhs = ["0x01" + __import__("hashlib").sha256(c).hexdigest()[2:] for c in commits]
        return raw, blobs, vhs

    def serve(self, g):
        srv = pg.make_server(g, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return "http://127.0.0.1:%d/" % srv.server_address[1]

    def get(self, url):
        import urllib.error
        import urllib.request
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as ex:
            return ex.code, None

    def test_store_and_serve(self):
        g = self.make(allow_to=())
        g.blob_dir = os.path.join(tempfile.mkdtemp(), "blobs")
        for wrap in (True, False):
            raw, blobs, vhs = self.blob_tx(wrap)
            self.assertEqual(g.store_blobs(raw), vhs)
            for b, vh in zip(blobs, vhs):
                self.assertEqual(open(os.path.join(g.blob_dir, vh + ".hex")).read(), b.hex())
        base = self.serve(g)
        code, out = self.get("%seth/v1/beacon/blobs/123?versioned_hashes=%s,0x01%s" % (base, ",".join(vhs), "00" * 31))
        self.assertEqual((code, out), (200, {"data": ["0x" + b.hex() for b in blobs]}))
        self.assertEqual(self.get("%seth/v1/beacon/blobs/123?versioned_hashes=0x01%s" % (base, "00" * 31))[0], 404)
        for p in ("eth/v1/beacon/blobs/123", "eth/v1/beacon/blob_sidecars/123", "eth/v1/beacon/blinded_blocks/123", "eth/v2/x"):
            self.assertEqual(self.get(base + p)[0], 404, p)

    def test_batch_requests_checked_per_element(self):
        import urllib.request
        base = self.serve(self.make())

        def post(body):
            req = urllib.request.Request(base, json.dumps(body).encode(), {"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as r:
                return json.load(r)
        out = post([{"jsonrpc": "2.0", "id": 1, "method": "eth_sendTransaction", "params": []}, 5])
        self.assertEqual([o["error"]["code"] for o in out], [-32601, -32600])
        self.assertEqual(out[0]["id"], 1)
        self.assertEqual(post([])["error"]["code"], -32600)

    def test_relay_stores_before_sending(self):
        g = self.make()
        g.blob_dir = tempfile.mkdtemp()
        raw = signed(3, wrap=True, blobs=1)
        r = g.handle({"id": 1, "method": "eth_sendRawTransaction", "params": [raw]})
        self.assertIn("result", r)
        self.assertEqual(len([f for f in os.listdir(g.blob_dir) if f.endswith(".hex")]), 1)

    def test_genesis_spec_finalized_and_slot(self):
        g = self.make()
        g.genesis, g.slot_s = 1000, 5
        base = self.serve(g)
        self.assertEqual(self.get(base + "eth/v1/beacon/genesis"), (200, {"data": {"genesis_time": "1000"}}))
        self.assertEqual(self.get(base + "eth/v1/config/spec"), (200, {"data": {"SECONDS_PER_SLOT": "5"}}))
        g.rpc = lambda m, p: {"result": {"timestamp": hex(1050)}}
        self.assertEqual(self.get(base + "eth/v1/beacon/headers/finalized")[1]["data"]["header"]["message"]["slot"], "10")
        g.rpc = lambda m, p: {"error": {"message": "down"}}
        self.assertEqual(self.get(base + "eth/v1/beacon/headers/finalized")[0], 503)
        g.clock = lambda: 1100
        g.event("x")
        self.assertEqual(self.ev()[-1]["slot"], 20)

    def test_retention(self):
        g = self.make()
        g.blob_dir, g.blob_keep = tempfile.mkdtemp(), 3
        for i in range(5):
            raw, _, vhs = self.blob_tx(n=1)
            raw = raw.replace(bytes([7]) * 48, bytes([20 + i]) * 48)
            g.store_blobs(raw)
        self.assertEqual(len(os.listdir(g.blob_dir)), 3)


class Scripts(unittest.TestCase):
    def test_syntax(self):
        for f in HERE.glob("*.sh"):
            self.assertEqual(subprocess.run(["bash", "-n", str(f)]).returncode, 0, f.name)

    def test_logrot(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "l.log")
            subprocess.run([sys.executable, "-I", str(HERE / "logrot.py"), p, "100", "2"], input="x" * 60 + "\n" * 1 + ("y" * 60 + "\n") * 6,
                           text=True, check=True)
            self.assertTrue(os.path.exists(p + ".1"))
            self.assertFalse(os.path.exists(p + ".3"))

    def test_env_example_has_no_secrets_or_hosts(self):
        txt = (HERE / "env.example").read_text()
        for l in txt.splitlines():
            if "=" in l and not l.startswith("#"):
                v = l.split("=", 1)[1].strip()
                self.assertFalse(v.startswith("/") or v.startswith("0x") and len(v) > 40, l)


if __name__ == "__main__":
    unittest.main()
