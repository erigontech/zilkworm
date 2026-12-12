#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Settlement signer, poster and live-loop tests: python3 -m unittest rollup/live/test_settlement.py
Uses anvil dev key 1 and an in-process fake JSON-RPC; never a real key. Needs foundry's cast on PATH."""
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ethtx  # noqa: E402
import settle_poster  # noqa: E402
import settle_signer  # noqa: E402
import z6m_live  # noqa: E402

DEV_KEY = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"  # anvil account 1
DEV_ADDR = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
CONTRACT = "0x" + "c0" * 20
GWEI = 10 ** 9
SEPOLIA = 11155111
REH = "sepolia-rehearsal"  # loopback-only entry pinned to anvil dev key 1
CHAIN = settle_signer.load_chain(REH)
OWNER_WALLET = "0xa3cc6116991f3616008ad1ccaec53ee64691f1c9"


def word(v):
    return "0x" + (v if isinstance(v, str) else "%064x" % v).rjust(64, "0")


class FakeChain:
    """Enough JSON-RPC for the signer and the poster."""

    def __init__(self):
        self.chain_id = SEPOLIA
        self.base_fee = 1 * GWEI
        self.prio = 1 * GWEI
        self.balance = 10 * 10 ** 18
        self.gas_limit = 60000000
        self.send_error = None
        self.latest = self.pending = 3
        self.gas = 500000
        self.estimate_error = None
        self.mine = True
        self.sent = []
        self.receipts = {}
        self.poster = DEV_ADDR
        self.proof_system = b"zisk-pilfflonk-blake3-v1.4.0"
        self.terminal = (49612126, "0x" + "ab" * 32, "0x" + "cd" * 32)
        self.keys = ("0x" + "01" * 32, "0x" + "02" * 32, "0x" + "03" * 32)
        self.source_chain = 100
        self.code = "0x6080"
        self.empty_call = False
        self.calls = []
        self.dropped = False
        self.block_number = 0x10
        self.call_tags = []
        sel = lambda s: "0x" + ethtx.selector(s).hex()  # noqa: E731
        self.sel = {sel(s): s for s in ("poster()", "proofSystem()", "terminalNumber()", "terminalHash()",
                                         "terminalStateRoot()", "chainId()", "verifier()", "programVK()",
                                         "rootC()", "recurserVK()", "legCount()", "threshold()")}
        self.legs = (2, 2)

    def eth_call(self, tx, _tag):
        self.call_tags.append(_tag)
        s = self.sel[tx["data"][:10]]
        if self.empty_call:
            return "0x"
        return {"poster()": word(self.poster[2:]), "proofSystem()": "0x" + self.proof_system.ljust(32, b"\0").hex(),
                "terminalNumber()": word(self.terminal[0]), "terminalHash()": self.terminal[1],
                "terminalStateRoot()": self.terminal[2], "chainId()": word(self.source_chain),
                "verifier()": word("ad" * 20), "programVK()": self.keys[0], "rootC()": self.keys[1],
                "recurserVK()": self.keys[2], "legCount()": word(self.legs[0]), "threshold()": word(self.legs[1])}[s]

    def handle(self, method, params):
        self.calls.append(method)
        if method == "eth_chainId":
            return hex(self.chain_id)
        if method == "eth_getCode":
            return self.code
        if method == "eth_call":
            return self.eth_call(*params)
        if method == "eth_blockNumber":
            return hex(self.block_number)
        if method == "eth_getTransactionByHash":
            return None if self.dropped or params[0] not in {h for h, _ in self.sent} else {"hash": params[0]}
        if method == "eth_getTransactionCount":
            return hex(self.latest if params[1] == "latest" else self.pending)
        if method == "eth_estimateGas":
            if self.estimate_error:
                raise RpcFail(self.estimate_error)
            return hex(self.gas)
        if method == "eth_getBlockByNumber":
            return {"number": "0x10", "baseFeePerGas": hex(self.base_fee), "gasLimit": hex(self.gas_limit)}
        if method == "eth_maxPriorityFeePerGas":
            return hex(self.prio)
        if method == "eth_getBalance":
            return hex(self.balance)
        if method == "eth_sendRawTransaction":
            if self.send_error:
                raise RpcFail(self.send_error)
            tx = settle_signer.decode_tx(params[0])
            h = tx["hash"]
            self.sent.append((h, tx))
            if self.mine:
                self.receipts[h] = {"transactionHash": h, "status": "0x1", "gasUsed": hex(473444),
                                    "effectiveGasPrice": hex(2 * GWEI), "blockNumber": "0x99", "contractAddress": None}
            return h
        if method == "eth_getTransactionReceipt":
            return self.receipts.get(params[0])
        raise RpcFail({"code": -32601, "message": "no method %s" % method})


class RpcFail(Exception):
    def __init__(self, err):
        self.err = err


def serve(chain):
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["content-length"])))
            try:
                body = {"jsonrpc": "2.0", "id": req["id"], "result": chain.handle(req["method"], req["params"])}
            except RpcFail as ex:
                body = {"jsonrpc": "2.0", "id": req["id"], "error": ex.err}
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def stop(srv):
    srv.shutdown()
    srv.server_close()


def tx_int(tx, k):
    return int(tx[k], 16)


class ProofOfTest(unittest.TestCase):
    def test_prefers_proof_bytes(self):
        self.assertEqual(settle_poster.proof_of({"proofBytes": "0xabcd", "proof": ["0x11"]}), "0xabcd")

    def test_joins_hex_words(self):
        self.assertEqual(settle_poster.proof_of({"proof": ["0x" + "11" * 32, "0x" + "22" * 32]}),
                         "0x" + "11" * 32 + "22" * 32)

    def test_calldata_from_uses_it(self):
        d = Path(tempfile.mkdtemp())
        (d / "c.json").write_text(json.dumps({"publicValues": "0x01", "proof": ["0xaa", "0xbb"], "isAggregate": True}))
        self.assertEqual(settle_poster.calldata_from(str(d / "c.json")), ("0x01", "0xaabb", True))
        shutil.rmtree(d)


class EthTxTest(unittest.TestCase):
    def test_selectors_match_cast_sig(self):
        for sig, sel in ethtx.SELECTORS.items():
            out = subprocess.run(["cast", "sig", sig], capture_output=True, text=True, timeout=30).stdout.strip()
            self.assertEqual(out, "0x" + sel, sig)

    def test_calldata_matches_cast_calldata(self):
        d = ethtx.submit_calldata(b"\x11" * 256, b"\x22" * 70, True)
        out = subprocess.run(["cast", "calldata", ethtx.SUBMIT_SIG, "0x" + "11" * 256, "0x" + "22" * 70, "true"],
                             capture_output=True, text=True, timeout=30).stdout.strip()
        self.assertEqual(out, "0x" + d.hex())

    def test_multi_calldata_matches_cast_calldata(self):
        d = ethtx.submit_multi_calldata(b"\x11" * 256, [b"\x22" * 70, b"", b"\x33" * 33], 5)
        out = subprocess.run(["cast", "calldata", ethtx.SUBMIT_MULTI_SIG, "0x" + "11" * 256,
                              "[0x" + "22" * 70 + ",0x,0x" + "33" * 33 + "]", "5"],
                             capture_output=True, text=True, timeout=30).stdout.strip()
        self.assertEqual(out, "0x" + d.hex())

    def test_cast_signs_through_the_pty(self):
        key = ("0x" + DEV_KEY).encode()
        self.assertEqual(settle_signer.key_address(key), DEV_ADDR)
        k0 = b"0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        data = ethtx.submit_calldata(b"\x01" * 256, b"\x02" * 6752, True)
        to = "0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0"
        raw, h = settle_signer.sign_tx(k0, "http://127.0.0.1:9", SEPOLIA, 7, GWEI, 3 * GWEI, 500000, to, data,
                                       "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266")
        self.assertEqual(h, "0x11622a91956deccfabdd7600252a3e79210a0c2b0a8382cd3007e446e7eab30d")
        self.assertEqual(len(raw), 2 + 2 * 7288)
        with self.assertRaisesRegex(settle_signer.Stop, "differs in signer"):
            settle_signer.sign_tx(key, "http://127.0.0.1:9", SEPOLIA, 7, GWEI, 3 * GWEI, 500000, to, data,
                                  "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266")

    def test_no_crypto_left(self):
        for f in ("ethtx.py", "settle_signer.py", "settle_poster.py"):
            src = (HERE / f).read_text()
            for word in ("secp256k1", "rfc6979", "_keccak_f", "point_mul", "sign_digest", "ETH_PRIVATE_KEY="):
                self.assertNotIn(word, src.lower() if word.islower() else src, f)


class SignerBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.key = self.dir / "dev.key"
        self.key.write_text(DEV_KEY + "\n")
        self.key.chmod(0o600)
        self.chain = FakeChain()
        self.srv, self.url = serve(self.chain)
        self.data = self.dir / "data.hex"
        self.data.write_text("0x" + ethtx.submit_calldata(b"\x01" * 256, b"\x02" * 6752, True).hex())

    def tearDown(self):
        stop(self.srv)
        self.tmp.cleanup()

    def sign(self, *extra, max_fee="20gwei", max_cost="0.05eth", data=None, chain=REH, key=None):
        argv = ["send", "--chain", chain, "--rpc", self.url, "--key-file", str(key or self.key), "--to", CONTRACT,
                "--data-file", str(data or self.data), "--max-fee-wei", max_fee, "--max-cost-wei", max_cost,
                "--poll-s", "0.05", "--receipt-timeout-s", "0.3", *extra]
        p = subprocess.run([sys.executable, str(HERE / "settle_signer.py"), *argv], capture_output=True, text=True,
                           timeout=60, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        out = json.loads(p.stdout.strip().splitlines()[-1])
        self.assertNotIn(DEV_KEY, p.stdout + p.stderr)
        return p.returncode, out


class SignerGuardTest(SignerBase):
    def test_wrong_chain_refused_before_signing(self):
        for cid in (31337, 1, 100, 560048):
            self.chain.chain_id = cid
            self.key.chmod(0o644)  # a key read would fail differently
            rc, out = self.sign()
            self.assertEqual((rc, out["error"]), (3, "chain_id"))
            self.assertEqual(self.chain.sent, [])
            self.assertNotIn("eth_estimateGas", self.chain.calls)

    def test_only_sepolia_and_local_chain_ids(self):
        for name in ("hoodi", "mainnet"):
            rc, out = self.sign(chain=name)
            self.assertEqual((rc, out["error"]), (3, "chain_id"))
        self.assertEqual(self.chain.calls, [])
        cfg = self.dir / "chains.json"
        w = {"wallet": DEV_ADDR}
        cfg.write_text(json.dumps({"hoodi": dict(w, chainId=560048, rpc="http://x"), "main": dict(w, chainId=1, rpc="http://x"),
                                   "nowallet": {"chainId": SEPOLIA, "rpc": "http://x"}}))
        for name in ("hoodi", "main"):
            with self.assertRaisesRegex(ValueError, "only 11155111, 31337 are allowed"):
                settle_signer.load_chain(name, str(cfg))
        with self.assertRaisesRegex(ValueError, "pins no wallet"):
            settle_signer.load_chain("nowallet", str(cfg))
        sep = settle_signer.load_chain("sepolia")
        self.assertEqual((sep["chainId"], sep["rpc"], sep["explorerTx"], sep["wallet"], sep["loopbackOnly"]),
                         (SEPOLIA, "https://ethereum-sepolia-rpc.publicnode.com", "https://sepolia.etherscan.io/tx/<hash>",
                          OWNER_WALLET, False))
        self.assertTrue(settle_signer.load_chain("local")["loopbackOnly"])
        with self.assertRaises(ValueError):
            settle_poster.SettlePoster(dict(CHAIN, chainId=560048), self.url, CONTRACT, str(self.key), 1, 1)

    def test_local_entries_need_loopback(self):
        for chain in (REH, "local"):
            p = subprocess.run([sys.executable, str(HERE / "settle_signer.py"), "send", "--chain", chain, "--rpc",
                                "http://192.0.2.1:8545", "--key-file", str(self.key), "--to", CONTRACT, "--data-file",
                                str(self.data), "--max-fee-wei", "5gwei", "--max-cost-wei", "1eth"],
                               capture_output=True, text=True, timeout=60)
            out = json.loads(p.stdout)
            self.assertEqual((p.returncode, out["error"]), (3, "chain_id"))
            self.assertIn("not loopback", out["message"])

    def test_owner_wallet_is_pinned(self):
        self.chain.poster = OWNER_WALLET
        rc, out = self.sign(chain="sepolia")
        self.assertEqual((rc, out["error"]), (7, "refused"))
        self.assertIn("is not the sepolia wallet " + OWNER_WALLET, out["message"])
        self.assertEqual(self.chain.sent, [])
        k0 = self.dir / "k0.key"
        k0.write_text("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80\n")
        k0.chmod(0o600)
        self.chain.poster = DEV_ADDR
        rc, out = self.sign(key=k0)
        self.assertIn("is not the sepolia-rehearsal wallet", out["message"])
        hp = settle_poster.SettlePoster(settle_signer.load_chain("sepolia"), self.url, CONTRACT, str(self.key), GWEI, 10 ** 16)
        with self.assertRaisesRegex(settle_poster.SettleError, "is not the sepolia wallet"):
            hp.address()
        self.assertEqual(self.chain.sent, [])

    def test_ceilings_cannot_be_raised(self):
        self.chain.base_fee = 6 * GWEI
        rc, out = self.sign(max_fee="100gwei", max_cost="10eth")
        self.assertEqual((rc, out["error"], out["maxFeeCap"]), (4, "fee_cap", 5 * GWEI))
        self.chain.base_fee, self.chain.gas = GWEI, 30000000
        rc, out = self.sign(max_fee="100gwei", max_cost="10eth")
        self.assertEqual((rc, out["error"], out["maxCostCap"]), (4, "cost_cap", 5 * 10 ** 16))
        self.chain.gas, self.chain.balance = 500000, 2 * 10 ** 18 - 1
        rc, out = self.sign("--min-balance-wei", "0")
        self.assertEqual((rc, out["error"], out["minBalance"]), (5, "low_balance", 2 * 10 ** 18))
        self.assertEqual(self.chain.sent, [])
        self.chain.balance = 2 * 10 ** 18
        rc, out = self.sign("--min-balance-wei", "0", max_fee="100gwei", max_cost="10eth")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["caps"], {"maxFeeWei": 5 * GWEI, "maxCostWei": 5 * 10 ** 16, "minBalanceWei": 2 * 10 ** 18})

    def test_local_chain_has_no_ceilings(self):
        self.chain.chain_id, self.chain.base_fee, self.chain.balance = 31337, 6 * GWEI, 10 ** 16
        rc, out = self.sign(max_fee="100gwei", max_cost="10eth", chain="local")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out["caps"], {})

    def test_gas_limit_stays_under_the_block(self):
        self.chain.base_fee, self.chain.prio = 10, 1
        self.chain.gas, self.chain.gas_limit = 50000000, 55000000
        rc, out = self.sign()
        self.assertEqual(rc, 0, out)
        self.assertEqual(tx_int(self.chain.sent[0][1], "gas"), 55000000)
        self.chain.gas = 30000000
        self.sign()
        self.assertEqual(tx_int(self.chain.sent[1][1], "gas"), 36000000)
        self.chain.gas = 56000000
        rc, out = self.sign()
        self.assertIn("above the block gas limit", out["message"])
        self.assertEqual(len(self.chain.sent), 2)

    def test_fee_cap(self):
        self.chain.base_fee = 30 * GWEI
        rc, out = self.sign()
        self.assertEqual((rc, out["error"]), (4, "fee_cap"))
        self.assertEqual(self.chain.sent, [])

    def test_cost_cap(self):
        rc, out = self.sign(max_cost="0.0001eth")
        self.assertEqual((rc, out["error"]), (4, "cost_cap"))
        self.assertEqual(self.chain.sent, [])

    def test_low_balance(self):
        est = 500000 * 2 * GWEI
        self.chain.balance = 4999 * est
        rc, out = self.sign("--min-balance-multiple", "5000")
        self.assertEqual((rc, out["error"], out["multiple"], out["estimatedCost"]), (5, "low_balance", 5000, est))
        self.assertEqual(self.chain.sent, [])
        self.chain.balance = 5000 * est
        self.assertEqual(self.sign("--min-balance-multiple", "5000")[0], 0)
        self.chain.balance = 3 * 10 ** 18 - 1
        rc, out = self.sign("--min-balance-wei", "3eth")
        self.assertEqual((rc, out["error"], out["minBalance"]), (5, "low_balance", 3 * 10 ** 18))

    def test_only_submit_range_on_our_contract(self):
        other = self.dir / "other.hex"
        other.write_text("0xa9059cbb" + "00" * 64)
        rc, out = self.sign(data=other)
        self.assertEqual((rc, out["error"]), (7, "refused"))
        self.chain.poster = "0x" + "99" * 20
        rc, out = self.sign()
        self.assertIn("is not this wallet", out["message"])
        self.chain.poster, self.chain.proof_system = DEV_ADDR, b"mock"
        rc, out = self.sign()
        self.assertIn("is not zisk", out["message"])
        self.assertEqual(self.chain.sent, [])

    def test_empty_reads_of_a_new_contract_are_rpc_errors(self):
        self.chain.code = "0x"
        rc, out = self.sign()
        self.assertEqual((rc, out["error"]), (8, "rpc"))
        self.chain.code, self.chain.empty_call = "0x6080", True
        rc, out = self.sign()
        self.assertEqual((rc, out["error"]), (8, "rpc"))
        self.assertIn("read empty", out["message"])
        self.assertEqual(self.chain.sent, [])

    def test_multi_submit_needs_a_threshold_of_two(self):
        multi = self.dir / "multi.hex"
        multi.write_text("0x" + ethtx.selector(ethtx.SUBMIT_MULTI_SIG).hex() + "00" * 96)
        self.assertEqual(self.sign(data=multi)[0], 0)
        self.chain.legs = (2, 1)
        rc, out = self.sign(data=multi)
        self.assertIn("k >= 2", out["message"])
        self.assertEqual(len(self.chain.sent), 1)

    def test_key_file_must_be_private_and_a_regular_file(self):
        self.key.chmod(0o640)
        rc, out = self.sign()
        self.assertEqual((rc, out["error"]), (7, "refused"))
        self.assertIn("chmod 600", out["message"])
        self.key.chmod(0o600)
        link = self.dir / "link.key"
        link.symlink_to(self.key)
        rc, out = self.sign(key=link)
        self.assertEqual((rc, out["error"]), (7, "refused"))
        self.assertIn("without following links", out["message"])
        self.assertEqual(self.chain.sent, [])

    def test_send_errors_are_matched_exactly(self):
        self.chain.send_error = {"code": -32000, "message": "unknown error"}
        rc, out = self.sign()
        self.assertEqual((rc, out["error"]), (8, "rpc"))
        self.chain.send_error = {"code": -32000, "message": "nonce too low"}
        rc, out = self.sign()
        self.assertEqual((rc, out["error"]), (8, "rpc"))
        self.chain.send_error, self.chain.mine = {"code": -32000, "message": "already known"}, False
        rc, out = self.sign("--max-bumps", "0")
        self.assertEqual((rc, out["error"]), (6, "stuck"))

    def test_tools_must_be_safe_files(self):
        bad = self.dir / "bin"
        bad.mkdir()
        fake = bad / "cast"
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o775)
        saved = dict(settle_signer._TOOLS)
        settle_signer._TOOLS.clear()
        self.addCleanup(lambda: (settle_signer._TOOLS.clear(), settle_signer._TOOLS.update(saved)))
        with unittest.mock.patch.dict(os.environ, {"PATH": str(bad)}):
            with self.assertRaisesRegex(settle_signer.Stop, "not group/world-writable"):
                settle_signer.tool("cast")
            fake.chmod(0o755)
            self.assertEqual(settle_signer.tool("cast"), str(fake.resolve()))

    def test_estimate_revert_is_reported_by_name(self):
        self.chain.estimate_error = {"code": 3, "message": "execution reverted",
                                     "data": "0x" + ethtx.selector("AnchorMismatch()").hex()}
        rc, out = self.sign()
        self.assertEqual((rc, out["error"], out["reason"]), (1, "revert", "AnchorMismatch"))

    def test_signed_tx_is_eip1559_on_sepolia(self):
        rc, out = self.sign("--priority-fee-wei", "2gwei")
        self.assertEqual(rc, 0, out)
        self.assertEqual((out["gasUsed"], out["effectiveGasPrice"], out["blockNumber"], out["nonce"]),
                         (473444, 2 * GWEI, 0x99, 3))
        self.assertTrue(out["submitMs"] >= 0 and out["confirmMs"] >= 0)
        (h, tx), = self.chain.sent
        self.assertEqual((tx["type"], tx_int(tx, "chainId"), tx["signer"]), ("0x2", SEPOLIA, DEV_ADDR))
        self.assertEqual((tx_int(tx, "nonce"), tx_int(tx, "maxPriorityFeePerGas"), tx_int(tx, "maxFeePerGas")),
                         (3, 2 * GWEI, 4 * GWEI))
        self.assertEqual((tx_int(tx, "gas"), tx["to"], tx_int(tx, "value")), (600000, CONTRACT, 0))

    def test_calldata_over_the_argv_limit_is_signed_by_digest(self):
        big = self.dir / "big.hex"
        big.write_text("0x" + ethtx.submit_multi_calldata(b"\x01" * 256, [b"\x02" * 6752, b"\x03" * 64726], 1).hex())
        rc, out = self.sign(data=big)
        self.assertEqual(rc, 0, out)
        (h, tx), = self.chain.sent
        self.assertEqual((tx["type"], tx["signer"], tx["to"], tx["input"]), ("0x2", DEV_ADDR, CONTRACT, big.read_text()))


class HashFamilyInitcodeTest(unittest.TestCase):
    CONTRACTS = HERE.parent.parent / "contracts"

    @unittest.skipUnless(shutil.which("forge") and (CONTRACTS / "lib/zisk-contracts/poseidon1").is_dir(), "forge or deps missing")
    def test_family_selects_distinct_artifacts(self):
        for name in ("ZiskVerifier", "ZiskVerifierAdapter"):
            b3 = settle_signer.initcode(str(self.CONTRACTS), name)
            self.assertEqual(b3, settle_signer.initcode(str(self.CONTRACTS), name, "blake3"))
            p1 = settle_signer.initcode(str(self.CONTRACTS), name, "poseidon1")
            self.assertNotEqual(b3, p1)
        self.assertEqual(settle_signer.FAMILIES, ("blake3", "poseidon1"))

    def test_airbender_setup_data_comes_from_the_manifest(self):
        code = settle_signer.initcode(str(self.CONTRACTS), "AirbenderSetupData", "poseidon1")
        manifest = json.loads((self.CONTRACTS / "airbender/setup.json").read_text())
        self.assertEqual(code, ethtx.hexb(manifest["contract"]["initcode"]))


class SignerJournalTest(SignerBase):
    def test_resume_returns_mined_tx_without_resending(self):
        j = str(self.dir / "j.json")
        rc, first = self.sign("--journal", j)
        self.assertEqual(rc, 0)
        self.chain.latest = self.chain.pending = 4
        rc, again = self.sign("--journal", j)
        self.assertEqual((rc, again["txHash"], again.get("resumed")), (0, first["txHash"], True))
        self.assertEqual(len(self.chain.sent), 1)

    def test_pending_journal_tx_is_rebroadcast_not_duplicated(self):
        j = str(self.dir / "j.json")
        self.chain.mine = False
        rc, out = self.sign("--journal", j, "--max-bumps", "0")
        self.assertEqual((rc, out["error"]), (6, "stuck"))
        h0 = self.chain.sent[0][0]
        self.chain.pending = 4
        self.chain.receipts[h0] = {"transactionHash": h0, "status": "0x1", "gasUsed": "0x10", "blockNumber": "0x5"}
        rc, out = self.sign("--journal", j)
        self.assertEqual((rc, out["txHash"]), (0, h0))
        self.assertTrue(all(h == h0 for h, _ in self.chain.sent))

    def test_dropped_tx_is_resigned_at_the_same_nonce_with_a_bump(self):
        j = str(self.dir / "j.json")
        self.chain.mine = False
        rc, out = self.sign("--journal", j, "--max-bumps", "0")
        self.assertEqual((rc, out["error"]), (6, "stuck"))
        first = self.chain.sent[0][1]
        other = self.dir / "other.hex"
        other.write_text("0x" + ethtx.submit_calldata(b"\x03" * 256, b"\x04" * 6752, True).hex())
        rc, out = self.sign("--journal", j, "--max-bumps", "0", data=other)
        self.assertEqual((rc, out["error"]), (7, "pending_other"))  # the node still knows the first tx
        self.chain.dropped = True
        self.chain.mine = True
        rc, out = self.sign("--journal", j, data=other)
        self.assertEqual(rc, 0, out)
        new = self.chain.sent[-1][1]
        self.assertEqual(tx_int(new, "nonce"), tx_int(first, "nonce"))
        self.assertGreater(tx_int(new, "maxFeePerGas"), tx_int(first, "maxFeePerGas"))
        self.assertGreater(tx_int(new, "maxPriorityFeePerGas"), tx_int(first, "maxPriorityFeePerGas"))

    def test_resume_reapplies_the_guards(self):
        j = str(self.dir / "j.json")
        self.chain.mine = False
        rc, out = self.sign("--journal", j, "--max-bumps", "0", "--priority-fee-wei", "2gwei")
        self.assertEqual((rc, out["error"]), (6, "stuck"))
        self.chain.pending = 4
        rc, out = self.sign("--journal", j, max_fee="3gwei")
        self.assertEqual((rc, out["error"]), (4, "fee_cap"))
        self.chain.balance = 10 ** 18
        rc, out = self.sign("--journal", j)
        self.assertEqual((rc, out["error"]), (5, "low_balance"))
        self.assertEqual(len(self.chain.sent), 1)

    def test_unknown_pending_tx_refused(self):
        self.chain.pending = 4
        rc, out = self.sign()
        self.assertEqual((rc, out["error"]), (7, "pending_other"))
        self.assertEqual(self.chain.sent, [])

    def test_stuck_tx_is_bumped_within_the_cap(self):
        self.chain.mine = False
        rc, out = self.sign("--max-bumps", "5", "--priority-fee-wei", "1gwei", max_fee="6gwei")
        self.assertEqual((rc, out["error"]), (6, "stuck"))
        fees = [tx_int(tx, "maxFeePerGas") for _, tx in self.chain.sent]
        nonces = {tx_int(tx, "nonce") for _, tx in self.chain.sent}
        self.assertEqual(nonces, {3})
        self.assertGreater(len(fees), 1)
        self.assertEqual(fees, sorted(fees))
        self.assertLessEqual(max(fees), 6 * GWEI)


class ReplacePendingTest(SignerBase):
    def other(self):
        other = self.dir / "other.hex"
        other.write_text("0x" + ethtx.submit_calldata(b"\x03" * 256, b"\x04" * 6752, True).hex())
        return other

    def test_known_pending_tx_is_replaced_at_its_nonce_under_the_cap(self):
        j = str(self.dir / "j.json")
        self.chain.mine = False
        rc, out = self.sign("--journal", j, "--max-bumps", "0", "--priority-fee-wei", "1gwei")
        self.assertEqual((rc, out["error"]), (6, "stuck"))
        first = self.chain.sent[0][1]
        self.chain.pending, self.chain.mine = 4, True
        rc, out = self.sign("--journal", j, "--replace-pending", "--priority-fee-wei", "1gwei", data=self.other())
        self.assertEqual(rc, 0, out)
        new = self.chain.sent[-1][1]
        self.assertEqual(tx_int(new, "nonce"), tx_int(first, "nonce"))
        self.assertGreaterEqual(tx_int(new, "maxFeePerGas") * 100, tx_int(first, "maxFeePerGas") * 110)

    def test_replacement_over_the_cap_waits(self):
        j = str(self.dir / "j.json")
        self.chain.mine = False
        rc, out = self.sign("--journal", j, "--max-bumps", "0", "--priority-fee-wei", "1gwei", max_fee="3gwei")
        self.assertEqual((rc, out["error"]), (6, "stuck"))
        self.chain.pending = 4
        rc, out = self.sign("--journal", j, "--replace-pending", "--priority-fee-wei", "1gwei", max_fee="3gwei",
                            data=self.other())
        self.assertEqual((rc, out["error"]), (7, "pending_other"))
        self.assertIn("would pass the caps", out["message"])
        self.assertEqual(len(self.chain.sent), 1)


class PublicSettleTest(unittest.TestCase):
    """The public-chain worker with the chain and the signer stubbed."""
    PV = ("0x31564e476400000000000000a1f1f50200000000bd78965456d1933dd22a4cf3c0074cb9741a5041b9cf04742ce868776c3bf194"
          "5b78fe44339282f503ec2fff1e7afb77f7a58f170c1d0ed923480f1f7d1b5afcabf1f50200000000b25f72b96e43247d0f3084997a36630b"
          "758fcb157a0785c5a3a161f6d56e07e8f065eb4db1117b19274903be87ab8196196319f0a0f5daac11199aed24a5a061" + "00" * 100)

    def setUp(self):
        import settle_public
        self.sp = settle_public
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = Path(self.tmp.name)
        self.events, self.sent = [], []
        caps = {"maxFeeWei": 5 * 10 ** 7, "maxCostWei": 5 * 10 ** 16, "minBalanceWei": 2 * 10 ** 18, "receiptTimeoutS": 1,
                "maxBumps": 1, "priorityWei": None}
        reuse = {k: "0x%040x" % (i + 1) for i, k in enumerate(settle_public.REUSE_KEYS)}
        self.ps = settle_public.PublicSettle(settle_signer.load_chain("sepolia"), "http://127.0.0.1:9", "/nonexistent", str(d),
                                             reuse, {"sourceChainId": 100}, caps, str(d), str(d),
                                             lambda stage, status, **kw: self.events.append(dict(kw, stage=stage, status=status)),
                                             retry_s=0, poll_s=0)
        self.base, self.balance, self.term = 10 ** 6, 9 * 10 ** 18, (0, "0x" + "00" * 32)

        def rpc(method, *params):
            if method == "eth_getBlockByNumber":
                return {"baseFeePerGas": hex(self.base)}
            if method == "eth_maxPriorityFeePerGas":
                return "0x2"
            if method == "eth_getBalance":
                return hex(self.balance)
            if method == "eth_getTransactionCount":
                return "0x7"
            if method == "eth_getTransactionReceipt":
                return {"logs": [{"topics": [settle_public.RANGE_VERIFIED_MULTI], "data": "0x" + "00" * 96 + "%064x" % 3}]}
            raise AssertionError(method)
        self.ps.rpc = rpc
        self.ps.terminal = lambda c: self.term
        self.deploys = []

        def deploy(anchor, reason, epoch):
            self.deploys.append((anchor["number"], reason))
            self.ps.contract = "0x" + "dd" * 20
            self.term = (anchor["number"], anchor["hash"])
            return self.ps.contract
        self.ps.deploy = deploy

        def send(epoch, data, to=None, create=None, what=""):
            self.sent.append((to, data))
            return self.replies.pop(0) if self.replies else {"ok": True, "txHash": "0x" + "ab" * 32, "gasUsed": 4625304, "nonce": 7}
        self.ps.send = send
        self.replies = []

    def post(self, epoch=0):
        it = dict(kind="post", epoch=epoch, name="49672610-49672619", **{"from": 49672610, "to": 49672619},
                  pv=self.PV, data=b"\x01", queuedAt=time.time())
        self.ps.post_item(it)
        return [e for e in self.events if e["stage"] == "settle"][-1]

    def test_pv_fields(self):
        f = self.sp.pv_fields(self.PV)
        self.assertEqual((f["anchorNumber"], f["terminalNumber"]), (49672609, 49672619))
        self.assertEqual(f["anchorStateRoot"], "0x5b78fe44339282f503ec2fff1e7afb77f7a58f170c1d0ed923480f1f7d1b5afc")

    def test_continuity_deploys_at_the_range_anchor_then_posts(self):
        e = self.post()
        self.assertEqual(self.deploys, [(49672609, "continuity: no contract for anchor 49672609")])
        self.assertEqual((e["status"], e["verifiedLegs"], e["settleGas"], e["contract"]), ("done", 3, 4625304, "0x" + "dd" * 20))
        self.assertEqual(e["explorerUrl"], "https://sepolia.etherscan.io/tx/0x" + "ab" * 32)
        self.term = (49672609, "0x" + "11" * 32)
        self.post()
        self.assertEqual(self.deploys[-1][1], "continuity: contract terminal 49672609, range anchor 49672609")

    def test_gas_price_over_the_cap_skips_without_a_tx(self):
        self.base = 6 * 10 ** 7
        e = self.post()
        self.assertEqual((e["status"], e["skip"]), ("skipped", "gas_price"))
        self.assertEqual(e["reason"], "skipped: gas price 0.06 gwei > cap 0.05 gwei")
        self.assertEqual((self.sent, self.deploys), ([], []))
        self.assertEqual(self.ps.snapshot()["state"], "gas_price")

    def test_balance_floor_stops_posting(self):
        self.balance = 2 * 10 ** 18 - 1
        e = self.post()
        self.assertEqual((e["status"], e["skip"]), ("skipped", "low_balance"))
        self.assertIn("low balance: 2.0000 ETH < 2 ETH", e["reason"])
        self.assertEqual(self.sent, [])
        self.assertEqual(self.ps.snapshot()["state"], "low_balance")

    def test_signer_fee_refusal_is_a_skip_and_revert_a_failure(self):
        self.replies = [{"ok": False, "error": "cost_cap", "message": "gas x max fee exceeds the cost cap"}]
        self.assertEqual(self.post()["skip"], "cost_cap")
        self.assertEqual(self.ps.snapshot()["state"], "cost_cap")
        self.replies = [{"ok": False, "error": "reverted", "message": "tx reverted", "txHash": "0x" + "99" * 32}]
        e = self.post()
        self.assertEqual((e["status"], e["txHash"]), ("failed", "0x" + "99" * 32))

    def test_estimate_revert_from_a_lagging_node_is_retried(self):
        self.replies = [{"ok": False, "error": "revert", "message": "estimate reverted: AnchorMismatch"}] * 2
        self.assertEqual(self.post()["status"], "done")
        self.assertEqual(len(self.sent), 3)
        self.replies = [{"ok": False, "error": "revert", "message": "estimate reverted: AnchorMismatch"}] * 4
        self.assertEqual(self.post()["status"], "failed")

    def test_pending_other_resyncs_the_nonce_and_retries(self):
        self.ps.nonce = 5
        self.replies = [{"ok": False, "error": "pending_other", "message": "pending"}]
        e = self.post()
        self.assertEqual(e["status"], "done")
        self.assertEqual(len(self.sent), 2)
        warn = [x for x in self.events if x["stage"] == "loop" and "re-synced" in x["message"]]
        self.assertEqual(len(warn), 1)
        self.assertIn("local 5, chain 7", warn[0]["message"])

    def test_reanchor_abandons_queued_posts_of_the_old_epoch(self):
        self.ps.post(1, {"name": "1-10", "from": 1, "to": 10})
        self.ps.reanchor(2)
        self.assertEqual((list(self.ps.q), self.deploys), ([], []))
        self.assertEqual(self.events[-1]["skip"], "abandoned")
        e = self.post(epoch=1)
        self.assertEqual((e["skip"], self.sent), ("abandoned", []))

    def pv(self, anchor, terminal):
        b = bytearray(256)
        b[12:20], b[20:52] = anchor.to_bytes(8, "little"), anchor.to_bytes(32, "big")
        b[84:92], b[92:124] = terminal.to_bytes(8, "little"), terminal.to_bytes(32, "big")
        return "0x" + b.hex()

    def post_range(self, epoch, f, t):
        self.ps.post_item(dict(kind="post", epoch=epoch, name="%d-%d" % (f, t), **{"from": f, "to": t},
                               pv=self.pv(f - 1, t), data=b"\x01", queuedAt=time.time()))
        return [e for e in self.events if e["stage"] == "settle"][-1]

    def test_failed_ranges_deploy_nothing(self):
        for epoch in range(1, 6):
            self.ps.reanchor(epoch)
        self.assertEqual((self.deploys, self.sent), ([], []))

    def test_failed_range_then_proved_range_deploys_once_at_post_time(self):
        self.ps.contract = "0x" + "cc" * 20
        self.term = (10, "0x%064x" % 10)
        self.ps.reanchor(1)
        self.ps.reanchor(2)
        self.assertEqual(self.deploys, [])
        self.assertEqual(self.post_range(2, 31, 40)["status"], "done")
        self.assertEqual([d[0] for d in self.deploys], [30])
        self.assertEqual(self.sent[-1][0], "0x" + "dd" * 20)
        self.assertEqual(self.ps.snapshot()["contract"], "0x" + "dd" * 20)

    def test_continuous_ranges_deploy_nothing(self):
        c = "0x" + "cc" * 20
        self.ps.contract, self.term = c, (10, "0x%064x" % 10)
        for f in (11, 21, 31):
            self.assertEqual(self.post_range(0, f, f + 9)["status"], "done")
        self.assertEqual((self.deploys, [x[0] for x in self.sent]), ([], [c] * 3))

    def test_status_keeps_the_recorded_multi_until_a_post_deploys(self):
        old = "0x" + "77" * 20
        (Path(self.tmp.name) / "deployment.json").write_text(json.dumps({
            "chainId": self.ps.chain_id, "poster": self.ps.wallet, "rangeVerifier": old, "anchor": {"number": 5}}))
        self.ps.load_shown()
        self.ps.reanchor(1)
        self.assertEqual((self.ps.contract, self.ps.snapshot()["contract"], self.deploys), (None, old, []))
        self.post_range(1, 31, 40)
        self.assertEqual((len(self.deploys), self.ps.snapshot()["contract"]), (1, "0x" + "dd" * 20))

    def test_post_trusts_its_own_receipt_over_a_lagging_terminal_read(self):
        c = "0x" + "dd" * 20
        self.ps.contract = c
        want = (49672609, "0x" + self.PV[2 + 2 * 20: 2 + 2 * 52])
        self.ps.expect[c] = want
        reads = []
        self.ps.terminal = lambda c_: reads.append(c_) or (49672600, "0x" + "00" * 32)
        self.post()
        self.assertEqual((self.deploys, len(self.sent), reads), ([], 1, []))

    def test_a_real_continuity_mismatch_still_redeploys(self):
        c = "0x" + "dd" * 20
        self.ps.contract = c
        self.ps.expect[c] = (1, "0x" + "01" * 32)
        self.term = (49672600, "0x" + "00" * 32)
        self.post()
        self.assertEqual(self.deploys, [(49672609, "continuity: contract terminal 49672600, range anchor 49672609")])

    def test_done_event_has_the_breakdown_and_no_terminal_poll_after_the_receipt(self):
        reads, receipts = [], []
        self.ps.terminal = lambda c: reads.append(c) or self.term
        rpc = self.ps.rpc

        def counting(m, *a):
            receipts.append(m) if m == "eth_getTransactionReceipt" else None
            return rpc(m, *a)
        self.ps.rpc = counting
        self.replies = [{"ok": True, "txHash": "0x" + "ab" * 32, "gasUsed": 1, "nonce": 7, "submitMs": 5, "confirmMs": 6}]
        it = dict(kind="post", epoch=0, name="r", **{"from": 49672610, "to": 49672619}, pv=self.PV, data=b"\x01",
                  queuedAt=time.time() - 3)
        self.ps.post_item(it)
        e = [x for x in self.events if x["stage"] == "settle"][-1]
        self.assertEqual((e["status"], e["submitMs"], e["confirmMs"]), ("done", 5, 6))
        self.assertGreaterEqual(e["waitMs"], 3000)
        self.assertGreaterEqual(e["queuedMs"], e["waitMs"] + e["preSendMs"] + e["postConfirmMs"] - 5)
        self.assertTrue(all(isinstance(e[k], int) and e[k] >= 0 for k in ("waitMs", "preSendMs", "postConfirmMs")))
        self.assertEqual(e["settledTerminal"], 49672619)
        self.assertEqual(reads, [])  # the deploy stub sets the anchor; no read after the receipt
        self.assertEqual(len(receipts), 1)

    def test_receipt_without_the_log_fails(self):
        self.ps.poll_s = 0
        rpc = self.ps.rpc
        self.ps.rpc = lambda m, *a: {"logs": []} if m == "eth_getTransactionReceipt" else rpc(m, *a)
        e = self.post()
        self.assertEqual(e["status"], "failed")
        self.assertIn("RangeVerified", e["error"])

    def test_deploy_is_recorded_before_checks_and_retried_on_a_lagging_node(self):
        sp, ps = self.sp, self.ps
        ps.checked, ps.initcode, ps.ab_root, ps.keys = True, b"\x00", "0x" + "ee" * 32, {
            "sourceChainId": 100, "airbenderProgramVK": "0x" + "01" * 32}
        legs = [("0x" + "01" * 20, "0x" + "02" * 32, "0x" + "03" * 32, "0x" + "04" * 32)] * 2
        ps.legs = lambda: legs
        ps.wallet = "0x" + "aa" * 20
        anchor = {"number": 5, "hash": "0x" + "11" * 32, "stateRoot": "0x" + "22" * 32}
        lag = [3]

        def call(to, sig, arg=b""):
            if lag[0]:
                lag[0] -= 1
                return "0x"
            return "0x" + "".join("%064x" % int(x, 16) if i else "%064x" % int(x, 16) for i, x in enumerate(legs[0]))
        ps.call = call
        ps.word = lambda to, sig, arg=b"": "0x%064x" % 2
        ps.terminal = lambda c: (5, "0x" + "11" * 32)
        calls = []
        ps.send = lambda epoch, data, to=None, create=None, what="": (calls.append(1) or (
            {"ok": False, "error": "pending_other", "message": "x"} if len(calls) == 1 else
            {"ok": True, "txHash": "0x" + "ab" * 32, "contractAddress": "0x" + "cc" * 20, "gasUsed": 1}))
        c = type(ps).deploy(ps, anchor, "start", 0)
        self.assertEqual((c, len(calls)), ("0x" + "cc" * 20, 2))
        self.assertTrue((Path(self.tmp.name) / "deployment.json").exists())

    def test_signer_stderr_is_logged_with_timestamps_and_no_key(self):
        d = Path(self.tmp.name)
        key = "ab" * 32
        (d / "k").write_text("0x" + key + "\n")
        fake = d / "fake_signer.py"
        fake.write_text("import sys\nk = open(sys.argv[sys.argv.index('--key-file') + 1]).read().strip()\n"
                        "print('warn %s and %s' % (k, k[2:]), file=sys.stderr)\n"
                        "print('{\"ok\": true, \"txHash\": \"0x1\", \"nonce\": 1}')\n")
        ps = self.ps
        del ps.send
        ps.signer, ps.key_file = str(fake), str(d / "k")
        ps.signer_log = self.sp.SignerLog(d / "logs" / "signer.log", str(d / "k"))
        out = ps.send(0, b"\x01", to="0x" + "dd" * 20)
        self.assertTrue(out["ok"])
        text = (d / "logs" / "signer.log").read_text()
        self.assertRegex(text, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ warn <redacted> and <redacted>\n$")
        self.assertNotIn(key, text)

    def test_signer_log_rotates_at_the_size_limit_and_keeps_one_old_file(self):
        log = self.sp.SignerLog(Path(self.tmp.name) / "logs" / "signer.log", max_bytes=200)
        for i in range(40):
            log.write(["line %d %s" % (i, "x" * 20)])
        files = sorted(x.name for x in (Path(self.tmp.name) / "logs").iterdir())
        self.assertEqual(files, ["signer.log", "signer.log.1"])
        cur = (Path(self.tmp.name) / "logs" / "signer.log").read_text()
        self.assertLessEqual(len(cur), 200 + 60)
        self.assertIn("line 39 ", cur)

    def test_reused_contracts_are_config(self):
        r = self.sp.load_reuse("", settle_signer.load_chain("sepolia"))
        self.assertEqual(r["airbenderAdapter"], "0xcd4f815894b61e061bd18aa2a0f81e4fea7b7fad")
        self.assertEqual(r["ziskVerifier"], "0x49c14d81e151488268d2643dd22b0ba64fb553dc")
        with self.assertRaisesRegex(ValueError, "ziskVerifier"):
            self.sp.load_reuse("", settle_signer.load_chain("local"))


class PosterTest(SignerBase):
    def test_terminal_and_calldata_forms(self):
        hp = settle_poster.SettlePoster(CHAIN, self.url, CONTRACT, str(self.key), 20 * GWEI, 10 ** 17)
        self.assertEqual(hp.chain_guard(), SEPOLIA)
        self.chain.call_tags.clear()
        self.assertEqual(hp.read_terminal(), self.chain.terminal)
        self.assertEqual(self.chain.call_tags, ["0x10"] * 3)
        self.assertEqual(hp.address(), DEV_ADDR)
        info = hp.contract_info()
        self.assertEqual((info["chainId"], info["poster"], info["proofSystem"]), (100, DEV_ADDR, "zisk-pilfflonk-blake3-v1.4.0"))
        real = Path(os.environ.get("Z6M_TEST_EXPORT_JSON", "/nonexistent"))
        if real.exists():
            pv, proof, agg = settle_poster.calldata_from(real)
            r = settle_poster.stream_range(pv)
            self.assertEqual((r["chainId"], r["anchorNumber"], r["terminalNumber"], agg), (100, 49612126, 49612128, True))
            self.assertEqual(len(proof), 2 + 2 * 32 * 211)

    def test_wrong_chain_refused(self):
        self.chain.chain_id = 31337
        hp = settle_poster.SettlePoster(CHAIN, self.url, CONTRACT, str(self.key), 20 * GWEI, 10 ** 17)
        with self.assertRaisesRegex(settle_poster.SettleError, "the configured sepolia-rehearsal is 11155111"):
            hp.chain_guard()

    def test_low_balance_raises(self):
        self.chain.balance = 1
        hp = settle_poster.SettlePoster(CHAIN, self.url, CONTRACT, str(self.key), 20 * GWEI, 10 ** 17, tmp_dir=str(self.dir))
        with self.assertRaises(settle_poster.LowBalance) as cm:
            hp.submit("0x" + "01" * 256, "0x" + "02" * 6752, True)
        self.assertEqual(cm.exception.out["balance"], 1)


class LoopSettleTest(SignerBase):
    KEYS = {"programVK": "0x" + "01" * 32, "rootC": "0x" + "02" * 32, "recurserVK": "0x" + "03" * 32}

    def argv(self, *extra):
        keys = self.dir / "keys.json"
        keys.write_text(json.dumps(self.KEYS))
        elf = self.dir / "guest.elf"
        elf.write_bytes(b"block")
        return ["--run-dir", str(self.dir / "run"), "--chain", "gnosis", "--chain-id", "100", "--witness-source", "dir",
                "--witness-dir", str(self.dir), "--dir-from", "5", "--backend", "zisk", "--elf", str(elf),
                "--keys-json", str(keys), "--zisk-cli", "/z/c", "--zisk-dev-cli", "/z/d", "--zisk-host", "/z/h",
                "--aggregation-toml", "/z/a.toml", *extra]

    def settled(self, *extra):
        return self.argv("--settle-chain", REH, "--settle-rpc", self.url, "--settle-contract", CONTRACT,
                         "--poster-key-file", str(self.key), *extra)

    def refused(self, argv):
        import contextlib
        import io
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            z6m_live.parse_args(argv)
        return err.getvalue()

    def loop(self, argv):
        loop = z6m_live.Loop(z6m_live.parse_args(argv))
        self.addCleanup(loop.events.close)
        loop.emitted = []
        orig = loop.emit

        def emit(stage, status, rg=None, **kw):
            orig(stage, status, rg, **kw)
            loop.emitted.append(json.loads((loop.live / "events.jsonl").read_text().splitlines()[-1]))
        loop.emit = emit
        return loop

    def test_settle_config_checks(self):
        self.assertIn("needs --backend zisk", self.refused(self.settled("--backend", "mock")))
        self.assertIn("--settle-contract 0x", self.refused(self.settled("--settle-contract", "0x12")))
        self.assertIn("--poster-key-file", self.refused(self.settled("--poster-key-file", str(self.dir / "none"))))
        self.assertIn("not --deploy-verifier", self.refused(self.settled("--verifier-address", "0x" + "cc" * 20)))
        self.assertIn("other than anvil", self.refused(self.argv("--verifier-address", "0x" + "cc" * 20,
                                                                          "--settle-contract", CONTRACT)))
        a = z6m_live.parse_args(self.settled())
        self.assertEqual((a.range_size, a.settle_chain, a.settle_min_balance_submits), (10, REH, 50))

    def test_resume_reads_the_contract_terminal(self):
        loop = self.loop(self.settled())
        loop.load_keys()
        loop.ensure_deployment()
        self.assertEqual(loop.read_terminal(), 49612126)
        self.assertEqual((loop.terminal_hash, loop.terminal_root, loop.next_from()),
                         ("0x" + "ab" * 32, "0x" + "cd" * 32, 49612127))
        self.assertEqual(loop.poster, DEV_ADDR)
        d = json.loads((loop.live / "deployment.json").read_text())
        self.assertEqual((d["chainId"], d["rangeVerifier"], d["settleChain"]), (SEPOLIA, CONTRACT, REH))
        self.assertEqual(self.chain.sent, [])

    def test_contract_mismatch_refused(self):
        for attr, val, msg in (("keys", ("0x" + "09" * 32,) * 3, "differs from the loop"),
                               ("poster", "0x" + "77" * 20, "is not the key file's address"),
                               ("source_chain", 10200, "source chain 10200"), ("chain_id", 31337, "the configured sepolia-rehearsal is 11155111")):
            chain = FakeChain()
            setattr(chain, attr, val)
            srv, url = serve(chain)
            self.addCleanup(stop, srv)
            loop = self.loop(self.argv("--settle-chain", REH, "--settle-rpc", url, "--settle-contract", CONTRACT,
                                       "--poster-key-file", str(self.key)))
            loop.load_keys()
            with self.assertRaisesRegex(z6m_live.Fatal, msg):
                loop.ensure_deployment()

    def range_job(self, loop, f, t):
        job = z6m_live.Job("range", f, t, 1, loop.store)
        job.hashes = {}
        for n in range(f, t + 1):
            h = "0x%064x" % n
            loop.blocks[n] = {"hash": h, "parentHash": "0x%064x" % (n - 1), "timestamp": int(time.time()) - 60,
                              "startedAt": time.time(), "txs": 1, "gasUsed": 21000}
            job.hashes[n] = h
        job.fwd["wrap"] = {"tool": "cargo-zisk 1.4.0", "prover": "zisk", "real": True, "gpu": 0,
                           "hardwareId": "gpu:abc", "proofBytes": 520858, "proveMs": 3600}
        return job

    def ready(self, loop, f, t):
        loop.load_keys()
        loop.ensure_deployment()
        loop.read_terminal()
        loop.tip, loop.head_hash = t + 2, "0x%064x" % (t + 2)
        for n in (t + 1, t + 2):
            loop.blocks[n] = {"hash": "0x%064x" % n, "parentHash": "0x%064x" % (n - 1), "timestamp": 0}
        loop.poll_head = lambda: True
        job = self.range_job(loop, f, t)
        cd = Path(loop.calldata_path(job))
        cd.parent.mkdir(parents=True, exist_ok=True)
        pv = bytearray(256)
        pv[92:124] = bytes.fromhex(job.hashes[t][2:])
        cd.write_text(json.dumps({"publicValues": "0x" + pv.hex(), "proof": ["0x" + "00" * 32] * 211, "isAggregate": True}))
        return job

    def test_settlement_event_fields_and_lag(self):
        loop = self.loop(self.settled())
        job = self.ready(loop, 49612127, 49612136)

        def submit(pv, proof, agg, name):
            self.assertEqual((len(proof), agg, name), (2 + 64 * 211, True, job.name))
            self.chain.terminal = (49612136, "0x%064x" % 49612136, "0x" + "ee" * 32)
            return {"ok": True, "txHash": "0x" + "5a" * 32, "gasUsed": 493376, "effectiveGasPrice": 2 * GWEI,
                    "blockNumber": 777, "status": 1, "calldataMs": 3, "submitMs": 40, "confirmMs": 12000}
        loop.settle.submit = submit
        loop.settle_job(job)
        settle = [e for e in loop.emitted if e["stage"] == "settle" and e["status"] == "done"][-1]
        want = {"chain": REH, "chainId": SEPOLIA, "contract": CONTRACT, "txHash": "0x" + "5a" * 32, "gasUsed": 493376,
                "effectiveGasPrice": 2 * GWEI, "blockNumber": 777, "prover": "zisk", "tool": "cargo-zisk 1.4.0",
                "real": True, "proofBytes": 520858, "proveMs": 3600, "gpu": 0, "hardwareId": "gpu:abc",
                "tipBlock": 49612138, "rangeEnd": 49612136, "lagBlocks": 2, "submitMs": 40, "confirmMs": 12000}
        self.assertEqual({k: settle.get(k) for k in want}, want)
        self.assertGreaterEqual(settle["lagSeconds"], 59)
        self.assertGreaterEqual(settle["calldataMs"], 3)
        rng = [e for e in loop.emitted if e["stage"] == "range" and e["status"] == "done"][-1]
        for k in ("tipBlock", "rangeEnd", "lagBlocks", "lagSeconds"):
            self.assertIn(k, rng)
        self.assertEqual(loop.terminal, 49612136)
        lines = [json.loads(x) for x in (Path(loop.store) / "events.jsonl").read_text().splitlines()]
        st = [e for e in lines if e.get("kind") == "settle"][-1]
        self.assertEqual({k: st.get(k) for k in ("event", "result", "from", "to", "submitMs", "confirmMs", "settleChainId")},
                         {"event": "job", "result": "done", "from": 49612127, "to": 49612136, "submitMs": 40,
                          "confirmMs": 12000, "settleChainId": SEPOLIA})

    def test_already_settled_range_is_not_resubmitted(self):
        loop = self.loop(self.settled())
        self.chain.terminal = (49612126, "0x%064x" % 49612126, "0x" + "cd" * 32)
        job = self.ready(loop, 49612117, 49612126)
        loop.settle.submit = unittest.mock.Mock(side_effect=AssertionError("resubmitted"))
        loop.settle_job(job)
        done = [e for e in loop.emitted if e["stage"] == "settle" and e["status"] == "done"][-1]
        self.assertEqual(done["message"], "already settled")
        self.assertFalse(loop.halted)

    def test_already_settled_with_another_hash_halts(self):
        loop = self.loop(self.settled())
        job = self.ready(loop, 49612117, 49612126)
        loop.settle.submit = unittest.mock.Mock(side_effect=AssertionError("resubmitted"))
        loop.settle_job(job)
        halted = [e for e in loop.emitted if e["stage"] == "loop" and e["status"] == "settle_halted"]
        self.assertEqual(len(halted), 1)
        self.assertIn("has hash 0x" + "ab" * 32, halted[0]["reason"])
        self.assertTrue(loop.halted)
        self.assertFalse([e for e in loop.emitted if e["stage"] == "settle" and e["status"] == "done"])

    def test_breaker_two_reverts(self):
        loop = self.loop(self.settled())
        job = self.ready(loop, 49612127, 49612136)
        loop.settle.submit = unittest.mock.Mock(side_effect=settle_poster.SettleError(
            "reverted", "tx reverted", {"txHash": "0x" + "77" * 32, "bumps": 0}))
        loop.settle_job(job)
        self.assertFalse(loop.halted)
        loop.settle_job(job)
        self.assertTrue(loop.halted)
        halted = [e for e in loop.emitted if e["stage"] == "loop" and e["status"] == "settle_halted"]
        self.assertEqual(len(halted), 1)
        self.assertIn("2 consecutive on-chain reverts", halted[0]["reason"])
        self.assertEqual(loop.settle.submit.call_count, 2)

    def test_named_estimate_reverts_count_toward_the_breaker(self):
        loop = self.loop(self.settled())
        job = self.ready(loop, 49612127, 49612136)
        loop.settle.submit = unittest.mock.Mock(side_effect=settle_poster.SettleError(
            "revert", "estimate reverted: AnchorMismatch", {"reason": "AnchorMismatch"}))
        loop.settle_job(job)
        self.assertFalse(loop.halted)
        loop.settle_job(job)
        self.assertTrue(loop.halted)

    def test_fake_wrap_is_refused_off_the_local_chain(self):
        loop = self.loop(self.settled())
        job = self.ready(loop, 49612127, 49612136)
        loop.settle.submit = unittest.mock.Mock()
        for tags in ({"real": False}, {"tool": "fake"}):
            job.fwd["wrap"] = dict(tags)
            loop.settle_job(job)
            loop.settle.submit.assert_not_called()
            self.assertIn("refusing to settle a fake wrap", loop.last_error)

    def test_halt_waits_for_a_confirming_second_read(self):
        loop = self.loop(self.settled())
        self.ready(loop, 49612127, 49612136)
        loop.blocks[49612127] = {"hash": "0x%064x" % 49612127, "parentHash": "0x" + "ab" * 32, "timestamp": 0}
        loop.terminal_hash = "0x" + "11" * 32  # a stale read from another backend
        loop.check_reorgs()
        self.assertFalse(loop.halted)
        self.assertEqual(loop.terminal_hash, "0x" + "ab" * 32)
        loop.blocks[49612127]["parentHash"] = "0x" + "99" * 32
        loop.check_reorgs()
        self.assertTrue(loop.halted)

    def test_breaker_survives_a_restart(self):
        revert = settle_poster.SettleError("reverted", "tx reverted", {"txHash": "0x" + "77" * 32, "bumps": 0})
        loop = self.loop(self.settled())
        job = self.ready(loop, 49612127, 49612136)
        loop.settle.submit = unittest.mock.Mock(side_effect=revert)
        loop.settle_job(job)
        self.assertEqual((loop.revert_streak, loop.halted), (1, False))
        again = self.loop(self.settled())
        job = self.ready(again, 49612127, 49612136)
        self.assertEqual(again.revert_streak, 1)
        again.settle.submit = unittest.mock.Mock(side_effect=revert)
        again.settle_job(job)
        self.assertTrue(again.halted)
        third = self.loop(self.settled())
        self.ready(third, 49612127, 49612136)
        self.assertTrue(third.halted)
        self.assertIn("2 consecutive on-chain reverts", third.halt_reason)
        saved = json.loads((third.live / "settle_breaker.json").read_text())
        self.assertEqual(list(saved), ["%d:%s:%s" % (SEPOLIA, CONTRACT.lower(), third.verifier.lower())])
        self.assertNotIn(self.key.read_text().strip()[-16:], (third.live / "settle_breaker.json").read_text())

    def test_unreadable_breaker_halts(self):
        loop = self.loop(self.settled())
        (loop.live / "settle_breaker.json").write_text("{")
        self.ready(loop, 49612127, 49612136)
        self.assertTrue(loop.halted)
        self.assertIn("unreadable", loop.halt_reason)

    def test_breaker_three_bumps(self):
        loop = self.loop(self.settled())
        job = self.ready(loop, 49612127, 49612136)
        loop.settle.submit = unittest.mock.Mock(side_effect=settle_poster.SettleError(
            "stuck", "not mined", {"txHash": "0x" + "78" * 32, "bumps": 3}))
        loop.settle_job(job)
        self.assertTrue(loop.halted)
        halted = [e for e in loop.emitted if e["stage"] == "loop" and e["status"] == "settle_halted"]
        self.assertIn("3 stuck-tx fee bumps", halted[0]["reason"])

    def test_low_balance_stops_the_loop(self):
        loop = self.loop(self.settled())
        job = self.ready(loop, 49612127, 49612136)
        self.chain.balance = 10
        loop.settle_job(job)
        self.assertEqual((loop.exit_code, loop.stop), (z6m_live.LOW_BALANCE_EXIT, True))
        lb = [e for e in loop.emitted if e["stage"] == "loop" and e["status"] == "low_balance"]
        self.assertEqual(len(lb), 1)
        self.assertEqual((lb[0]["balance"], lb[0]["minBalance"], lb[0]["chainId"]), (10, 2 * 10 ** 18, SEPOLIA))
        self.assertEqual(self.chain.sent, [])

    def test_range_of_ten_is_one_tree_one_wrap(self):
        loop = self.loop(self.settled())
        job = z6m_live.Job("range", 101, 110, 1, loop.store)
        self.assertEqual([loop.expected(job, k) for k in z6m_live.STAGES], [10, 10, 9, 1, 1])
        loop.terminal, loop.proven_head, loop.tip, loop.head_hash = 100, 125, 125, "0x%064x" % 125
        for n in range(101, 126):
            loop.blocks[n] = {"hash": "0x%064x" % n, "parentHash": "0x%064x" % (n - 1), "provenAt": time.time()}
        started = []
        loop.start_job = lambda kind, f, t: started.append((kind, f, t))
        loop.next_job(time.time())
        self.assertEqual(started, [("range", 101, 110)])
        self.assertIn("--stop-after", (loop.load_keys() or loop).driver_cmd(5, 5, "block"))
        self.assertNotIn("--stop-after", loop.driver_cmd(101, 110, "range"))


class KeyExposureTest(SignerBase):
    """No child of the poster carries the key in its argv or environment; key holders are not dumpable."""

    def children(self, sealed):
        parent = {}
        for d in os.listdir("/proc"):
            if d.isdigit():
                try:
                    parent[int(d)] = int(Path("/proc/%s/stat" % d).read_text().rsplit(")", 1)[1].split()[1])
                except (OSError, ValueError, IndexError):
                    pass
        mine, grew = {os.getpid()}, True
        while grew:
            add = {p for p, pp in parent.items() if pp in mine and p not in mine}
            mine |= add
            grew = bool(add)
        seen = {}
        for pid in mine - {os.getpid()}:
            try:
                cmd = Path("/proc/%d/cmdline" % pid).read_bytes()
            except OSError:
                continue
            try:
                env = Path("/proc/%d/environ" % pid).read_bytes()
            except PermissionError:
                env = b""
                sealed.add(cmd)
            except OSError:
                continue
            seen[pid] = (cmd, env)
        return seen

    def test_poster_children_never_carry_the_key(self):
        real = shutil.which("cast")
        shim_dir = self.dir / "shim"
        shim_dir.mkdir()
        log = self.dir / "cast_argv_env.log"
        shim = shim_dir / "cast"
        shim.write_text("#!/bin/sh\n{ cat /proc/$$/cmdline; printf '\\nENV\\n'; cat /proc/$$/environ; printf '\\nLIM\\n'; "
                        "grep 'core file' /proc/$$/limits; printf 'PARENT\\n'; cat /proc/$PPID/cmdline; printf '\\n--\\n'; } >> %s\nsleep 1\n"
                        "exec %s \"$@\"\n" % (log, real))
        shim.chmod(0o755)
        snaps, sealed, done = set(), set(), threading.Event()

        def poll():
            while not done.is_set():
                snaps.update(self.children(sealed).values())
        t = threading.Thread(target=poll, daemon=True)
        env = dict(os.environ, PATH="%s:%s" % (shim_dir, os.environ["PATH"]))
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            t.start()
            try:
                hp = settle_poster.SettlePoster(CHAIN, self.url, CONTRACT, str(self.key), 20 * GWEI, 10 ** 17,
                                                tmp_dir=str(self.dir))
                out = hp.submit("0x" + "01" * 256, "0x" + "02" * 6752, True)
            finally:
                done.set()
                t.join()
        self.assertTrue(out["ok"])
        self.assertEqual(len(self.chain.sent), 1)
        calls = log.read_bytes()
        self.assertGreaterEqual(calls.count(b"\n--\n"), 3)  # wallet address, mktx, decode-transaction
        self.assertIn(b"--interactive", calls)
        by_signer = [r for r in calls.split(b"\n--\n")[:-1] if b"settle_signer.py" in r.split(b"PARENT\n")[1]]
        self.assertGreaterEqual(len(by_signer), 3)  # wallet address, mktx, decode-transaction
        for rec in by_signer:
            env = rec.split(b"\nENV\n")[1].split(b"\nLIM\n")[0]
            names = {kv.split(b"=")[0] for kv in env.split(b"\0") if kv}
            self.assertLessEqual(names, {b"PATH", b"HOME", b"LANG"})
            self.assertRegex(rec.split(b"\nLIM\n")[1].decode(), r"Max core file size\s+0\s+0\s")
        self.assertTrue(any(b"settle_signer.py" in c for c in sealed), "signer environ stayed readable: still dumpable")
        cmdlines = [c for c, _ in snaps] + list(sealed)
        self.assertTrue(any(b"settle_signer.py" in c for c in cmdlines))
        self.assertTrue(any(c.startswith(b"sleep\0") or b"/cast\0" in c for c in cmdlines))  # the signer's subtree
        for blob in [calls] + [c + e for c, e in snaps]:
            for form in (DEV_KEY.encode(), DEV_KEY.upper().encode()):
                self.assertNotIn(form, blob)
        subprocess.run([str(shim), "wallet", "address", "--private-key", "0x" + DEV_KEY], capture_output=True, timeout=60)
        self.assertIn(DEV_KEY.encode(), log.read_bytes())  # the shim does catch argv


if __name__ == "__main__":
    unittest.main()
