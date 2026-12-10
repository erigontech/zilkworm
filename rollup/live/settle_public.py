# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Posts 2 of 2 ranges to a public chain through settle_signer.py."""
import collections
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ethtx  # noqa: E402
import settle_signer  # noqa: E402

SIGNER = str(Path(__file__).resolve().parent / "settle_signer.py")
REUSE_KEYS = ("ziskVerifier", "ziskAdapter", "airbenderSetupData", "airbenderRegistry", "airbenderWrapVerifier",
              "airbenderAdapter")
MULTI_SIG = "constructor(uint64,(address,bytes32,bytes32,bytes32)[],uint256,address,uint64,bytes32,bytes32)"
RANGE_VERIFIED_MULTI = "0x60be8f266e0335c62521b62dec8d655fe4add5d6e6053f090d89043305897116"
# signer errors that mean "not sent, fees or funds"
OLD_DEPLOYMENTS_KEEP = 50
SKIP_ERRORS = {"fee_cap": "gas price", "cost_cap": "cost", "low_balance": "low balance"}
SKIP_KIND = {"fee_cap": "gas_price", "cost_cap": "cost_cap", "low_balance": "low_balance"}
RETRY_ERRORS = ("rpc", "pending_other")
POST_RETRY_ERRORS = RETRY_ERRORS + ("revert",)  # a lagging node reverts the estimate


class PublicSettleError(Exception):
    pass


class SignerLog:
    """Timestamped signer stderr in one file, rotated to .1 at max_bytes; the key never reaches it."""

    def __init__(self, path, key_file="", max_bytes=1 << 20):
        self.path, self.key_file, self.max_bytes = Path(path), key_file, max_bytes
        self.lock = threading.Lock()
        self.secrets = None

    def redact(self, line):
        if self.secrets is None:
            try:
                k = Path(self.key_file).read_text().strip()
                k = k[2:] if k[:2].lower() == "0x" else k
                self.secrets = ["0x" + k, k] if len(k) >= 16 else []
            except (OSError, ValueError):
                self.secrets = []
        for k in self.secrets:
            line = line.replace(k, "<redacted>")
        return line

    def write(self, lines):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        text = "".join("%s %s\n" % (stamp, self.redact(ln.rstrip("\r\n"))) for ln in lines if ln.strip())
        if not text:
            return
        try:
            with self.lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    if self.path.stat().st_size >= self.max_bytes:
                        os.replace(self.path, str(self.path) + ".1")
                except FileNotFoundError:
                    pass
                with open(self.path, "a") as f:
                    f.write(text)
        except OSError:
            pass


def pv_fields(pv):
    """Anchor and terminal of a 256-byte v1 public-values stream."""
    b = ethtx.hexb(pv) if isinstance(pv, str) else pv
    le = lambda x: int.from_bytes(x, "little")  # noqa: E731
    return {"anchorNumber": le(b[12:20]), "anchorHash": "0x" + b[20:52].hex(), "anchorStateRoot": "0x" + b[52:84].hex(),
            "terminalNumber": le(b[84:92]), "terminalHash": "0x" + b[92:124].hex(), "terminalStateRoot": "0x" + b[124:156].hex()}


def load_reuse(path, chain):
    """The six reused contract addresses: a JSON file, else the chain entry's reuse2of2."""
    if path:
        with open(path) as f:
            r = json.load(f)
    else:
        r = chain.get("reuse2of2") or {}
    bad = [k for k in REUSE_KEYS if not settle_signer.ADDRESS.match(str(r.get(k, "")).lower())]
    if bad:
        raise ValueError("reused contract addresses missing or invalid: %s" % ", ".join(bad))
    return {k: r[k].lower() for k in REUSE_KEYS}


def ms(seconds):
    return int(seconds * 1000)


def gwei(w):
    return "%.6g gwei" % (w / 1e9)


class PublicSettle:
    def __init__(self, chain, rpc_url, key_file, contracts_dir, reuse, keys, caps, live_dir, tmp_dir, emit, on_done=None,
                 signer=SIGNER, poll_s=2.0, retry_s=5.0, log_dir=None):
        self.chain, self.chain_id, self.name = chain, chain["chainId"], chain["name"]
        self.url = rpc_url or chain["rpc"]
        self.wallet = chain["wallet"]
        self.key_file, self.contracts_dir, self.reuse, self.keys, self.caps = key_file, contracts_dir, reuse, keys, caps
        self.live, self.tmp = Path(live_dir), Path(tmp_dir)
        self.emit, self.on_done, self.signer, self.poll_s, self.retry_s = emit, on_done, signer, poll_s, retry_s
        self.journal = str(self.live / "settle_journal.json")
        self.signer_log = SignerLog((Path(log_dir) if log_dir else self.live.parent / "logs") / "signer.log", key_file)
        self.rpc = settle_signer.Rpc(self.url)
        self.cv = threading.Condition()
        self.q = collections.deque()
        self.epoch = 0
        self.proc, self.proc_epoch, self.proc_create = None, None, False
        self.expect = {}
        self.contract = self.deploy_tx = self.deploy_reason = None
        self.anchor = None
        self.ab_root = None
        self.initcode = None
        self.state, self.reason = "idle", ""
        self.nonce = None
        self.counts = {"deploys": 0, "posted": 0, "skipped": 0, "failed": 0, "abandoned": 0}
        self.last = {}
        self.price = self.balance = self.prio = None
        self.stopping = False
        self.thread = None
        self.checked = False

    # ---- reads ----
    def call(self, to, sig, arg=b""):
        return self.rpc("eth_call", {"to": to, "data": "0x" + (ethtx.selector(sig) + arg).hex()}, "latest")

    def word(self, to, sig, arg=b""):
        return "0x" + self.call(to, sig, arg)[2:66].lower()

    def addr(self, to, sig):
        return "0x" + self.call(to, sig)[26:66].lower()

    def codehash(self, a):
        code = self.rpc("eth_getCode", a, "latest")
        if code in ("0x", "", None):
            raise PublicSettleError("no code at %s on %s" % (a, self.name))
        p = settle_signer.cast_stdin(["keccak"], code)
        if p.returncode != 0:
            raise PublicSettleError("cast keccak failed: %s" % p.stderr.strip()[-200:])
        return p.stdout.strip().lower()

    def explorer(self, kind, v):
        t = self.chain.get("explorerTx" if kind == "tx" else "explorerAddress") or ""
        return t.replace("<hash>" if kind == "tx" else "<address>", v) if t and v else None

    def check(self):
        """Read-only: chain id, code at the six reused contracts, and that the legs the Multi will name fit them."""
        cid = int(self.rpc("eth_chainId"), 16)
        if cid != self.chain_id:
            raise PublicSettleError("settlement RPC chain id is %d, the configured %s is %d" % (cid, self.name, self.chain_id))
        r, k = self.reuse, self.keys
        hashes = {n: self.codehash(r[n]) for n in REUSE_KEYS}
        if self.word(r["ziskVerifier"], "getRootCVadcopFinal()") != k["rootC"].lower():
            raise PublicSettleError("ZiskVerifier %s rootC differs from the loop's %s" % (r["ziskVerifier"], k["rootC"]))
        if self.addr(r["ziskAdapter"], "zisk()") != r["ziskVerifier"]:
            raise PublicSettleError("ZiSK adapter %s does not call %s" % (r["ziskAdapter"], r["ziskVerifier"]))
        if not ethtx.hexb(self.call(r["ziskAdapter"], "proofSystem()")).rstrip(b"\0").decode("ascii", "replace").startswith("zisk"):
            raise PublicSettleError("ZisK adapter %s proofSystem is not zisk" % r["ziskAdapter"])
        if self.addr(r["airbenderAdapter"], "wrapVerifier()") != r["airbenderWrapVerifier"]:
            raise PublicSettleError("Airbender adapter %s does not call %s" % (r["airbenderAdapter"], r["airbenderWrapVerifier"]))
        with open(os.path.join(self.contracts_dir, "airbender", "setup.json")) as f:
            want = json.load(f)["contract"]["runtime_hash"].lower()
        if hashes["airbenderSetupData"] != want:
            raise PublicSettleError("Airbender setup data %s code hash %s is not the manifest's %s" % (
                r["airbenderSetupData"], hashes["airbenderSetupData"], want))
        self.ab_root = hashes["airbenderWrapVerifier"]
        self.checked = True
        return {"codehash": hashes, "airbenderRootC": self.ab_root}

    def legs(self):
        r, k = self.reuse, self.keys
        return [(r["ziskAdapter"], k["programVK"].lower(), k["rootC"].lower(), k["recurserVK"].lower()),
                (r["airbenderAdapter"], k["airbenderProgramVK"].lower(), self.ab_root, "0x" + "00" * 32)]

    def address(self):
        p = subprocess.run([sys.executable, self.signer, "address", "--key-file", self.key_file], capture_output=True,
                           text=True, timeout=120)
        try:
            out = json.loads((p.stdout.strip().splitlines() or [""])[-1])
        except ValueError:
            out = {}
        if not out.get("ok"):
            raise PublicSettleError("signer address: %s" % (out.get("message") or p.stderr.strip()[-200:]))
        if out["address"].lower() != self.wallet:
            raise PublicSettleError("key file address %s is not the %s wallet %s" % (out["address"].lower(), self.name, self.wallet))
        return self.wallet

    def terminal(self, contract):
        return int(self.word(contract, "terminalNumber()"), 16), self.word(contract, "terminalHash()")

    def gate(self):
        """None, or why no tx may be sent now: gas price over the cap or balance under the floor."""
        base = int(self.rpc("eth_getBlockByNumber", "latest", False)["baseFeePerGas"], 16)
        prio = self.caps.get("priorityWei")
        if prio is None:
            try:
                prio = int(self.rpc("eth_maxPriorityFeePerGas"), 16)
            except settle_signer.RpcError:
                prio = 0
            prio = min(prio, max(0, self.caps["maxFeeWei"] - base))
        bal = int(self.rpc("eth_getBalance", self.wallet, "latest"), 16)
        self.price, self.balance, self.prio = base + prio, bal, prio
        if bal < self.caps["minBalanceWei"]:
            return "low_balance", "low balance: %.4f ETH < %.4g ETH" % (bal / 1e18, self.caps["minBalanceWei"] / 1e18)
        if base + prio > self.caps["maxFeeWei"]:
            return "gas_price", "gas price %s > cap %s" % (gwei(base + prio), gwei(self.caps["maxFeeWei"]))
        return None

    # ---- queue (loop thread) ----
    def start(self):
        self.thread = threading.Thread(target=self.run, daemon=True, name="settle-public")
        self.thread.start()

    def reanchor(self, epoch, anchor, reason):
        """A new anchor: drops the older epoch's posts, abandons its in-flight tx, queues a Multi deploy."""
        with self.cv:
            dropped = [it for it in self.q if it["kind"] == "post"]
            self.q.clear()
            self.epoch = epoch
            self.q.append({"kind": "deploy", "epoch": epoch, "anchor": anchor, "reason": reason})
            if self.proc is not None and self.proc_epoch is not None and self.proc_epoch < epoch and self.proc.poll() is None \
                    and not self.proc_create:
                try:
                    os.killpg(self.proc.pid, signal.SIGTERM)
                except OSError:
                    pass
            self.cv.notify_all()
        for it in dropped:
            self.skip(it, "abandoned", "abandoned: jump to a new anchor before it was sent")

    def post(self, epoch, item):
        with self.cv:
            self.q.append(dict(item, kind="post", epoch=epoch, queuedAt=time.time()))
            self.cv.notify_all()
            return len(self.q)

    def stop(self):
        with self.cv:
            self.stopping = True
            if self.proc is not None and self.proc.poll() is None:
                try:
                    os.killpg(self.proc.pid, signal.SIGTERM)
                except OSError:
                    pass
            self.cv.notify_all()

    def snapshot(self):
        with self.cv:
            return {"chain": self.name, "chainId": self.chain_id, "contract": self.contract,
                    "contractUrl": self.explorer("address", self.contract), "deployTx": self.deploy_tx,
                    "deployTxUrl": self.explorer("tx", self.deploy_tx), "deployReason": self.deploy_reason,
                    "anchor": self.anchor, "state": self.state,
                    "reason": self.reason, "queued": len(self.q), "nonce": self.nonce, "gasPriceWei": self.price,
                    "maxFeeWei": self.caps["maxFeeWei"], "balanceWei": self.balance, "minBalanceWei": self.caps["minBalanceWei"],
                    "maxCostWei": self.caps["maxCostWei"], "last": dict(self.last), **self.counts}

    # ---- worker ----
    def run(self):
        while True:
            with self.cv:
                while not self.q and not self.stopping:
                    self.cv.wait(1.0)
                if self.stopping:
                    return
                it = self.q.popleft()
            try:
                self.deploy_item(it) if it["kind"] == "deploy" else self.post_item(it)
            except Exception as ex:  # keep the worker alive
                self.set_state("error", "%s: %s" % (type(ex).__name__, ex))
                if it["kind"] == "post":
                    self.fail(it, "%s: %s" % (type(ex).__name__, ex))
                else:
                    self.emit("loop", "warning", message="Multi deploy failed: %s" % ex, **self.fields())
            if not self.q and self.state not in ("low_balance", "gas_price", "cost_cap", "error"):
                self.set_state("idle")

    def set_state(self, state, reason=""):
        with self.cv:
            self.state, self.reason = state, reason

    def fields(self):
        return {"chain": self.name, "chainId": self.chain_id, "contract": self.contract}

    def current(self, it):
        with self.cv:
            return it["epoch"] == self.epoch and not self.stopping

    def deploy_item(self, it):
        if not self.current(it):
            return
        g = self.gate()
        if g:
            self.set_state(*g)
            self.emit("loop", "warning", message="Multi deploy at anchor %d skipped: %s; the next range redeploys" % (
                it["anchor"]["number"], g[1]), settleSkip=g[0], gasPriceWei=self.price, balanceWei=self.balance, **self.fields())
            with self.cv:
                self.contract = None
            return
        self.deploy(it["anchor"], it["reason"], it["epoch"])

    def deploy(self, anchor, reason, epoch):
        """Only GnosisRangeVerifierMulti: sends the create, reads it back, records it; returns the address or None."""
        if not self.checked:
            self.check()
        if self.initcode is None:
            self.initcode = settle_signer.initcode(self.contracts_dir, "GnosisRangeVerifierMulti")
        legs = "[%s]" % ",".join("(%s)" % ",".join(x) for x in self.legs())
        p = settle_signer.cast_stdin(["abi-encode", MULTI_SIG, str(self.keys["sourceChainId"]), legs, "2", self.wallet,
                                      str(anchor["number"]), anchor["hash"], anchor["stateRoot"]], "")
        if p.returncode != 0:
            raise PublicSettleError("cast abi-encode failed: %s" % p.stderr.strip()[-200:])
        self.set_state("deploying", "Multi at anchor %d (%s)" % (anchor["number"], reason))
        data, tries = self.initcode + ethtx.hexb(p.stdout.strip()), 0
        while True:
            out = self.send(epoch, data, create="GnosisRangeVerifierMulti", what="Multi deploy")
            if out.get("ok") or out.get("error") not in RETRY_ERRORS or tries >= 3 or self.stopping:
                break
            tries += 1
            self.resync("%s: %s" % (out.get("error"), out.get("message")))
            time.sleep(self.retry_s)
        if not out.get("ok"):
            msg = out.get("message") or out.get("error")
            if out.get("error") in SKIP_ERRORS:
                self.set_state(SKIP_KIND[out["error"]], msg)
            self.emit("loop", "warning", message="Multi deploy at anchor %d not done: %s" % (anchor["number"], msg),
                      settleError=out.get("error"), **self.fields())
            with self.cv:
                self.contract = None
            return None
        c = (out.get("contractAddress") or "").lower()
        rec = {"chainId": self.chain_id, "settleChain": self.name, "rangeVerifier": c, "deployTx": out["txHash"],
               "deployBlock": out.get("blockNumber"), "deployGas": out.get("gasUsed"),
               "effectiveGasPrice": out.get("effectiveGasPrice"), "explorerAddress": self.explorer("address", c),
               "explorerTx": self.explorer("tx", out["txHash"]), "verifier": self.reuse["ziskAdapter"],
               "verifierKind": "2of2", "threshold": 2, "legs": ["zisk", "airbender"], "reused": dict(self.reuse),
               "airbender": {"adapter": self.reuse["airbenderAdapter"], "rootC": self.ab_root,
                             "programVK": self.keys["airbenderProgramVK"]},
               "anchor": anchor, "poster": self.wallet, "sourceChainId": self.keys["sourceChainId"],
               "reason": reason, "deployedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        self.record(rec)
        self.retry_reads(lambda: self.verify_multi(c, anchor))
        with self.cv:
            self.contract, self.deploy_tx, self.anchor, self.deploy_reason = c, out["txHash"], anchor, reason
            self.counts["deploys"] += 1
        self.set_state("idle")
        self.emit("loop", "deployed", message="GnosisRangeVerifierMulti %s on %s anchored at %d (%s), gas %s" % (
            c, self.name, anchor["number"], reason, out.get("gasUsed")), redeploy=True, reason=reason, anchor=anchor["number"],
            txHash=out["txHash"], explorerUrl=rec["explorerTx"], explorerAddress=rec["explorerAddress"],
            gasUsed=out.get("gasUsed"), deployments=self.counts["deploys"], **self.fields())
        return c

    def verify_multi(self, c, anchor):
        legs = self.legs()
        for i in (0, 1):
            raw = self.call(c, "leg(uint256)", i.to_bytes(32, "big"))[2:]
            if len(raw) < 64 * 4:
                raise PublicSettleError("no Multi code at %s yet" % c)
            got = ["0x" + raw[64 * j + (24 if j == 0 else 0): 64 * (j + 1)].lower() for j in range(4)]
            if tuple(got) != legs[i]:
                raise PublicSettleError("Multi %s leg %d is %s, want %s" % (c, i, got, legs[i]))
        for sig, want in (("threshold()", 2), ("legCount()", 2)):
            if int(self.word(c, sig), 16) != want:
                raise PublicSettleError("Multi %s %s is not %d" % (c, sig, want))
        if self.terminal(c) != (anchor["number"], anchor["hash"].lower()):
            raise PublicSettleError("Multi %s terminal is not the anchor %d" % (c, anchor["number"]))

    def retry_reads(self, fn, tries=5):
        """A public RPC may answer from a node one block behind."""
        for i in range(tries):
            try:
                return fn()
            except (PublicSettleError, settle_signer.RpcError, ValueError, IndexError):
                if i == tries - 1:
                    raise
                time.sleep(self.poll_s)

    def record(self, rec):
        """deployment.json is the current Multi; the one it replaces moves to live/old with retiredAt."""
        dep, old = self.live / "deployment.json", self.live / "old"
        if dep.exists():
            try:
                prev = json.loads(dep.read_text())
            except (OSError, ValueError):
                prev = None
            old.mkdir(exist_ok=True)
            stamp = time.strftime("%Y-%m-%dT%H%M%SZ", time.gmtime())
            if isinstance(prev, dict):
                prev["retiredAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                tmp = old / ("deployment.%s.json.tmp" % stamp)
                tmp.write_text(json.dumps(prev))
                os.replace(tmp, old / ("deployment.%s.json" % stamp))
                dep.unlink()
            else:
                os.replace(dep, old / ("deployment.%s.json" % stamp))
        tmp = self.live / "deployment.json.tmp"
        tmp.write_text(json.dumps(rec))
        os.replace(tmp, dep)
        try:
            for f in sorted(old.glob("deployment.*.json"), key=lambda f: f.name)[:-OLD_DEPLOYMENTS_KEEP]:
                f.unlink()
        except OSError:
            pass

    def post_item(self, it):
        if not self.current(it):
            return self.skip(it, "abandoned", "abandoned: jump to a new anchor before it was sent")
        g = self.gate()
        if g:
            self.set_state(*g)
            return self.skip(it, g[0], "skipped: " + g[1])
        took = time.time()
        a = pv_fields(it["pv"])
        c = self.contract
        if c is not None:
            want = (a["anchorNumber"], a["anchorHash"].lower())
            n, h = want if self.expect.get(c) == want else self.terminal(c)  # our own receipt outranks a lagging read
            if (n, h) != want:
                c = None
                reason = "continuity: contract terminal %d, range anchor %d" % (n, a["anchorNumber"])
        else:
            reason = "continuity: no contract for anchor %d" % a["anchorNumber"]
        if c is None:
            c = self.deploy({"number": a["anchorNumber"], "hash": a["anchorHash"], "stateRoot": a["anchorStateRoot"]},
                            reason, it["epoch"])
            if c is None:
                return self.skip(it, "deploy", "skipped: no contract at its anchor (%s)" % (self.reason or "deploy failed"))
            if not self.current(it):
                return self.skip(it, "abandoned", "abandoned: jump to a new anchor before it was sent")
        self.set_state("posting", "range %s" % it["name"])
        self.emit("settle", "running", **self.rg(it), **self.fields())
        tries = 0
        send_at = time.time()
        while True:
            out = self.send(it["epoch"], ethtx.hexb(it["data"]) if isinstance(it["data"], str) else it["data"], to=c,
                            what="range %s" % it["name"])
            if out.get("ok") or out.get("error") not in POST_RETRY_ERRORS or tries >= 3 or not self.current(it):
                break
            tries += 1
            self.resync("%s: %s" % (out.get("error"), out.get("message")))
            time.sleep(self.retry_s)
        if out.get("error") == "abandoned":
            return self.skip(it, "abandoned", "abandoned: jump to a new anchor while its tx was pending")
        if out.get("error") in SKIP_ERRORS:
            kind = SKIP_KIND[out["error"]]
            self.set_state(kind, out.get("message"))
            return self.skip(it, kind, "skipped: %s" % out.get("message"))
        if not out.get("ok"):
            return self.fail(it, "%s: %s" % (out.get("error"), out.get("message")), out.get("txHash"))
        receipt_at = time.time()
        try:
            lg = self.retry_reads(lambda: self.verified_log(out["txHash"]))
        except (PublicSettleError, settle_signer.RpcError, ValueError, IndexError) as ex:
            return self.fail(it, "no RangeVerified log in the receipt of %s: %s" % (out["txHash"], ex), out["txHash"])
        legs = int(lg["data"][2 + 3 * 64: 2 + 4 * 64], 16)
        pf = pv_fields(it["pv"])
        self.expect[c] = n, h = (pf["terminalNumber"], pf["terminalHash"].lower())
        res = {"txHash": out["txHash"], "explorerUrl": self.explorer("tx", out["txHash"]), "gasUsed": out.get("gasUsed"),
               "effectiveGasPrice": out.get("effectiveGasPrice"), "blockNumber": out.get("blockNumber"),
               "prepMs": out.get("prepMs"), "signerMs": ms(receipt_at - send_at), "submitMs": out.get("submitMs"),
               "confirmMs": out.get("confirmMs"), "nonce": out.get("nonce"),
               "bumps": out.get("bumps"), "verifiedLegs": legs, "settledTerminal": n, "terminalHash": h,
               "waitMs": ms(took - it["queuedAt"]), "preSendMs": ms(send_at - took),
               "postConfirmMs": ms(time.time() - receipt_at), "queuedMs": ms(time.time() - it["queuedAt"])}
        self.set_state("idle")
        with self.cv:
            self.counts["posted"] += 1
            self.last = {"range": it["name"], "status": "done", "txHash": out["txHash"], "explorerUrl": res["explorerUrl"],
                         "at": time.time()}
        self.emit("settle", "done", **self.rg(it), **self.fields(), settleGas=out.get("gasUsed"), legs=["zisk", "airbender"],
                  threshold=2, **{k: v for k, v in res.items()}, **it.get("tags", {}))
        if self.on_done:
            self.on_done(it, res)

    def verified_log(self, tx):
        rc = self.rpc("eth_getTransactionReceipt", tx) or {}
        lg = next((x for x in rc.get("logs") or [] if (x.get("topics") or [None])[0] == RANGE_VERIFIED_MULTI), None)
        if lg is None:
            raise PublicSettleError("no receipt log yet" if not rc else "receipt has no RangeVerified log")
        return lg

    def rg(self, it):
        return {"range": it["name"], "from": it["from"], "to": it["to"], "attempt": it.get("attempt", 1)}

    def skip(self, it, kind, reason):
        with self.cv:
            self.counts["abandoned" if kind == "abandoned" else "skipped"] += 1
            self.last = {"range": it["name"], "status": "skipped", "reason": reason, "at": time.time()}
        self.emit("settle", "skipped", **self.rg(it), **self.fields(), skip=kind, reason=reason, message=reason,
                  gasPriceWei=self.price, maxFeeWei=self.caps["maxFeeWei"], balanceWei=self.balance)

    def fail(self, it, err, tx=None):
        with self.cv:
            self.counts["failed"] += 1
            self.last = {"range": it["name"], "status": "failed", "reason": err, "txHash": tx, "at": time.time()}
        self.emit("settle", "failed", **self.rg(it), **self.fields(), error=err, txHash=tx,
                  explorerUrl=self.explorer("tx", tx))

    def resync(self, why):
        try:
            chain = int(self.rpc("eth_getTransactionCount", self.wallet, "pending"), 16)
        except Exception:
            return
        if self.nonce != chain:
            self.emit("loop", "warning", message="settlement nonce re-synced from %s: local %s, chain %d (%s)" % (
                self.name, self.nonce, chain, why), **self.fields())
        with self.cv:
            self.nonce = chain

    def drain(self, stream, keep, log):
        """Reads a signer pipe to the end; stderr lines also go to signer.log as they arrive."""
        try:
            for ln in stream:
                keep.append(ln)
                if log:
                    self.signer_log.write([ln])
        except (OSError, ValueError):
            pass

    def send(self, epoch, data, to=None, create=None, what="tx"):
        """One signer run; returns its JSON line, or error abandoned when a jump killed it."""
        try:
            chain_nonce = int(self.rpc("eth_getTransactionCount", self.wallet, "pending"), 16)
            if self.nonce is not None and chain_nonce != self.nonce:
                self.resync("before %s" % what)
        except settle_signer.Stop:
            pass
        f = self.tmp / ("public.%d.%d.hex" % (os.getpid(), threading.get_ident()))
        f.write_text("0x" + data.hex())
        c = self.caps
        args = [sys.executable, self.signer, "send", "--chain", self.name, "--rpc", self.url, "--key-file", self.key_file,
                "--data-file", str(f), "--max-fee-wei", str(c["maxFeeWei"]), "--max-cost-wei", str(c["maxCostWei"]),
                "--min-balance-wei", str(c["minBalanceWei"]), "--receipt-timeout-s", str(c["receiptTimeoutS"]),
                "--max-bumps", str(c["maxBumps"]), "--journal", self.journal, "--replace-pending"]
        if self.prio is not None:
            args += ["--priority-fee-wei", str(self.prio)]
        args += ["--create", create, "--contracts-dir", self.contracts_dir] if create else ["--to", to]
        limit = (c["receiptTimeoutS"] + 30) * (c["maxBumps"] + 1) + 300
        try:
            with self.cv:
                if epoch != self.epoch or self.stopping:
                    return {"ok": False, "error": "abandoned"}
                self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                             start_new_session=True)
                self.proc_epoch, proc = epoch, self.proc
                self.proc_create = bool(create)
            errs, outs = [], []
            ths = [threading.Thread(target=self.drain, args=(proc.stderr, errs, True), daemon=True, name="signer-stderr"),
                   threading.Thread(target=self.drain, args=(proc.stdout, outs, False), daemon=True, name="signer-stdout")]
            for t in ths:
                t.start()
            try:
                proc.wait(timeout=limit)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            for t in ths:
                t.join(5)
            proc.stdout.close()
            proc.stderr.close()
            so, se = "".join(outs), "".join(errs)
            if proc.returncode in (-signal.SIGTERM, -signal.SIGKILL) and not self.current({"epoch": epoch}):
                return {"ok": False, "error": "abandoned"}
            line = (so.strip().splitlines() or [""])[-1]
            try:
                out = json.loads(line)
            except ValueError:
                return {"ok": False, "error": "signer", "message": "signer exit %s: %s" % (proc.returncode, (se or so).strip()[-300:])}
            if out.get("ok") and out.get("nonce") is not None:
                with self.cv:
                    self.nonce = out["nonce"] + 1
            return out
        finally:
            with self.cv:
                self.proc = self.proc_epoch = None
            f.unlink(missing_ok=True)
