#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Settlement for the live loop (Sepolia, or anvil 31337 in tests): reads the contract, posts submitRange
through settle_signer.py.
This process never reads the key; only the signer subprocess does, by path."""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ethtx  # noqa: E402
import settle_signer  # noqa: E402

SIGNER = str(Path(__file__).resolve().parent / "settle_signer.py")
ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")


class SettleError(Exception):
    def __init__(self, error, message, out=None):
        super().__init__(message)
        self.error, self.out = error, out or {}


class LowBalance(SettleError):
    pass


class SettlePoster:
    def __init__(self, chain, rpc, contract, key_file, max_fee_wei, max_cost_wei, priority_fee_wei=None,
                 min_balance_wei=0, min_balance_multiple=50, receipt_timeout_s=180, max_bumps=3, bump_pct=25, journal="",
                 tmp_dir=None, signer=SIGNER, rpc_backoff=None):
        if not ADDR.match(contract or ""):
            raise ValueError("settle contract %r is not an address" % contract)
        if chain.get("chainId") not in settle_signer.ALLOWED_CHAIN_IDS:
            raise ValueError("settlement chain id %r is not allowed" % chain.get("chainId"))
        if not settle_signer.ADDRESS.match(str(chain.get("wallet", "")).lower()):
            raise ValueError("settlement chain %s pins no wallet" % chain.get("name"))
        self.chain, self.chain_id, self.name = chain, chain["chainId"], chain["name"]
        self.wallet = chain["wallet"].lower()
        self.min_balance_wei = min_balance_wei
        rpc = rpc or chain["rpc"]
        self.url, self.contract, self.key_file = rpc, contract.lower(), key_file
        self.max_fee_wei, self.max_cost_wei, self.priority_fee_wei = max_fee_wei, max_cost_wei, priority_fee_wei
        self.min_balance_multiple, self.receipt_timeout_s = min_balance_multiple, receipt_timeout_s
        self.max_bumps, self.bump_pct, self.journal = max_bumps, bump_pct, journal
        self.tmp_dir, self.signer = tmp_dir, signer
        self.rpc = settle_signer.Rpc(rpc, backoff=settle_signer.RPC_BACKOFF if rpc_backoff is None else rpc_backoff)
        self._address = None

    # ---- reads ----
    def chain_guard(self):
        cid = int(self.rpc("eth_chainId"), 16)
        if cid != self.chain_id:
            raise SettleError("chain_id", "refusing: settlement RPC chain id is %d, the configured %s is %d" % (
                cid, self.name, self.chain_id))
        return cid

    def explorer_tx(self, h):
        t = self.chain.get("explorerTx") or ""
        return t.replace("<hash>", h) if t and h else None

    def call(self, sig, to=None, block="latest"):
        return self.rpc("eth_call", {"to": to or self.contract, "data": "0x" + ethtx.selector(sig).hex()}, block)

    def code(self, addr=None):
        return self.rpc("eth_getCode", addr or self.contract, "latest")

    def read_terminal(self):
        at = self.rpc("eth_blockNumber")
        n = int(self.call("terminalNumber()", block=at), 16)
        return (n, "0x" + self.call("terminalHash()", block=at)[-64:].lower(),
                "0x" + self.call("terminalStateRoot()", block=at)[-64:].lower())

    def contract_info(self):
        word = lambda s: "0x" + self.call(s)[-64:].lower()  # noqa: E731
        return {"chainId": int(self.call("chainId()"), 16), "poster": "0x" + self.call("poster()")[-40:].lower(),
                "verifier": "0x" + self.call("verifier()")[-40:].lower(),
                "proofSystem": ethtx.hexb(self.call("proofSystem()")).rstrip(b"\0").decode("ascii", "replace"),
                "leafProgramVK": word("leafProgramVK()"), "leafRootC": word("leafRootC()"), "recurserVK": word("recurserVK()")}

    def address(self):
        if self._address is None:
            out = self.run_signer(["address", "--key-file", self.key_file])
            if out["address"].lower() != self.wallet:
                raise SettleError("refused", "key file address %s is not the %s wallet %s" % (
                    out["address"].lower(), self.name, self.wallet))
            self._address = out["address"].lower()
        return self._address

    # ---- submit ----
    def run_signer(self, args, timeout=None):
        p = subprocess.run([sys.executable, self.signer, *args], capture_output=True, text=True, timeout=timeout)
        line = (p.stdout.strip().splitlines() or [""])[-1]
        try:
            out = json.loads(line)
        except ValueError:
            raise SettleError("signer", "signer exit %d: %s" % (p.returncode, (p.stderr or p.stdout).strip()[-300:]))
        if not out.get("ok"):
            err = out.get("error") or "signer"
            cls = LowBalance if err == "low_balance" else SettleError
            raise cls(err, out.get("message") or err, out)
        return out

    def submit(self, public_values, proof, is_aggregate, name="range"):
        t0 = time.time()
        data = ethtx.submit_calldata(ethtx.hexb(public_values), ethtx.hexb(proof), is_aggregate)
        tmp = Path(self.tmp_dir or ".") / ("submit.%s.%d.hex" % (name, os.getpid()))
        tmp.write_text("0x" + data.hex())
        calldata_ms = int((time.time() - t0) * 1000)
        args = ["send", "--chain", self.name, "--rpc", self.url, "--key-file", self.key_file,
                "--to", self.contract, "--data-file", str(tmp), "--max-fee-wei", str(self.max_fee_wei),
                "--max-cost-wei", str(self.max_cost_wei), "--min-balance-wei", str(self.min_balance_wei),
                "--min-balance-multiple", str(self.min_balance_multiple),
                "--receipt-timeout-s", str(self.receipt_timeout_s), "--max-bumps", str(self.max_bumps),
                "--bump-pct", str(self.bump_pct)]
        if self.priority_fee_wei is not None:
            args += ["--priority-fee-wei", str(self.priority_fee_wei)]
        if self.journal:
            args += ["--journal", self.journal]
        try:
            limit = (self.receipt_timeout_s + 30) * (self.max_bumps + 1) + 300
            out = self.run_signer(args, timeout=limit)
            out["explorerUrl"] = self.explorer_tx(out.get("txHash"))
            out["calldataMs"] = calldata_ms
            return out
        finally:
            tmp.unlink(missing_ok=True)


def proof_of(d):
    return d.get("proofBytes") or "0x" + "".join(w[2:] for w in d["proof"])


def calldata_from(path):
    """Driver calldata.json (publicValues 256 B, proof words) or a ZisK export.json (publicValues 512 B, proofBytes)."""
    with open(path) as f:
        d = json.load(f)
    if "proofBytes" in d and "programVK" in d:
        pv512 = ethtx.hexb(d["publicValues"])
        if len(pv512) != 512 or any(pv512[8 * i + 4: 8 * i + 8] != b"\0" * 4 for i in range(64)):
            raise ValueError("export publicValues is not the 512-byte verifier form")
        pv = b"".join(pv512[8 * i: 8 * i + 4] for i in range(64))
        return "0x" + pv.hex(), d["proofBytes"], d["programVK"].lower() == d["rootCVadcopFinal"].lower()
    return d["publicValues"], proof_of(d), bool(d["isAggregate"])


def le64(b):
    return int.from_bytes(b, "little")


def stream_range(pv_hex):
    b = ethtx.hexb(pv_hex)
    return {"chainId": le64(b[4:12]), "anchorNumber": le64(b[12:20]), "anchorHash": "0x" + b[20:52].hex(),
            "terminalNumber": le64(b[84:92]), "terminalHash": "0x" + b[92:124].hex()}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cmd", choices=("terminal", "submit"))
    p.add_argument("--chain", default="sepolia", help="entry of settlement_chains.json")
    p.add_argument("--rpc", default="", help="override of the chain entry's RPC")
    p.add_argument("--contract", required=True)
    p.add_argument("--key-file", default="")
    p.add_argument("--calldata", help="calldata.json from the driver or a ZisK export.json")
    p.add_argument("--journal", default="")
    p.add_argument("--tmp-dir", default="")
    p.add_argument("--max-fee-wei", type=settle_signer.wei, default=settle_signer.wei("5gwei"))
    p.add_argument("--max-cost-wei", type=settle_signer.wei, default=settle_signer.wei("0.05eth"))
    p.add_argument("--min-balance-wei", type=settle_signer.wei, default=settle_signer.wei("2eth"))
    p.add_argument("--priority-fee-wei", type=settle_signer.wei)
    p.add_argument("--min-balance-multiple", type=int, default=50)
    p.add_argument("--receipt-timeout-s", type=float, default=180)
    p.add_argument("--max-bumps", type=int, default=3)
    p.add_argument("--no-precheck", action="store_true", help="send even if the contract terminal does not match")
    a = p.parse_args(argv)
    try:
        chain = settle_signer.load_chain(a.chain)
    except (OSError, ValueError) as ex:
        print(json.dumps({"ok": False, "error": "chain_id", "message": str(ex)}), flush=True)
        return settle_signer.EXIT["chain_id"]
    hp = SettlePoster(chain, a.rpc, a.contract, a.key_file, a.max_fee_wei, a.max_cost_wei, a.priority_fee_wei,
                      a.min_balance_wei, a.min_balance_multiple, a.receipt_timeout_s, a.max_bumps, journal=a.journal,
                      tmp_dir=a.tmp_dir or None)
    out = {"chain": hp.name, "contract": hp.contract}
    try:
        out["chainId"] = hp.chain_guard()
        n, h, root = hp.read_terminal()
        out.update(terminalNumber=n, terminalHash=h, terminalStateRoot=root)
        if a.cmd == "submit":
            pv, proof, agg = calldata_from(a.calldata)
            r = stream_range(pv)
            out.update(rangeFrom=r["anchorNumber"] + 1, rangeEnd=r["terminalNumber"], isAggregate=agg)
            if not a.no_precheck and n == r["terminalNumber"] and h != r["terminalHash"].lower():
                out.update(ok=False, error="terminal_mismatch", message="contract terminal %d has hash %s, the range ends at %s" % (
                    n, h, r["terminalHash"].lower()))
            elif not a.no_precheck and n >= r["terminalNumber"]:
                out.update(ok=True, alreadySettled=True)
            elif not a.no_precheck and (n != r["anchorNumber"] or h != r["anchorHash"].lower()):
                out.update(ok=False, error="anchor", message="contract terminal %d %s is not the range anchor %d" % (
                    n, h, r["anchorNumber"]))
            else:
                out.update(hp.submit(pv, proof, agg, "%d-%d" % (r["anchorNumber"] + 1, r["terminalNumber"])))
                out["terminalNumberAfter"] = hp.read_terminal()[0]
        else:
            out["ok"] = True
    except SettleError as ex:
        out.update(ex.out, ok=False, error=ex.error, message=str(ex))
    except (settle_signer.Stop, settle_signer.RpcError) as ex:
        out.update(ok=False, error=getattr(ex, "error", "rpc"), message=str(ex))
    print(json.dumps(out), flush=True)
    return 0 if out.get("ok") else settle_signer.EXIT.get(out.get("error"), 1)


if __name__ == "__main__":
    sys.exit(main())
