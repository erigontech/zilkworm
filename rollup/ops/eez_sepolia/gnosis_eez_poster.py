#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Forwards each Gnosis range settled 2 of 2 on the range verifier to the EEZ registry as one root update.
Reads ranges from RangeVerified and the submitRange calldata on Sepolia; signs only through forge_launch.sh."""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ethlite  # noqa: E402

RANGE_VERIFIED = "0x" + ethlite.keccak256(
    b"RangeVerified(uint64,uint64,bytes32,bytes32,bytes32,uint256,uint256)").hex()
SUBMIT_RANGE = ethlite.keccak256(b"submitRange(bytes,bytes[],uint256)")[:4]
ROLLUPS = ethlite.keccak256(b"rollups(uint64)")[:4]
LEG = ethlite.keccak256(b"leg(uint256)")[:4]
PS_PINS = [ethlite.keccak256(s)[:4] for s in (b"verifier()", b"programVK()", b"rootC()", b"recurserVK()")]
LOG_WINDOW = 900  # Sepolia blocks, about 3 hours
MAX_BEHIND = 6  # ranges; further behind re-anchors on the newest


def word(n):
    return n.to_bytes(32, "big")


def root(number, block_hash, state_root):
    return "0x" + ethlite.keccak256(word(number) + bytes.fromhex(block_hash[2:]) + bytes.fromhex(state_root[2:])).hex()


def frame_range(pv):
    le = lambda b: int.from_bytes(b, "little")  # noqa: E731
    return {"chainId": le(pv[4:12]), "anchorNumber": le(pv[12:20]), "anchorHash": "0x" + pv[20:52].hex(),
            "anchorStateRoot": "0x" + pv[52:84].hex(), "terminalNumber": le(pv[84:92]),
            "terminalHash": "0x" + pv[92:124].hex(), "terminalStateRoot": "0x" + pv[124:156].hex()}


def decode_submit(data):
    """submitRange(bytes publicValues, bytes[] proofs, uint256 aggregateMask) -> (pv, proofs, mask)."""
    if data[:4] != SUBMIT_RANGE:
        raise ValueError("not a submitRange call")
    a = data[4:]
    u = lambda o: int.from_bytes(a[o:o + 32], "big")  # noqa: E731
    blob = lambda o: a[o + 32:o + 32 + u(o)]  # noqa: E731
    pv, arr, mask = blob(u(0)), u(32), u(64)
    proofs = [blob(arr + 32 + u(arr + 32 + 32 * i)) for i in range(u(arr))]
    return pv, proofs, mask


class Rpc:
    def __init__(self, url):
        self.url = url

    def call(self, method, params, tries=4):
        for i in range(tries):
            try:
                req = urllib.request.Request(self.url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                                   "params": params}).encode(),
                                             {"Content-Type": "application/json"})
                r = json.load(urllib.request.urlopen(req, timeout=30))
                if "error" in r:
                    raise RuntimeError("%s: %s" % (method, r["error"]))
                return r["result"]
            except Exception:
                if i == tries - 1:
                    raise
                time.sleep(2 ** i)

    def eth_call(self, to, data):
        return bytes.fromhex(self.call("eth_call", [{"to": to, "data": "0x" + data.hex()}, "latest"])[2:])


class Poster:
    def __init__(self, a):
        self.a, self.rpc = a, Rpc(Path(a.rpc_file).read_text().strip())
        self.rid = int(a.rollup_id)
        self.checked = set()

    def event(self, kind, **kw):
        line = json.dumps(dict(event=kind, t=int(time.time()), **kw), sort_keys=True)
        print(line, flush=True)
        p = Path(self.a.events)
        with p.open("a") as fh:
            fh.write(line + "\n")
        if p.stat().st_size > 4_000_000:
            keep = p.read_text().splitlines()[-5000:]
            p.write_text("\n".join(keep) + "\n")

    def eez_root(self):
        return "0x" + self.rpc.eth_call(self.a.registry, ROLLUPS + word(self.rid))[32:64].hex()

    def check_legs(self, multi):
        """Leg 0 must pin what the ZisK proof system pins, leg 1 what the Airbender one pins."""
        if multi in self.checked:
            return
        for i, ps in ((0, self.a.zisk_ps), (1, self.a.airbender_ps)):
            leg = self.rpc.eth_call(multi, LEG + word(i))[:128]
            want = b"".join(self.rpc.eth_call(ps, sel)[:32] for sel in PS_PINS)
            if leg != want:
                raise RuntimeError("range verifier %s leg %d is not the verifier of %s" % (multi, i, ps))
        self.checked.add(multi)

    def ranges(self, multi):
        head = int(self.rpc.call("eth_blockNumber", []), 16)
        logs = self.rpc.call("eth_getLogs", [{"address": multi, "topics": [RANGE_VERIFIED],
                                              "fromBlock": hex(max(0, head - LOG_WINDOW)), "toBlock": "latest"}])
        out = []
        for lg in logs:
            d = bytes.fromhex(lg["data"][2:])
            out.append({"anchorNumber": int(lg["topics"][1], 16), "terminalNumber": int(lg["topics"][2], 16),
                        "terminalRoot": root(int(lg["topics"][2], 16), "0x" + d[32:64].hex(), "0x" + d[64:96].hex()),
                        "tx": lg["transactionHash"], "block": int(lg["blockNumber"], 16)})
        return sorted(out, key=lambda r: r["terminalNumber"])

    def forge(self, sig, *args):
        cmd = [self.a.launcher, "--key-file", os.environ["EEZ_POSTER_KEY_FILE"], "--rpc-url", self.a.guard_url,
               "--forge", self.a.forge, "--", "script", "script/GnosisEez.s.sol:GnosisEez", "--sig", sig, *args,
               "--broadcast", "--slow", "--skip-simulation"]
        r = subprocess.run(cmd, cwd=self.a.contracts, capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise RuntimeError("forge %s failed: %s" % (sig, (r.stdout + r.stderr)[-1500:]))
        name = sig.split("(")[0]
        run = json.loads(Path(self.a.contracts, "broadcast/GnosisEez.s.sol", self.a.chain_id,
                              "%s-latest.json" % name).read_text())
        rc = run["receipts"][-1]
        if int(rc["status"], 16) != 1:
            raise RuntimeError("%s tx %s reverted" % (name, rc["transactionHash"]))
        return rc["transactionHash"], int(rc["gasUsed"], 16), int(rc["effectiveGasPrice"], 16)

    def calldata(self, rng):
        tx = self.rpc.call("eth_getTransactionByHash", [rng["tx"]])
        return decode_submit(bytes.fromhex(tx["input"][2:]))

    def anchor_root(self, rng):
        fr = frame_range(self.calldata(rng)[0])
        return root(fr["anchorNumber"], fr["anchorHash"], fr["anchorStateRoot"])

    def post(self, rng, before):
        pv, proofs, mask = self.calldata(rng)
        fr = frame_range(pv)
        if len(proofs) != 2 or not all(proofs) or fr["chainId"] != 100:
            raise RuntimeError("range tx %s is not a 2 of 2 Gnosis range" % rng["tx"])
        Path(self.a.contracts, "calldata").mkdir(exist_ok=True)
        Path(self.a.contracts, "calldata/gnosis_eez_batch.json").write_text(json.dumps({
            "publicValues": "0x" + pv.hex(), "zisk": "0x" + proofs[0].hex(), "ziskAggregate": bool(mask & 1),
            "airbender": "0x" + proofs[1].hex(), "airbenderAggregate": bool(mask & 2)}))
        anchor = root(fr["anchorNumber"], fr["anchorHash"], fr["anchorStateRoot"])
        if before != anchor:
            h, gas, price = self.forge("anchor(address,bytes32)", self.a.manager, anchor)
            self.event("anchor", tx=h, gas=gas, gasPrice=price, rootBefore=before, rootAfter=anchor,
                       anchorNumber=fr["anchorNumber"], proved=False)
        h, gas, price = self.forge("post(address,address)", self.a.zisk_ps, self.a.airbender_ps)
        self.event("batch", tx=h, gas=gas, gasPrice=price, rollupId=self.rid, rangeFrom=fr["anchorNumber"] + 1,
                   rangeTo=fr["terminalNumber"], rootBefore=anchor, rootAfter=rng["terminalRoot"],
                   rangeTx=rng["tx"], aggregateMask=mask)

    def balance(self):
        return int(self.rpc.call("eth_getBalance", [self.a.poster, "latest"]), 16)

    def tick(self):
        if self.a.stop_file and os.path.exists(self.a.stop_file):
            self.event("stop", reason="stop file")
            return False
        bal = self.balance()
        if bal < self.a.floor_wei:
            self.event("stop", reason="balance %d wei below the floor %d wei" % (bal, self.a.floor_wei))
            return False
        multi = json.loads(Path(self.a.loop_status).read_text())["rangeVerifier"].lower()
        self.check_legs(multi)
        rs, cur = self.ranges(multi), self.eez_root()
        if not rs or rs[-1]["terminalRoot"] == cur:
            return True
        at = [i for i, r in enumerate(rs) if r["terminalRoot"] == cur]
        if at:
            nxt = rs[at[-1] + 1] if len(rs) - at[-1] - 1 <= MAX_BEHIND else rs[-1]
        else:
            nxt = rs[0] if len(rs) <= MAX_BEHIND + 1 and self.anchor_root(rs[0]) == cur else rs[-1]
        self.post(nxt, cur)
        return "posted"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for f in ("rpc-file", "loop-status", "registry", "manager", "rollup-id", "zisk-ps", "airbender-ps", "contracts",
              "launcher", "guard-url", "forge", "events", "poster"):
        p.add_argument("--" + f, required=True)
    p.add_argument("--chain-id", default="11155111")
    p.add_argument("--stop-file", default="")
    p.add_argument("--floor-wei", type=int, default=5 * 10 ** 15)
    p.add_argument("--interval", type=float, default=15)
    p.add_argument("--once", action="store_true")
    a = p.parse_args(argv)
    if "EEZ_POSTER_KEY_FILE" not in os.environ:
        p.error("EEZ_POSTER_KEY_FILE must be set in the environment")
    poster = Poster(a)
    while True:
        r = None
        try:
            r = poster.tick()
            if not r:
                return 5
        except Exception as ex:  # noqa: BLE001
            poster.event("error", reason=str(ex)[-800:])
        if a.once:
            return 0
        if r != "posted":
            time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main())
