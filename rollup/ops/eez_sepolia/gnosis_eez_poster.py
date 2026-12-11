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
FEE_CAP_WEI = 50_000_000  # the guard's 0.05 gwei
TIP_CAP_WEI = 10_000_000  # forge_launch.sh's priority cap
TIP_FLOOR_WEI = 200_000  # what most included Sepolia txs pay
BUMP_PCT = 25
KEEP_RUNS = 20  # forge run-<ts>.json files kept per folder
INCLUDE_S = 60  # forge start plus about 4 Sepolia blocks


class NotIncluded(RuntimeError):
    pass


def prune_runs(folder, keep=KEEP_RUNS):
    """Delete all but the newest `keep` run-*.json; the *-latest files stay. Never raises."""
    try:
        for f in sorted(Path(folder).glob("run-*.json"), key=lambda f: int(f.stem[4:]) if f.stem[4:].isdigit() else 0)[:-keep]:
            f.unlink(missing_ok=True)
    except OSError:
        pass


def pick_tip(rewards, floor=TIP_FLOOR_WEI):
    """Median of the recent blocks' median tips, at least the floor."""
    r = sorted(rewards)
    return max(floor, r[len(r) // 2] if r else 0)


def choose_fees(base, tip, prev=None, cap=FEE_CAP_WEI, tip_cap=TIP_CAP_WEI, bump_pct=BUMP_PCT):
    """(max fee, tip): max fee 2 x base + tip, under the caps.
    prev is a pending tx at the same nonce: both rise by bump_pct. None when it cannot be sent or replaced now."""
    tip = max(1, min(tip, tip_cap))
    max_fee = min(2 * base + tip, cap)
    if prev:
        max_fee = min(max(max_fee, prev[0] * (100 + bump_pct) // 100 + 1), cap)
        tip = min(max(tip, prev[1] * (100 + bump_pct) // 100 + 1), tip_cap, max_fee)
        if max_fee * 100 < prev[0] * 110 or tip * 100 < prev[1] * 110:
            return None
    if base + tip > max_fee:
        return None
    return max_fee, tip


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
        self.url, self.http = url, ethlite.HttpPool(timeout=30)

    def call(self, method, params, tries=4):
        for i in range(tries):
            try:
                r = json.loads(self.http.post(self.url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                                     "params": params}).encode()))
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
        self.last = None  # (nonce, max fee, tip) of a tx forge sent and was not seen included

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

    def fees(self):
        """Fees for the next tx; a bump of the pending one when the nonce has not moved since it was sent."""
        latest = int(self.rpc.call("eth_getTransactionCount", [self.a.poster, "latest"]), 16)
        base = int(self.rpc.call("eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)
        try:
            tip = pick_tip([int(r[0], 16) for r in self.rpc.call("eth_feeHistory", [10, "latest", [50]], tries=1)["reward"]])
        except Exception:  # noqa: BLE001
            tip = TIP_FLOOR_WEI
        prev = self.last[1:] if self.last and self.last[0] == latest else None
        if prev is None and int(self.rpc.call("eth_getTransactionCount", [self.a.poster, "pending"]), 16) > latest:
            raise RuntimeError("the EEZ key has a pending tx this poster did not send; waiting")
        got = choose_fees(base, tip, prev, cap=min(int(self.a.fee_cap_wei), FEE_CAP_WEI))
        if got is None:
            raise RuntimeError("base fee %d wei: %s" % (base, "no room under the cap to replace the pending tx" if prev else "above the cap"))
        return latest, got, prev is not None

    def forge(self, sig, *args):
        cmd = [self.a.launcher, "--key-file", os.environ["EEZ_POSTER_KEY_FILE"], "--rpc-url", self.a.guard_url,
               "--forge", self.a.forge, "--", "script", "script/GnosisEez.s.sol:GnosisEez", "--sig", sig, *args,
               "--broadcast", "--slow", "--skip-simulation", "--start-fresh"]
        nonce, (max_fee, tip), bump = self.fees()
        env = dict(os.environ, MAX_FEE_WEI=str(max_fee), PRIORITY_FEE_WEI=str(tip))
        t0 = time.time()
        try:
            r = subprocess.run(cmd, cwd=self.a.contracts, capture_output=True, text=True, timeout=self.a.include_s, env=env)
        except subprocess.TimeoutExpired:
            self.last = (nonce, max_fee, tip)
            raise NotIncluded("%s not included in %d s at max fee %d wei, tip %d wei%s" % (
                sig.split("(")[0], self.a.include_s, max_fee, tip, " (bump)" if bump else ""))
        self.last, self.nonce = None, nonce
        self.sent = {"maxFee": max_fee, "tip": tip, "bumped": bump, "forgeS": round(time.time() - t0, 1)}
        if r.returncode != 0:
            raise RuntimeError("forge %s failed: %s" % (sig, (r.stdout + r.stderr)[-1500:]))
        name = sig.split("(")[0]
        run = json.loads(Path(self.a.contracts, "broadcast/GnosisEez.s.sol", self.a.chain_id,
                              "%s-latest.json" % name).read_text())
        for d in ("broadcast", "cache"):
            prune_runs(Path(self.a.contracts, d, "GnosisEez.s.sol", self.a.chain_id))
        rc = run["receipts"][-1]
        if int(rc["status"], 16) != 1:
            raise RuntimeError("%s tx %s reverted" % (name, rc["transactionHash"]))
        return rc["transactionHash"], int(rc["gasUsed"], 16), int(rc["effectiveGasPrice"], 16)

    def wait_seen(self, want, tries=15):
        """Until the RPC shows the root and nonce of our receipt: a lagging read reposts the same range."""
        for _ in range(tries):
            if self.eez_root() == want and int(self.rpc.call(
                    "eth_getTransactionCount", [self.a.poster, "latest"]), 16) > self.nonce:
                return
            time.sleep(1)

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
            self.event("anchor", tx=h, gas=gas, gasPrice=price, rootBefore=before, rootAfter=anchor, **self.sent,
                       anchorNumber=fr["anchorNumber"], proved=False)
            self.wait_seen(anchor)
        h, gas, price = self.forge("post(address,address)", self.a.zisk_ps, self.a.airbender_ps)
        self.event("batch", tx=h, gas=gas, gasPrice=price, rollupId=self.rid, rangeFrom=fr["anchorNumber"] + 1,
                   rangeTo=fr["terminalNumber"], rootBefore=anchor, rootAfter=rng["terminalRoot"],
                   rangeTx=rng["tx"], aggregateMask=mask, **self.sent)
        self.wait_seen(rng["terminalRoot"])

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
    p.add_argument("--include-s", type=float, default=INCLUDE_S, help="replace a tx not included in this many seconds")
    p.add_argument("--fee-cap-wei", type=int, default=FEE_CAP_WEI)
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
        except NotIncluded as ex:
            poster.event("not_included", reason=str(ex))
            r = "posted"  # retry at once with the bumped fee
        except Exception as ex:  # noqa: BLE001
            poster.event("error", reason=str(ex)[-800:])
        if a.once:
            return 0
        if r != "posted":
            time.sleep(a.interval)


if __name__ == "__main__":
    sys.exit(main())
