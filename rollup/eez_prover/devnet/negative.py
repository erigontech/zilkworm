#!/usr/bin/env python3
"""Replay a settled 2 of 2 real-proof batch as eth_call on the state before it: both proofs, one proof, another batch's proofs
(wrong P), a flipped byte per leg, one L1 block later (other L1 parent, live only), another blob versioned hash.
usage: negative.py L1_RPC TX OTHER_TX OUT_JSON"""
import json, os, subprocess, sys, urllib.request
CAST = os.path.join(os.environ["FOUNDRY_BIN"], "cast")
REG = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
APS, ZPS = "0x1275d096b9dbf2347bd2a131fb6bdab0b4882487", "0x948b3c65b89df0b4894abe91e6d02fe579834f8f"
ERRORS = {"0x": "ok"}
def rpc(url, m, p):
    r = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=60))
def w(x): return x.to_bytes(32, "big")
def pad(b): return b + b"\0" * (-len(b) % 32)
def u(b, o): return int.from_bytes(b[o:o + 32], "big")
def split(cd):
    b = cd[4:]; t = u(b, 0)
    h = [u(b, t + 32 * i) for i in range(12)]
    ps = ["0x" + b[t + h[5] + 32 + 32 * i + 12:t + h[5] + 64 + 32 * i].hex() for i in range(u(b, t + h[5]))]
    rid = b[t + h[6] + 64:t + h[6] + 96]
    po = t + h[9]; n = u(b, po)
    proofs = []
    for i in range(n):
        o = po + 32 + u(b, po + 32 + 32 * i)
        proofs.append(b[o + 32:o + 32 + u(b, o)])
    return h, b[t + 384:t + h[5]], ps, rid, b[t + h[7]:t + h[9]], proofs
def build(cd, ps, proofs):
    h, prefix, _, rid, mid, _ = split(cd)
    pss = w(len(ps)) + b"".join(bytes(12) + bytes.fromhex(p[2:]) for p in ps)
    rids = w(1) + w(0x20) + rid + w(0x40) + w(len(ps)) + b"".join(w(i) for i in range(len(ps)))
    offs, body = [], b""
    for p in proofs:
        offs.append(32 * len(proofs) + len(body)); body += w(len(p)) + pad(p)
    pr = w(len(proofs)) + b"".join(w(o) for o in offs) + body
    h = list(h); blob_to_cd = h[8] - h[7]; cd_to_pr = h[9] - h[8]
    h[6] = h[5] + len(pss); h[7] = h[6] + len(rids); h[8] = h[7] + blob_to_cd; h[9] = h[8] + cd_to_pr
    return cd[:4] + w(0x20) + b"".join(w(x) for x in h) + prefix + pss + rids + mid + pr
def main():
    L1, tx_hash, other_hash, out_path = sys.argv[1:5]
    for e in ("ThresholdNotMet(uint256,uint256)", "ProofSystemNotAllowed(address)", "InvalidProofSystemConfig()", "InvalidProof()"):
        ERRORS[subprocess.check_output([CAST, "sig", e], text=True).strip()] = e
    tx = rpc(L1, "eth_getTransactionByHash", [tx_hash])["result"]; other = rpc(L1, "eth_getTransactionByHash", [other_hash])["result"]
    cd = bytes.fromhex(tx["input"][2:]); ocd = bytes.fromhex(other["input"][2:])
    _, _, ps, _, _, proofs = split(cd); _, _, ops, _, _, oproofs = split(ocd)
    assert [p.lower() for p in ps] == [APS, ZPS] and [p.lower() for p in ops] == [APS, ZPS], (ps, ops)
    assert build(cd, ps, proofs) == cd, "rebuild differs from the posted calldata"
    ab, zk = proofs
    fa = bytearray(ab); fa[len(fa) // 3] ^= 1
    fz = bytearray(zk); fz[len(fz) // 3] ^= 1
    n = int(tx["blockNumber"], 16); live = u(cd[4:], u(cd[4:], 0) + 320) == 2**64 - 1
    vh = tx["blobVersionedHashes"]; ovh = other["blobVersionedHashes"]
    if ovh == vh: ovh = [vh[0][:-2] + "%02x" % (int(vh[0][-2:], 16) ^ 1)]  # empty batches share a blob
    cases = [("both proofs, as posted", cd, 0, vh),
             ("Airbender proof only", build(cd, [APS], [ab]), 0, vh),
             ("ZisK proof only", build(cd, [ZPS], [zk]), 0, vh),
             ("both proofs of another batch (wrong P)", build(cd, ps, oproofs), 0, vh),
             ("Airbender proof, one byte flipped", build(cd, ps, [bytes(fa), zk]), 0, vh),
             ("ZisK proof, one byte flipped", build(cd, ps, [ab, bytes(fz)]), 0, vh),
             ("both proofs, another blob (versioned hash of another batch)", cd, 0, ovh)]
    if live: cases.append(("both proofs, one L1 block later (other L1 parent)", cd, 1, vh))
    out = {"tx": tx_hash, "other_batch_tx": other_hash, "inclusion_block": n, "live": live, "cases": []}
    for name, data, delta, hashes in cases:
        blk = rpc(L1, "eth_getBlockByNumber", [hex(n + delta), False])["result"]
        call = {"from": tx["from"], "to": REG, "data": "0x" + data.hex(), "gas": hex(30_000_000), "type": "0x3",
                "blobVersionedHashes": hashes, "maxFeePerBlobGas": "0x3b9aca00"}
        r = rpc(L1, "eth_call", [call, hex(n - 1), None, {"number": hex(n + delta), "time": blk["timestamp"]}])
        if "result" in r: res = "ok"
        else:
            d = r["error"].get("data") or ""
            res = ERRORS.get(d[:10] if isinstance(d, str) else "") or subprocess.run([CAST, "decode-error", d], capture_output=True, text=True).stdout.strip() or r["error"].get("message")
        out["cases"].append({"case": name, "result": res}); print(f"{name}: {res}", flush=True)
    json.dump(out, open(out_path, "w"), indent=1)
main()
