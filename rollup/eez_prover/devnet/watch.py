#!/usr/bin/env python3
"""Follow postAndVerifyBatch txs on the devnet L1; append one record per tx to a jsonl. usage: watch.py L1_RPC OUT"""
import json, sys, time, urllib.request
REG = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
def rpc(url, m, p):
    r = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20)).get("result")
def word(b, i): return int.from_bytes(b[i * 32:(i + 1) * 32], "big")
def decode(cd):
    b = bytes.fromhex(cd[10:]); t = b[word(b, 0):]
    arr = lambda slot: word(t, word(t, slot) // 32)
    ps = word(t, 5) // 32
    return dict(entries=arr(1), immediate=word(t, 3), proof_systems=arr(5), proofs=arr(9), blob_indices=arr(7), block_number=word(t, 10),
                ps_list=["0x" + t[word(t, 5) + 32 + 32 * i + 12: word(t, 5) + 64 + 32 * i].hex() for i in range(arr(5))])
l1, out = sys.argv[1], sys.argv[2]
n = 1
while True:
    head = int(rpc(l1, "eth_blockNumber", []), 16)
    while n <= head:
        blk = rpc(l1, "eth_getBlockByNumber", [hex(n), True])
        for tx in blk["transactions"]:
            if tx.get("to") and tx["to"].lower() == REG and tx["input"].startswith("0xe4a480e4"):
                rc = rpc(l1, "eth_getTransactionReceipt", [tx["hash"]])
                d = decode(tx["input"])
                rec = dict(l1_tx=tx["hash"], l1_block=n, ts=int(blk["timestamp"], 16), type=tx["type"], settled=rc["status"] == "0x1",
                           gas_used=int(rc["gasUsed"], 16), calldata_bytes=(len(tx["input"]) - 2) // 2, blobs=len(tx.get("blobVersionedHashes") or []),
                           live=d["block_number"] == 2**64 - 1, **{k: d[k] for k in ("entries", "immediate", "proof_systems", "proofs", "ps_list")},
                           blob_gas_used=rc.get("blobGasUsed"), input=tx["input"])
                open(out, "a").write(json.dumps(rec) + "\n")
                print(json.dumps({k: v for k, v in rec.items() if k != "input"}), flush=True)
        n += 1
    time.sleep(1)
