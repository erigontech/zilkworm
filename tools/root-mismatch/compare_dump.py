#!/usr/bin/env python3
"""Compare a node's root-mismatch dump with archive proofs at the same block.
   compare_dump.py <dump.jsonl> <proofs-N.jsonl>"""
import json, sys
EMPTY_ROOT = int("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421", 16)
EMPTY_CODE = int("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", 16)
I = lambda x: int(x, 16)
truth = {}
for l in open(sys.argv[2]):
    p = json.loads(l); truth[p["address"].lower()] = p
head = None; acc = {}; slots = {}; nodes = 0
for l in open(sys.argv[1]):
    r = json.loads(l)
    if "root_mismatch" in r: head = r
    elif "a" in r: acc[r["a"]] = r
    elif "s" in r: slots[(r["s"], r["k"])] = r
    else: nodes += 1
print({k: v for k, v in head.items()})
print("dump: accounts", len(acc), "slots", len(slots), "nodes", nodes, "| truth accounts", len(truth))
bad_a, bad_s, missing_in_dump, not_in_truth = [], [], [], []
for a, r in acc.items():
    t = truth.get(a)
    if t is None: not_in_truth.append(a); continue
    want = (I(t["nonce"]), I(t["balance"]), I(t["codeHash"]) or EMPTY_CODE, I(t["storageHash"]) or EMPTY_ROOT)
    p = r["post"]
    got = (0, 0, EMPTY_CODE, EMPTY_ROOT) if p is None else (p["nonce"], int(p["balance"]), I(p["code_hash"]), I(p["storage_root"]))
    if got != want:
        f = [n for n, x, y in zip(("nonce", "balance", "code", "storage_root"), got, want) if x != y]
        bad_a.append((a, f, r, t))
tv = {}
for a, t in truth.items():
    for s in t["storageProof"]:
        tv[(a, "0x%064x" % I(s["key"]))] = I(s["value"])
for k, r in slots.items():
    if k not in tv: not_in_truth.append(k); continue
    if I(r["post"]) != tv[k]: bad_s.append((k, r, tv[k]))
pre_t = None
for a, t in truth.items():
    if a not in acc:
        missing_in_dump.append(a)
print("accounts differing:", len(bad_a), "| slots differing:", len(bad_s), "| dump keys with no truth:", len(not_in_truth), "| truth accounts not in dump:", len(missing_in_dump))
for a, f, r, t in bad_a[:40]:
    print("ACCOUNT", a, "fields", f)
    print("   pre ", r["pre"]); print("   post", r["post"])
    print("   want nonce", I(t["nonce"]), "bal", I(t["balance"]), "code", t["codeHash"], "root", t["storageHash"])
for k, r, v in bad_s[:40]:
    print("SLOT", k, "pre", r["pre"], "post", r["post"], "want", hex(v))
print("no-truth sample", not_in_truth[:10])
print("truth-not-in-dump sample", missing_in_dump[:10])
