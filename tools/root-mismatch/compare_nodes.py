#!/usr/bin/env python3
"""For one account: the storage-trie nodes on the archive's post-block proofs vs the nodes the failed fold put.
   compare_nodes.py <dir> <address> <dump> <N>"""
import json, sys
D, A, DUMP, N = sys.argv[1], sys.argv[2].lower(), sys.argv[3], int(sys.argv[4])
sys.argv = sys.argv[:1]
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import keccak as K
def k256(b): return bytes.fromhex(K.keccak256(b))
def rlp_items(b):
    assert b[0] >= 0xc0
    p, end = 1, len(b)
    if b[0] >= 0xf8:
        l = b[0] - 0xf7; n = int.from_bytes(b[1:1+l], "big"); p = 1 + l; end = p + n
    out = []
    while p < end:
        x = b[p]
        if x < 0x80: out.append(b[p:p+1]); p += 1
        elif x <= 0xb7: n = x - 0x80; out.append(b[p+1:p+1+n]); p += 1 + n
        elif x <= 0xbf: l = x - 0xb7; n = int.from_bytes(b[p+1:p+1+l], "big"); out.append(b[p+1+l:p+1+l+n]); p += 1 + l + n
        elif x <= 0xf7: n = x - 0xc0; out.append(("L", b[p:p+1+n])); p += 1 + n
        else: l = x - 0xf7; n = int.from_bytes(b[p+1:p+1+l], "big"); out.append(("L", b[p:p+1+l+n])); p += 1 + l + n
    return out
def nib(b):
    o = []
    for x in b: o += [x >> 4, x & 15]
    return o
HX = "0123456789abcdef"
def walk(key, proof):
    """yield (path string, rlp bytes)"""
    want = nib(key); at = []
    for h in proof:
        n = bytes.fromhex(h[2:])
        yield ("".join(HX[x] for x in at), n)
        it = rlp_items(n)
        if len(it) == 17:
            if len(at) >= 64: return
            at.append(want[len(at)]); continue
        f = it[0][0] >> 4
        if f >= 2: return
        sh = ([it[0][0] & 15] if f & 1 else []) + nib(it[0][1:])
        if want[len(at):len(at)+len(sh)] != sh: return
        at += sh
owner = "0x" + k256(bytes.fromhex(A[2:])).hex()
def proofs(b):
    for l in open(f"{D}/proofs-{b}.jsonl"):
        p = json.loads(l)
        if p["address"].lower() == A: return p
pre, post = proofs(N - 1), proofs(N)
def nodes_of(p):
    m = {}
    for s in p["storageProof"]:
        key = k256(bytes.fromhex("%064x" % int(s["key"], 16)))
        for path, rlp in walk(key, s["proof"]):
            m[path] = rlp
    return m
T, P = nodes_of(post), nodes_of(pre)
put = {}
for l in open(DUMP):
    r = json.loads(l)
    if r.get("n") == owner: put[r["path"]] = bytes.fromhex(r["rlp"][2:])
print("truth post nodes on proofs", len(T), "pre nodes on proofs", len(P), "fold puts for owner", len(put))
root_got = k256(put[""]) if "" in put else None
print("computed root from put[''] ", root_got.hex() if root_got else None, "truth root node", k256(T[""]).hex())
def desc(n):
    it = rlp_items(n)
    if len(it) == 17: return "BRANCH " + "".join(HX[i] if len(it[i]) else "." for i in range(16))
    f = it[0][0] >> 4; sh = ([it[0][0] & 15] if f & 1 else []) + nib(it[0][1:])
    return ("LEAF  " if f >= 2 else "EXT   ") + "".join(HX[x] for x in sh) + " -> " + (it[1].hex() if not isinstance(it[1], tuple) else "inline:" + it[1][1].hex())
same = differ = absent = 0
rows = []
for path in sorted(T, key=lambda s: (-len(s), s)):
    if path not in put: absent += 1; rows.append((path, "not put (unchanged or missing in fold)")); continue
    if put[path] == T[path]: same += 1
    else: differ += 1; rows.append((path, "DIFF"))
print("on truth paths: same", same, "DIFF", differ, "not put", absent)
extra = [p for p in put if p not in T]
print("fold put at paths not on any truth proof:", len(extra), extra[:30])
shown = 0
for path, why in sorted([r for r in rows if r[1] == "DIFF"], key=lambda r: (-len(r[0]), r[0])):
    print(f"\npath '{path}' (depth {len(path)}) DIFF")
    print("  truth:", desc(T[path])[:230]); print("  fold :", desc(put[path])[:230])
    if path in P: print("  pre  :", desc(P[path])[:230])
    shown += 1
    if shown >= 14: break

for path, why in sorted([r for r in rows if r[1] == "DIFF"], key=lambda r: (-len(r[0]), r[0]))[:1]:
    print(f"\n=== deepest differing node, path '{path}': children that differ")
    tc, fc, pc = rlp_items(T[path]), rlp_items(put[path]), rlp_items(P[path]) if path in P else None
    if len(tc) == 17 and len(fc) == 17:
        for i in range(16):
            if tc[i] != fc[i]:
                cp = path + HX[i]
                print(" child", HX[i], "truth", tc[i].hex(), "fold", fc[i].hex(), "pre", pc[i].hex() if pc else None)
                for name, m in (("truth", T), ("fold", put), ("pre", P)):
                    print(f"   {name} node at {cp}:", desc(m[cp]) if cp in m else None)
print("\n=== truth paths the fold never put")
for path, why in rows:
    if why != "DIFF":
        print(repr(path), desc(T[path]), "| pre:", desc(P[path]) if path in P else None, "(same)" if P.get(path) == T[path] else "(differs)")
