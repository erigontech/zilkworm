#!/usr/bin/env python3
"""Captured beacon blocks -> engine_newPayloadV4 request bodies, Lighthouse's shape
(compact, keys jsonrpc/method/params/id). Usage: np_bodies.py OUT_DIR SRC_DIR... [--max N]
Writes OUT_DIR/<block>.json and prints a manifest line per body: block sha256 bytes source."""
import hashlib, json, os, sys

sys.path.insert(0, "/home/somnath/z6m-loop/replay")
from replay import build_params, block_number_of  # noqa: E402

args = sys.argv[1:]
cap = 10**9
if "--max" in args:
    i = args.index("--max"); cap = int(args[i + 1]); del args[i:i + 2]
out, srcs = args[0], args[1:]
os.makedirs(out, exist_ok=True)
for src in srcs:
    for k, f in enumerate(sorted(os.listdir(src))):
        if k >= cap:
            break
        doc = json.load(open(os.path.join(src, f)))
        n = block_number_of(doc)
        body = json.dumps({"jsonrpc": "2.0", "method": "engine_newPayloadV4", "params": build_params(doc), "id": n % 1000},
                          separators=(",", ":")).encode()
        open(os.path.join(out, f"{n}.json"), "wb").write(body)
        print(n, hashlib.sha256(body).hexdigest(), len(body), os.path.basename(os.path.dirname(src.rstrip("/"))))
