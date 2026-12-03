#!/usr/bin/env python3

# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

"""Compare a state_transition --result-json line with a sample's block.json.

Usage: check_result.py SAMPLES_DIR BLOCK RESULT_JSON [CHAIN_ID]
"""
import json, os, sys

def rlp_items(b):
    assert b[0] >= 0xf8
    n = b[0] - 0xf7
    off = 1 + n
    items = []
    while off < len(b):
        c = b[off]
        if c < 0x80:
            items.append(b[off:off + 1]); off += 1
        elif c < 0xb8:
            l = c - 0x80; items.append(b[off + 1:off + 1 + l]); off += 1 + l
        elif c < 0xc0:
            ll = c - 0xb7; l = int.from_bytes(b[off + 1:off + 1 + ll], "big")
            items.append(b[off + 1 + ll:off + 1 + ll + l]); off += 1 + ll + l
        else:
            raise ValueError("nested item")
    return items

def main():
    samples, n, result = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    want_chain = int(sys.argv[4]) if len(sys.argv) > 4 else 10200
    got = json.loads(open(result).read())
    blk = json.load(open(f"{samples}/{n}/block.json"))["result"]
    exp = {
        "success": True,
        "chain_id": want_chain,
        "parent_hash": blk["parentHash"],
        "parent_number": n - 1,
        "block_number": int(blk["number"], 16),
        "block_hash": blk["hash"],
        "gas_used": int(blk["gasUsed"], 16),
        "post_state_root": blk["stateRoot"],
    }
    pj = f"{samples}/{n - 1}/block.json"
    if os.path.exists(pj):
        exp["parent_state_root"] = json.load(open(pj))["result"]["stateRoot"]
    else:
        w = json.load(open(f"{samples}/{n}/witness.json"))
        hdr = bytes.fromhex(w["headers"][-1][2:])
        exp["parent_state_root"] = "0x" + rlp_items(hdr)[3].hex()
    bad = [f"{k}: got {got.get(k)!r} want {v!r}" for k, v in exp.items() if got.get(k) != v]
    if bad:
        print("; ".join(bad)); sys.exit(1)

main()
