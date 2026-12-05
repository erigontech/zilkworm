#!/usr/bin/env python3
"""Independent EEZ publicInputsHash for a signer window (stdlib only, own keccak).

Usage: gen_eez_public_inputs_v1.py FIXTURE_DIR RID L1_CHAIN_ID REGISTRY [FROM TO] [--raw-vkey 0x..]
"""
import json
import os
import re
import sys

M = (1 << 64) - 1
RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000, 0x000000000000808B,
      0x0000000080000001, 0x8000000080008081, 0x8000000000008009, 0x000000000000008A, 0x0000000000000088,
      0x0000000080008009, 0x000000008000000A, 0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
      0x8000000000008003, 0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
      0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def rol(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & M if n else x


def keccak_f(a):
    for rc in RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = rol(a[x][y], ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data):
    rate = 136
    data = bytearray(data) + b"\x01"
    data += b"\x00" * ((-len(data)) % rate)
    data[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(data), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(data[off + 8 * i: off + 8 * i + 8], "little")
        a = keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


def u256(v):
    return v.to_bytes(32, "big")


def rlp_item(b, i=0):
    """Returns (kind, payload_start, payload_end, item_end); kind is 's' or 'l'."""
    p = b[i]
    if p < 0x80:
        return "s", i, i + 1, i + 1
    if p < 0xB8:
        n = p - 0x80
        return "s", i + 1, i + 1 + n, i + 1 + n
    if p < 0xC0:
        ll = p - 0xB7
        n = int.from_bytes(b[i + 1:i + 1 + ll], "big")
        return "s", i + 1 + ll, i + 1 + ll + n, i + 1 + ll + n
    if p < 0xF8:
        n = p - 0xC0
        return "l", i + 1, i + 1 + n, i + 1 + n
    ll = p - 0xF7
    n = int.from_bytes(b[i + 1:i + 1 + ll], "big")
    return "l", i + 1 + ll, i + 1 + ll + n, i + 1 + ll + n


def rlp_children(b, start, end):
    out = []
    i = start
    while i < end:
        k, s, e, nxt = rlp_item(b, i)
        out.append((k, s, e, i, nxt))
        i = nxt
    return out


def uvarint(v):
    o = b""
    while v >= 0x80:
        o += bytes([(v & 0x7F) | 0x80])
        v >>= 7
    return o + bytes([v])


def parse_block(raw):
    k, s, e, n = rlp_item(raw)
    top = rlp_children(raw, s, e)
    header = top[0]
    h = rlp_children(raw, header[1], header[2])
    parent_hash = raw[h[0][1]:h[0][2]]
    beneficiary = raw[h[2][1]:h[2][2]]
    extra = raw[h[12][1]:h[12][2]]
    header_rlp = raw[header[3]:header[4]]
    txs = []
    for (kind, ts, te, ti, tn) in rlp_children(raw, top[1][1], top[1][2]):
        txs.append(raw[ts:te] if kind == "s" else raw[ti:tn])
    return dict(parent_hash=parent_hash, hash=keccak256(header_rlp), beneficiary=beneficiary, extra=extra, txs=txs)


def da(rid, blocks):
    ops = b"\x00" + uvarint(len(blocks)) + b"".join(uvarint(len(b["txs"])) for b in blocks)
    for key, enc in (("beneficiary", lambda v: v), ("extra", lambda v: bytes([len(v)]) + v)):
        i = 0
        while i < len(blocks):
            j = i + 1
            while j < len(blocks) and blocks[j][key] == blocks[i][key]:
                j += 1
            ops += uvarint(j - i) + enc(blocks[i][key])
            i = j
    txs = [t for b in blocks for t in b["txs"]]
    ops += b"".join(uvarint(len(t)) for t in txs) + b"".join(txs)
    return b"\x00\x02" + rid.to_bytes(8, "little") + uvarint(len(ops)) + ops


def rules_record(cfg, block_time=2, gas_limit=30_000_000):
    r = cfg["chainId"].to_bytes(8, "little")
    for k in ("shanghaiTime", "cancunTime", "pragueTime", "osakaTime"):
        r += cfg[k].to_bytes(8, "little")
    fc = cfg.get("feeCollector")
    r += bytes([1 if fc else 0]) + (bytes.fromhex(fc[2:]) if fc else b"\x00" * 20)
    r += b"\xff" * 19 + b"\xfe" + bytes.fromhex("4200000000000000000000000000000000000007")
    r += block_time.to_bytes(8, "little") + gas_limit.to_bytes(8, "little")
    return r.ljust(128, b"\x00")


def public_inputs(rid, vkey, a, t, calldata):
    rolling = keccak256(keccak256(b"\x00" * 32 + rid.to_bytes(8, "big") + a) + b"\x00" * 32)
    entry = (u256(0x20) + u256(0x100) + u256(0) + u256(0x1a0) + u256(0x1c0) + rolling + u256(rid) + u256(1) +
             u256(0x1e0) + u256(1) + u256(rid) + u256(0) + a + t + u256(0) + u256(0) + u256(0))
    assert len(entry) == 544
    custom = keccak256(u256(rid) + u256(0x40) + u256(0))
    shared = keccak256(u256(0x20) + u256(1) + keccak256(entry) + u256(0x20) + u256(0) + u256(0x20) + u256(0) +
                       keccak256(calldata) + u256(0x20) + u256(1) + custom + b"\x00" * 20)
    acc = keccak256(b"\x00" * 32 + u256(rid) + vkey)
    return keccak256(shared + acc)


def main():
    args = sys.argv[1:]
    raw_vkey = None
    block_time, gas_limit = 2, 30_000_000
    for flag in ("--l2-block-time", "--l2-gas-limit"):
        if flag in args:
            i = args.index(flag)
            if flag == "--l2-block-time":
                block_time = int(args[i + 1])
            else:
                gas_limit = int(args[i + 1])
            del args[i:i + 2]
    if "--raw-vkey" in args:
        i = args.index("--raw-vkey")
        raw_vkey = bytes.fromhex(args[i + 1][2:])
        del args[i:i + 2]
    d, rid, l1, reg = args[0], int(args[1]), int(args[2]), args[3]
    lo = int(args[4]) if len(args) > 4 else 0
    hi = int(args[5]) if len(args) > 5 else 1 << 62
    nums = sorted(int(m.group(1)) for f in os.listdir(d) if (m := re.fullmatch(r"block-(\d+)\.rlp\.hex", f)))
    nums = [n for n in nums if lo <= n <= hi]
    blocks = []
    for n in nums:
        txt = open(os.path.join(d, f"block-{n}.rlp.hex")).read().strip()
        blocks.append(parse_block(bytes.fromhex(txt[2:] if txt.startswith("0x") else txt)))
    for x, y in zip(blocks, blocks[1:]):
        assert y["parent_hash"] == x["hash"]
    assert not blocks[-1]["txs"], "terminal block must be empty"
    cfg = json.load(open(os.path.join(d, "chain-config.json")))
    rec = rules_record(cfg, cfg.get("l2BlockTimeSecs", block_time), cfg.get("l2GasLimit", gas_limit))
    vkey = raw_vkey or keccak256(keccak256(b"ZILKWORM_EEZ_GUEST_V2") + u256(l1) + u256(int(reg, 16)) + keccak256(rec))
    p = public_inputs(rid, vkey, blocks[0]["parent_hash"], blocks[-1]["hash"], da(rid, blocks))
    print("vkey 0x" + vkey.hex())
    print("P 0x" + p.hex())


if __name__ == "__main__":
    main()
