#!/usr/bin/env python3
"""Independent EEZ publicInputsHash for a signer window (stdlib only, own keccak).

Usage: gen_eez_public_inputs_v1.py FIXTURE_DIR RID L1_CHAIN_ID REGISTRY [FROM TO] [--raw-vkey 0x..]
       [--blob-hashes 0x..,0x..] [--blob-dir DIR]

Blob profile: the versioned hashes come from the caller (no KZG here); callData is empty. --blob-dir
compares the physical blobs blob-<i>.bin with this script's own packing of the stream.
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
    timestamp = int.from_bytes(raw[h[11][1]:h[11][2]], "big")
    return dict(parent_hash=parent_hash, hash=keccak256(header_rlp), beneficiary=beneficiary, extra=extra, txs=txs,
                timestamp=timestamp)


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


LOGICAL_BYTES_PER_BLOB = 4096 * 31


def pack_blobs(stream):
    """BLOB_FORMAT_SPEC packing: stream, CloseBlobStream, zero pad; 31-byte chunks reversed under a zero byte."""
    s = stream + b"\x01"
    s += b"\x00" * ((-len(s)) % LOGICAL_BYTES_PER_BLOB)
    packed = b"".join(b"\x00" + s[i:i + 31][::-1] for i in range(0, len(s), 31))
    return [packed[i:i + 131072] for i in range(0, len(packed), 131072)]


def public_inputs(rid, vkey, a, t, calldata, blob_hashes=()):
    rolling = keccak256(keccak256(b"\x00" * 32 + rid.to_bytes(8, "big") + a) + b"\x00" * 32)
    entry = (u256(0x20) + u256(0x100) + u256(0) + u256(0x1a0) + u256(0x1c0) + rolling + u256(rid) + u256(1) +
             u256(0x1e0) + u256(1) + u256(rid) + u256(0) + a + t + u256(0) + u256(0) + u256(0))
    assert len(entry) == 544
    custom = keccak256(u256(rid) + u256(0x40) + u256(0))
    blobs = u256(0x20) + u256(len(blob_hashes)) + b"".join(blob_hashes)
    shared = keccak256(u256(0x20) + u256(1) + keccak256(entry) + u256(0x20) + u256(0) + blobs +
                       keccak256(calldata) + u256(0x20) + u256(1) + custom + b"\x00" * 20)
    acc = keccak256(b"\x00" * 32 + u256(rid) + vkey)
    return keccak256(shared + acc)


# ---- live profile (eez-proof-signer SPEC 8 to 12): generic ABI, call hashes, rolling hashes, 0x45, actions ----

def abi_dynamic(t):
    if isinstance(t, tuple):
        return t[0] == "array" or any(abi_dynamic(x) for x in t[1])
    return t in ("bytes", "string")


def abi_enc(t, v):
    """Solidity abi.encode of one value; t is a scalar name, ("tuple", [types]) or ("array", type)."""
    if isinstance(t, tuple) and t[0] == "tuple":
        return abi_seq(t[1], v)
    if isinstance(t, tuple) and t[0] == "array":
        return u256(len(v)) + abi_seq([t[1]] * len(v), v)
    if t in ("bytes", "string"):
        b = v.encode() if isinstance(v, str) else v
        return u256(len(b)) + b + b"\x00" * ((-len(b)) % 32)
    if t == "bool":
        return u256(1 if v else 0)
    if t == "address":
        return b"\x00" * 12 + v
    if t == "bytes32":
        return v
    if t.startswith("int"):
        return u256(v % (1 << 256))
    return u256(v)


def abi_seq(types, vals):
    heads, tails = [], b""
    size = sum(32 if abi_dynamic(t) else len(abi_enc(t, v)) for t, v in zip(types, vals))
    for t, v in zip(types, vals):
        if abi_dynamic(t):
            heads.append(u256(size + len(tails)))
            tails += abi_enc(t, v)
        else:
            heads.append(abi_enc(t, v))
    return b"".join(heads) + tails


def abi_encode(types, vals):
    return abi_seq(types, vals)


T_CALL = ("tuple", ["uint16", "bool", "uint64", "address", "uint64", "address", "uint256", "bytes"])
T_UPDATE = ("tuple", ["uint64", "int192", "bytes32", "bytes32"])
T_EXPECTED = ("tuple", ["bytes32", ("array", T_CALL), "bytes32", "bool", "bytes"])
T_ENTRY = ("tuple", [("array", T_UPDATE), "bytes32", ("array", T_CALL), ("array", T_EXPECTED), "bytes32", "uint64",
                     "bool", "bytes"])
T_L2_EXPECTED = ("tuple", ["bytes32", "bytes32", "bool", "bytes"])
T_L2_ENTRY = ("tuple", ["bytes32", ("array", T_CALL), ("array", ("tuple", ["bytes32", ("array", T_CALL), "bytes32",
                                                                         "bool", "bytes"])), "bytes32", "bool", "bytes"])
T_L2_STATIC = ("tuple", ["uint256", "bytes32", ("array", T_CALL), "bytes32", "bool", "bytes"])
SYSTEM = bytes.fromhex("ff" * 19 + "fe")
L2 = bytes.fromhex("4200000000000000000000000000000000000007")
LOAD_SIG = "loadExecutionTable((bytes32,(uint16,bool,uint64,address,uint64,address,uint256,bytes)[],(bytes32,(uint16,bool,uint64,address,uint64,address,uint256,bytes)[],bytes32,bool,bytes)[],bytes32,bool,bytes)[],(uint256,bytes32,(uint16,bool,uint64,address,uint64,address,uint256,bytes)[],bytes32,bool,bytes)[])"
INCOMING_SIG = LOAD_SIG.replace("loadExecutionTable", "executeIncomingCrossChainCall")
EVENT_SIG = "CrossChainCallExecuted(bytes32,address,address,bytes,uint256,uint64)"


def selector(sig):
    return keccak256(sig.encode())[:4]


def call_hash(is_static, src, src_rid, tgt, tgt_rid, value, gas, data):
    return keccak256(abi_encode(["bool", "address", "uint64", "address", "uint64", "uint256", "uint64", "bytes"],
                                [is_static, src, src_rid, tgt, tgt_rid, value, gas, data]))


def l1_seed(updates, proxy):
    state = b"\x00" * 32
    for rid, cur in updates:
        state = keccak256(state + rid.to_bytes(8, "big") + cur)
    return keccak256(state + proxy)


def l2_seed(proxy):
    return keccak256(b"\x00" * 32 + proxy)


def call_begin(prev, h):
    return keccak256(prev + b"\x01" + h)


def call_end(prev, ok, ret):
    return keccak256(prev + b"\x02" + bytes([1 if ok else 0]) + ret)


def source_hash(chain_id, parent, index):
    return keccak256(abi_encode(["string", "uint256", "bytes32", "uint64"], ["SOURCE_ENTRY_V1", chain_id, parent, index]))


def rlp_bytes(b):
    if len(b) == 1 and b[0] < 0x80:
        return b
    return rlp_len(len(b), 0x80) + b


def rlp_len(n, off):
    if n < 56:
        return bytes([off + n])
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([off + 55 + len(nb)]) + nb


def rlp_uint(v):
    return rlp_bytes(v.to_bytes((v.bit_length() + 7) // 8, "big") if v else b"")


def rlp_list(items):
    body = b"".join(items)
    return rlp_len(len(body), 0xC0) + body


def eez_system_tx(chain_id, src_hash, gas, value, data):
    return b"\x45" + rlp_list([rlp_uint(chain_id), rlp_bytes(src_hash), rlp_uint(gas), rlp_bytes(L2), rlp_uint(value),
                               rlp_bytes(data)])


def entry_hash(e):
    return keccak256(abi_encode([T_ENTRY], [e]))


def table_call(sig, entry):
    return selector(sig) + abi_encode([("array", T_L2_ENTRY), ("array", T_L2_STATIC)], [[entry], []])


def action_bytes(src_rid, tgt_rid, src, tgt, value, gas, data, ok, ret):
    return (b"\x03" + src_rid.to_bytes(8, "little") + uvarint(0) + b"\x04" + tgt_rid.to_bytes(8, "little") + src + tgt +
            value.to_bytes(32, "little") + gas.to_bytes(8, "little") + uvarint(len(data)) + data +
            (b"\x06" if ok else b"\x07") + uvarint(len(ret)) + ret + b"\x0a")


def anchor(rid, a, t):
    rolling = keccak256(keccak256(b"\x00" * 32 + rid.to_bytes(8, "big") + a) + b"\x00" * 32)
    return [[(rid, 0, a, t)], b"\x00" * 32, [], [], rolling, rid, True, b""]


def custom_data_hash(rid, custom):
    return keccak256(abi_encode(["uint64", "bytes"], [rid, custom]))


def live_custom_data(ts, parent):
    return abi_encode(["uint256", "bytes32"], [ts, parent])


def batch_p(rid, vkey, entry_hashes, blob_hashes, calldata, custom):
    shared = keccak256(abi_encode([("array", "bytes32")], [entry_hashes]) + abi_encode([("array", "bytes32")], [[]]) +
                       abi_encode([("array", "bytes32")], [list(blob_hashes)]) + keccak256(calldata) +
                       abi_encode([("array", "bytes32")], [[custom_data_hash(rid, custom)]]) + b"\x00" * 20)
    return keccak256(shared + keccak256(b"\x00" * 32 + u256(rid) + vkey))


def effects(rid, chain_id, parent, gas_limit, candidates, anchor_parent, groups):
    """groups: dicts with kind out(source, target, value, data, ret, user_gas) or in(source, target, value, data, ret).
    Returns 0x45 txs, entries, actions, cumulative gas per tx."""
    txs, entries, actions, cum = [], [anchor(rid, anchor_parent, candidates[0])], b"", 0
    for k, g in enumerate(groups):
        cur, new = candidates[k], candidates[k + 1]
        gas = min(1 << 24, max(gas_limit - cum, 0))
        if g["kind"] == "out":
            h = call_hash(False, g["source"], rid, g["target"], 0, g["value"], 0, g["data"])
            l2 = [h, [], [], l2_seed(h), True, g["ret"]]
            data, value = table_call(LOAD_SIG, l2), 0
            entries.append([[(rid, -g["value"], cur, new)], b"\x00" * 32,
                            [(0, False, 0, g["source"], rid, g["target"], g["value"], g["data"])], [],
                            call_end(call_begin(l1_seed([(rid, cur)], b"\x00" * 32), h), True, g["ret"]), rid, True,
                            b""])
            actions += action_bytes(rid, 0, g["source"], g["target"], g["value"], 0, g["data"], True, g["ret"])
        else:
            h = call_hash(False, g["source"], 0, g["target"], rid, g["value"], 0, g["data"])
            l2 = [h, [(0, False, 0, g["source"], 0, g["target"], g["value"], g["data"])], [],
                  call_end(call_begin(l2_seed(h), h), True, g["ret"]), True, g["ret"]]
            data, value = table_call(INCOMING_SIG, l2), g["value"]
            entries.append([[(rid, g["value"], cur, new)], h, [], [], l1_seed([(rid, cur)], h), rid, True, g["ret"]])
            actions += action_bytes(0, rid, g["source"], g["target"], g["value"], 0, g["data"], True, g["ret"])
        txs.append(dict(kind=g["kind"], raw=eez_system_tx(chain_id, source_hash(chain_id, parent, k), gas, value, data),
                        hash=h))
        cum += g["sys_gas_used"]
        if g["kind"] == "out":
            cum += g["user_gas_used"]
    return txs, entries, actions


def selftest(ref):
    """Reference unit-test numbers (eez-rollup0 crates) and the sourceHash oracle."""
    rv = json.load(open(os.path.join(ref, "eez-protocol/tests/fixtures/rolling_hash_vectors.json")))
    w = lambda c: u256(c)
    l1 = l1_seed([(1, w(0x11)), ((1 << 64) - 1, w(0x22))], w(0x33))
    assert "0x" + l1.hex() == rv["l1Seed"], "l1Seed"
    assert "0x" + l2_seed(w(0x33)).hex() == rv["l2Seed"], "l2Seed"
    b = call_begin(l1, w(0x44))
    assert "0x" + b.hex() == rv["afterCallBegin"], "afterCallBegin"
    assert "0x" + call_end(b, True, bytes.fromhex("aabbcc")).hex() == rv["afterCallEnd"], "afterCallEnd"
    assert source_hash(1, bytes([0x99]) * 32, 7).hex() == "67fb5da1784078579c726c542563b4577c50fb90652c54566d49b9f170784d37"
    pv = json.load(open(os.path.join(ref, "eez-protocol/tests/fixtures/public_inputs_hash_vectors.json")))
    n = 0
    for v in pv["vectors"]:
        a = v["rollupAssignments"]
        if len(a) != 1 or v["staticEntryHashes"] or v["proofSystemCount"] != 1 or int(v["boundSender"], 16):
            continue
        hx = lambda x: bytes.fromhex(x[2:])
        p = batch_p(a[0]["rollupId"], hx(a[0]["vkeys"][0]), [hx(e) for e in v["entryHashes"]],
                    [hx(e) for e in v["blobHashes"]], hx(v["callData"]), hx(a[0]["customData"]))
        assert "0x" + p.hex() == v["expectedPublicInputsHashes"][0], v["name"]
        n += 1
    am = json.load(open(os.path.join(ref, "eez-payload-codec/tests/fixtures/action_manifest_v1_conformance.json")))
    m = 0
    for v in am["valid"]:
        if not v["actions"]:
            continue
        acts = b"".join(action_bytes(x["sourceRollupId"], x["targetRollupId"], bytes.fromhex(x["sourceAddress"][2:]),
                                     bytes.fromhex(x["targetAddress"][2:]), int(x["value"], 16), x["gas"],
                                     bytes.fromhex(x["data"][2:]), x["success"], bytes.fromhex(x["returnData"][2:]))
                       for x in v["actions"])
        assert v["container"].endswith(acts.hex()), v["name"]
        m += 1
    assert selector(LOAD_SIG).hex() == "bf2eebd3" and selector(INCOMING_SIG).hex() == "c3fb5f3d", "selectors"
    print(f"selftest ok: rolling 4, sourceHash 1, public inputs {n}, action manifests {m}, selectors 2")


def synthetic(out):
    """A terminal block [load, user, delivery] with its expected entries, actions and P, for eez_effects_test."""
    rid, chain_id, gas_limit, ts = 1, 1337, 30_000_000, 1_700_000_123
    parent = bytes.fromhex("99" * 32)
    cands = [keccak256(b"candidate" + bytes([i])) for i in range(3)]
    anchor_parent = keccak256(b"anchor parent")
    src_out, tgt_out = bytes.fromhex("11" * 20), bytes.fromhex("9e73fb6bf02aa4971379817a70e2cbb21be570fa")
    proxy = bytes.fromhex("1b19b9310d81961c0dfa7304f684447dc6b2b89c")
    groups = [dict(kind="out", source=src_out, target=tgt_out, value=10 ** 15, data=bytes.fromhex("d09de08a"),
                   ret=bytes.fromhex("00" * 31 + "01"), sys_gas_used=90_000, user_gas_used=60_000),
              dict(kind="in", source=bytes.fromhex("22" * 20), target=bytes.fromhex("33" * 20), value=7,
                   data=bytes.fromhex("cafe"), ret=b"", sys_gas_used=80_000)]
    txs, entries, actions = effects(rid, chain_id, parent, gas_limit, cands, anchor_parent, groups)
    ev_data = abi_encode(["address", "bytes", "uint256", "uint64"], [src_out, groups[0]["data"], groups[0]["value"], 0])
    word = b"\x00" * 3 + (0).to_bytes(8, "big") + tgt_out + b"\x01"
    vkey = keccak256(b"synthetic vkey")
    prefix = bytes.fromhex("0002010000000000000005") + b"\x00" * 5
    stream = prefix + actions
    custom = live_custom_data(ts, parent)
    eh = [entry_hash(e) for e in entries]
    vec = dict(rollup_id=rid, l2_chain_id=chain_id, l1_parent="0x" + parent.hex(), gas_limit=gas_limit, timestamp=ts,
               candidates=["0x" + c.hex() for c in cands], anchor_parent="0x" + anchor_parent.hex(),
               system_txs=["0x" + t["raw"].hex() for t in txs],
               cumulative_gas=[90_000, 150_000, 230_000], event=dict(call_hash="0x" + txs[0]["hash"].hex(),
                                                                     proxy="0x" + proxy.hex(), data="0x" + ev_data.hex(),
                                                                     topic0="0x" + keccak256(EVENT_SIG.encode()).hex()),
               proxy_word="0x" + word.hex(), entry_hashes=["0x" + h.hex() for h in eh], actions="0x" + actions.hex(),
               da_prefix="0x" + prefix.hex(), vkey="0x" + vkey.hex(), custom_data="0x" + custom.hex(),
               p="0x" + batch_p(rid, vkey, eh, [], stream, custom).hex())
    json.dump(vec, open(out, "w"), indent=1)
    print("synthetic", out, "P", vec["p"])


def main():
    args = sys.argv[1:]
    if args and args[0] == "--selftest":
        return selftest(args[1])
    if args and args[0] == "--synthetic":
        return synthetic(args[1])
    live = None
    if "--live" in args:
        i = args.index("--live")
        live = bytes.fromhex(args[i + 1][2:])
        del args[i:i + 2]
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
    blob_hashes, blob_dir = None, None
    if "--blob-hashes" in args:
        i = args.index("--blob-hashes")
        blob_hashes = [bytes.fromhex(h[2:] if h.startswith("0x") else h) for h in args[i + 1].split(",")]
        del args[i:i + 2]
    if "--blob-dir" in args:
        i = args.index("--blob-dir")
        blob_dir = args[i + 1]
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
    stream = da(rid, blocks)
    if blob_hashes is not None:
        blobs = pack_blobs(stream)
        print("blob_count", len(blobs))
        assert len(blob_hashes) == len(blobs), "blob count is not ceil((len + 1) / 126976)"
        assert all(len(h) == 32 and h[0] == 1 for h in blob_hashes), "not KZG versioned hashes"
        if blob_dir:
            for i, b in enumerate(blobs):
                assert open(os.path.join(blob_dir, f"blob-{i}.bin"), "rb").read() == b, f"blob {i} differs"
            assert not os.path.exists(os.path.join(blob_dir, f"blob-{len(blobs)}.bin")), "extra blob"
            print("blob_pack equal")
        p = public_inputs(rid, vkey, blocks[0]["parent_hash"], blocks[-1]["hash"], b"", blob_hashes)
    else:
        p = public_inputs(rid, vkey, blocks[0]["parent_hash"], blocks[-1]["hash"], stream)
    if live is not None:
        anchor_hash = entry_hash(anchor(rid, blocks[0]["parent_hash"], blocks[-1]["hash"]))
        custom = live_custom_data(blocks[-1]["timestamp"], live)
        p = batch_p(rid, vkey, [anchor_hash], blob_hashes or [], b"" if blob_hashes is not None else stream, custom)
    print("vkey 0x" + vkey.hex())
    print("P 0x" + p.hex())


if __name__ == "__main__":
    main()
