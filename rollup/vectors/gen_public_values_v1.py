#!/usr/bin/env python3
"""Writes public_values_v1*.json, one file per chain; stdlib-only oracle for the rollup public values.

Usage: gen_public_values_v1.py [--check] [--family blake3|poseidon1] (default blake3).
"""
import hashlib
import json
import os
import sys

SCHEMA = 0x474E5631
CHAINS = {
    "chiado": (10200, "public_values_v1.json"),
    "gnosis": (100, "public_values_v1_gnosis.json"),
}
CHAIN_NAME = "chiado"
CHAIN_ID = CHAINS[CHAIN_NAME][0]
OTHER_CHAIN_ID = CHAINS["gnosis"][0]


def select_chain(name):
    global CHAIN_NAME, CHAIN_ID, OTHER_CHAIN_ID
    CHAIN_NAME, CHAIN_ID = name, CHAINS[name][0]
    OTHER_CHAIN_ID = next(c for n, (c, _) in CHAINS.items() if n != name)

P_GOLDILOCKS = 2**64 - 2**32 + 1
ZISK_VERSION = "v1.4.0-alpha"
# getRootCVadcopFinal() per hash family at ZISK_VERSION; --family picks one
ROOT_C_BY_FAMILY = {
    "blake3": 0xEDF3A1F810D95764E99C0DB7AFFC52918F3BBC7444F222891D1675897A63CB2D,
    "poseidon1": int.from_bytes(b"".join(x.to_bytes(8, "big") for x in (
        16807801129105003610, 1480129380269065486, 6842518844123700219, 2605612804213468774)), "big"),
}
ZISK_FAMILY = "blake3"
# _RFIELD, zisk-contracts/<family>/ZiskVerifier.sol:31-32
R_BN254 = 21888242871839275222246405745257275088548364400416034343698204186575808495617
ROOT_C_VADCOP_FINAL = ROOT_C_BY_FAMILY[ZISK_FAMILY]
MOCK_PROOF_TAG = "GNL3-MOCK-PROOF-V1"
N_SLOTS = 64
U32 = 2**32

SLOT_MAP = [
    ("schema", 0, 1, "u32"),
    ("chainId", 1, 2, "u64 little-endian, low slot first"),
    ("anchorNumber", 3, 2, "u64 little-endian, low slot first"),
    ("anchorHash", 5, 8, "bytes32, natural byte order, 4 bytes per slot little-endian"),
    ("anchorStateRoot", 13, 8, "bytes32, natural byte order, 4 bytes per slot little-endian"),
    ("terminalNumber", 21, 2, "u64 little-endian, low slot first"),
    ("terminalHash", 23, 8, "bytes32, natural byte order, 4 bytes per slot little-endian"),
    ("terminalStateRoot", 31, 8, "bytes32, natural byte order, 4 bytes per slot little-endian"),
    ("padding", 39, 25, "zero"),
]
HASH_FIELDS = ("anchor_hash", "anchor_state_root", "terminal_hash", "terminal_state_root")
NUM_FIELDS = ("chain_id", "anchor_number", "terminal_number")


def sha(data):
    return hashlib.sha256(data).digest()


def hx(b):
    return "0x" + b.hex()


def block_hash(n):
    return sha(b"gnosis-l3-test-block-hash-%d" % n)


def state_root(n):
    return sha(b"gnosis-l3-test-state-root-%d" % n)


# ---- encoding ----

def stream_from_fields(f):
    s = bytearray(256)
    s[0:4] = f["schema"].to_bytes(4, "little")
    s[4:12] = f["chain_id"].to_bytes(8, "little")
    s[12:20] = f["anchor_number"].to_bytes(8, "little")
    s[20:52] = f["anchor_hash"]
    s[52:84] = f["anchor_state_root"]
    s[84:92] = f["terminal_number"].to_bytes(8, "little")
    s[92:124] = f["terminal_hash"]
    s[124:156] = f["terminal_state_root"]
    return bytes(s)


def slots_from_stream(s):
    assert len(s) == 256
    return [int.from_bytes(s[4 * k:4 * k + 4], "little") for k in range(N_SLOTS)]


def fields_from_slots(sl):
    def u64(i):
        return sl[i] + (sl[i + 1] << 32)

    def b32(i):
        return b"".join(sl[i + j].to_bytes(4, "little") for j in range(8))

    return {
        "schema": sl[0], "chain_id": u64(1),
        "anchor_number": u64(3), "anchor_hash": b32(5), "anchor_state_root": b32(13),
        "terminal_number": u64(21), "terminal_hash": b32(23), "terminal_state_root": b32(31),
    }


def verifier_form(sl):
    return b"".join(v.to_bytes(4, "little") + b"\0" * 4 for v in sl)


def digest(program_vk, pv512, root_c):
    return int.from_bytes(sha(program_vk + pv512 + root_c), "big") % R_BN254


def key_pairs():
    program_vk = sha(b"gnosis-l3-test-leaf-vk")
    rec_vk = sha(b"gnosis-l3-test-recurser-vk")
    root_c = ROOT_C_VADCOP_FINAL.to_bytes(32, "big")
    return {"program_pair": (program_vk, root_c), "aggregate_pair": (rec_vk, rec_vk)}


KEYS = key_pairs()


def select_family(name):
    global ZISK_FAMILY, ROOT_C_VADCOP_FINAL, KEYS
    ZISK_FAMILY, ROOT_C_VADCOP_FINAL = name, ROOT_C_BY_FAMILY[name]
    KEYS = key_pairs()


def digests(sl, which):
    pv = verifier_form(sl)
    return {k: hx(digest(KEYS[k][0], pv, KEYS[k][1]).to_bytes(32, "big")) for k in which}


MOCK_WORD0 = MOCK_PROOF_TAG.encode().ljust(32, b"\0")


def mock_proof_words(sl, which):
    pv = verifier_form(sl)
    out = {}
    for k in which:
        d = digest(KEYS[k][0], pv, KEYS[k][1]).to_bytes(32, "big")
        out[k] = [hx(MOCK_WORD0), hx(d)] + [hx(bytes(32))] * 22
    return out


# ---- rules (independent oracle) ----

def input_failures(sl, side):
    failed = set()
    if sl[0] != SCHEMA:
        failed.add("schema_" + side)
    if sl[1] != CHAIN_ID or sl[2] != 0:
        failed.add("chain_" + side)
    if any(v != 0 for v in sl[39:]):
        failed.add("padding_" + side)
    if any(v >= U32 for v in sl):
        failed.add("slot_range_" + side)
    num_slots_ok = all(sl[i] < U32 for i in (3, 4, 21, 22))
    if num_slots_ok:
        anchor = sl[3] + (sl[4] << 32)
        terminal = sl[21] + (sl[22] << 32)
        if not anchor < terminal:
            failed.add("order_" + side)
    return failed


def fold_failures(a, b):
    failed = input_failures(a, "a") | input_failures(b, "b")
    if a[21:23] != b[3:5]:
        failed.add("number_link")
    if a[23:31] != b[5:13]:
        failed.add("hash_link")
    if a[31:39] != b[13:21]:
        failed.add("state_root_link")
    return failed


def circuit_failures(a, b):
    failed = {f for f in fold_failures(a, b) if not f.startswith("chain_")}
    if a[1:3] != b[1:3]:
        failed.add("chain_mismatch")
    return failed


def fold(a, b):
    out = [0] * N_SLOTS
    out[0:3] = a[0:3]
    out[3:21] = a[3:21]
    out[21:39] = b[21:39]
    return out


def decode_failures(stream):
    if len(stream) != 256:
        return {"length"}
    sl = slots_from_stream(stream)
    failed = set()
    if sl[0] != SCHEMA:
        failed.add("schema")
    if sl[1] != CHAIN_ID or sl[2] != 0:
        failed.add("chain")
    if any(v != 0 for v in sl[39:]):
        failed.add("padding")
    if not (sl[3] + (sl[4] << 32)) < (sl[21] + (sl[22] << 32)):
        failed.add("order")
    return failed


# ---- vector construction ----

def block_fields(anchor, terminal):
    return {
        "schema": SCHEMA, "chain_id": CHAIN_ID,
        "anchor_number": anchor, "anchor_hash": block_hash(anchor),
        "anchor_state_root": state_root(anchor),
        "terminal_number": terminal, "terminal_hash": block_hash(terminal),
        "terminal_state_root": state_root(terminal),
    }


def ff_prefix(b):
    return b"\xff" * 4 + b[4:]


def fields_json(f):
    out = {}
    for k in ("schema", "chain_id", "anchor_number", "anchor_hash", "anchor_state_root",
              "terminal_number", "terminal_hash", "terminal_state_root"):
        out[k] = hx(f[k]) if k in HASH_FIELDS else str(f[k])
    return out


def slots_json(sl):
    return [str(v) for v in sl]


def build():
    block_proof_defs = []
    base = 17_000_000
    for i in range(5):
        block_proof_defs.append(("L%d" % (i + 1), base + i, base + i + 1))
    block_proof_defs.append(("hi_limb", U32 + 5, U32 + 6))
    block_proof_defs.append(("limb_cross", 0xFFFFFFFF, 0x100000000))
    block_proof_defs.append(("limb_cross_next", 0x100000000, 0x100000001))
    block_proof_defs.append(("ff_1", 18_000_000, 18_000_001))
    block_proof_defs.append(("ff_2", 18_000_001, 18_000_002))

    block_slots = {}
    block_proofs = []
    for name, a, t in block_proof_defs:
        f = block_fields(a, t)
        if name == "ff_1":
            f["terminal_hash"] = ff_prefix(f["terminal_hash"])
            f["terminal_state_root"] = ff_prefix(f["terminal_state_root"])
        if name == "ff_2":
            f["anchor_hash"] = ff_prefix(f["anchor_hash"])
            f["anchor_state_root"] = ff_prefix(f["anchor_state_root"])
        stream = stream_from_fields(f)
        sl = slots_from_stream(stream)
        assert fields_from_slots(sl) == f
        assert not input_failures(sl, "a"), name
        block_slots[name] = sl
        block_proofs.append({
            "name": name,
            "fields": fields_json(f),
            "slots": slots_json(sl),
            "stream_hex": hx(stream),
            "verifier_hex": hx(verifier_form(sl)),
            "mock_digest": digests(sl, ("program_pair", "aggregate_pair")),
            "mock_proof_words": mock_proof_words(sl, ("program_pair", "aggregate_pair")),
        })

    fold_slots = {}
    folds = []

    def add_fold(name, ra, rb):
        a = fold_slots.get(ra) or block_slots[ra]
        b = fold_slots.get(rb) or block_slots[rb]
        assert not fold_failures(a, b), name
        out = fold(a, b)
        assert not input_failures(out, "a"), name
        fold_slots[name] = out
        stream = b"".join(v.to_bytes(4, "little") for v in out)
        folds.append({
            "name": name,
            "a": {"ref": ra, "slots": slots_json(a)},
            "b": {"ref": rb, "slots": slots_json(b)},
            "expected": {
                "slots": slots_json(out),
                "stream_hex": hx(stream),
                "verifier_hex": hx(verifier_form(out)),
                "mock_digest": digests(out, ("aggregate_pair",)),
                "mock_proof_words": mock_proof_words(out, ("aggregate_pair",)),
            },
        })

    add_fold("L1+L2", "L1", "L2")
    add_fold("L2+L3", "L2", "L3")
    add_fold("L3+L4", "L3", "L4")
    add_fold("(L1+L2)+L3", "L1+L2", "L3")
    add_fold("L1+(L2+L3)", "L1", "L2+L3")
    assert fold_slots["(L1+L2)+L3"] == fold_slots["L1+(L2+L3)"]
    add_fold("(L1+L2)+(L3+L4)", "L1+L2", "L3+L4")
    add_fold("((L1+L2)+(L3+L4))+L5", "(L1+L2)+(L3+L4)", "L5")
    add_fold("limb_cross+limb_cross_next", "limb_cross", "limb_cross_next")
    add_fold("ff_1+ff_2", "ff_1", "ff_2")

    L1, L2, L3 = block_slots["L1"], block_slots["L2"], block_slots["L3"]

    def mod(sl, **edits):
        out = list(sl)
        for idx, v in edits.items():
            out[int(idx[1:])] = v
        return out

    rejects = []

    def rej(name, reason, a, b, layers, extra=()):
        want = {reason} | set(extra)
        got = fold_failures(a, b)
        assert got == want, (name, got, want)
        assert ("circuit" in layers) == bool(circuit_failures(a, b)), (name, circuit_failures(a, b), layers)
        rejects.append({
            "name": name, "reason": reason, "failed_rules": sorted(want),
            "a_slots": slots_json(a), "b_slots": slots_json(b), "layers": layers,
        })

    both = ["circuit", "cpp"]
    zero = [0] * N_SLOTS
    rej("a_schema_wrong", "schema_a", mod(L1, s0=SCHEMA + 1), L2, both)
    rej("b_schema_wrong", "schema_b", L1, mod(L2, s0=0x474E5632), both)
    rej("a_schema_zero_all_zero_inputs", "schema_a", zero, zero, both,
        extra=("schema_b", "chain_a", "chain_b", "order_a", "order_b"))
    rej("a_chain_wrong", "chain_a", mod(L1, s1=OTHER_CHAIN_ID), L2, both)
    rej("b_chain_wrong", "chain_b", L1, mod(L2, s1=OTHER_CHAIN_ID), both)
    rej("number_link_broken", "number_link", L1, mod(L2, s3=L2[3] + 1, s21=L2[21] + 1), both)
    rej("hash_link_broken", "hash_link", L1, mod(L2, s8=L2[8] ^ 1), both)
    rej("state_root_link_broken", "state_root_link", L1, mod(L2, s14=L2[14] ^ 1), both)
    rej("a_padding_nonzero", "padding_a", mod(L1, s50=1), L2, both)
    rej("b_padding_nonzero", "padding_b", L1, mod(L2, s63=1), both)
    rej("a_slot_out_of_range", "slot_range_a", mod(L1, s5=U32), L2, ["circuit"])
    rej("b_slot_out_of_range", "slot_range_b", L1, mod(L2, s23=P_GOLDILOCKS - 1), ["circuit"])
    return build_rest(block_proofs, folds, rejects, block_slots, rej, mod, both)


def build_rest(block_proofs, folds, rejects, block_slots, rej, mod, both):
    L1, L2, L3 = block_slots["L1"], block_slots["L2"], block_slots["L3"]
    a_eq = mod(L1)
    a_eq[21:23] = a_eq[3:5]
    a_eq[23:31] = a_eq[5:13]
    a_eq[31:39] = a_eq[13:21]
    b_eq = mod(L2)
    b_eq[3:5] = a_eq[21:23]
    b_eq[5:13] = a_eq[23:31]
    b_eq[13:21] = a_eq[31:39]
    rej("a_terminal_not_above_anchor", "order_a", a_eq, b_eq, both)

    b_low = mod(L2)
    b_low[21:23] = L1[3:5]
    b_low[23:31] = L1[5:13]
    b_low[31:39] = L1[13:21]
    rej("b_terminal_below_anchor", "order_b", L1, b_low, both)

    hi = mod(L1)
    hi[4] = U32
    rej("a_number_hi_limb_out_of_range", "slot_range_a", hi, L2, ["circuit"])

    gap_b = mod(L2, s3=L1[21] + 1)
    gap_b[21:23] = [L1[21] + 2, 0]
    rej("gap", "number_link", L1, gap_b, both)

    rej("reversed_order", "number_link", L2, L1, both, extra=("hash_link", "state_root_link"))

    def linked(a, b):
        b = list(b)
        b[3:21] = a[21:39]
        return b

    # order across limbs: low limb above, high limb below
    a_x = mod(L1, s3=0, s4=1, s21=0xFFFFFFFF, s22=0)
    b_hi = mod(L2, s21=0, s22=1)
    rej("a_terminal_low_limb_above_anchor_high_limb_below", "order_a", a_x, linked(a_x, b_hi), both)
    b_x = mod(L2, s3=0, s4=1, s21=0xFFFFFFFF, s22=0)
    a_hi = mod(L1, s21=0, s22=1)
    rej("b_terminal_low_limb_above_anchor_high_limb_below", "order_b", a_hi, linked(a_hi, b_x), both)
    a_b = mod(L1, s21=L1[3] - 1)
    rej("a_terminal_below_anchor", "order_a", a_b, linked(a_b, L2), both)
    b_e = mod(L2, s21=L2[3], s22=L2[4])
    rej("b_terminal_equal_anchor", "order_b", L1, b_e, both)

    # number and root links broken in one slot only
    rej("number_link_broken_high_limb_only", "number_link", mod(L1, s22=1), L2, both)
    for tag, first, last in (("hash", 23, 30), ("state_root", 31, 38)):
        code = tag + "_link"
        rej(code + "_broken_first_slot_only", code, mod(L1, **{"s%d" % first: L1[first] ^ 1}), L2, both)
        rej(code + "_broken_last_slot_only", code, mod(L1, **{"s%d" % last: L1[last] ^ 1}), L2, both)

    rej("both_inputs_other_chain", "chain_a", mod(L1, s1=OTHER_CHAIN_ID), mod(L2, s1=OTHER_CHAIN_ID), ["cpp"],
        extra=("chain_b",))
    rej("both_inputs_chain_high_slot_nonzero", "chain_a", mod(L1, s2=1), mod(L2, s2=1), ["cpp"], extra=("chain_b",))
    rej("a_chain_high_slot_nonzero", "chain_a", mod(L1, s2=1), L2, both)
    rej("b_chain_high_slot_nonzero", "chain_b", L1, mod(L2, s2=1), both)
    rej("b_terminal_hi_limb_out_of_range_2_32", "slot_range_b", L1, mod(L2, s22=U32), ["circuit"])
    rej("b_terminal_hi_limb_out_of_range_p_minus_1", "slot_range_b", L1,
        mod(L2, s22=P_GOLDILOCKS - 1), ["circuit"])
    a_t = mod(L1, s22=U32)
    rej("a_terminal_hi_limb_out_of_range_2_32", "slot_range_a", a_t,
        linked(a_t, L2), ["circuit"], extra=("slot_range_b",))

    rej("a_padding_first_slot_nonzero", "padding_a", mod(L1, s39=1), L2, both)
    rej("b_padding_first_slot_nonzero", "padding_b", L1, mod(L2, s39=1), both)

    dec = []
    good = slots_from_stream(bytes.fromhex(block_proofs[0]["stream_hex"][2:]))
    good_stream = b"".join(v.to_bytes(4, "little") for v in good)

    def drej(name, reason, stream):
        got = decode_failures(stream)
        assert got == {reason}, (name, got)
        dec.append({"name": name, "reason": reason, "stream_hex": hx(stream),
                    "layers": ["cpp", "solidity"]})

    def with_slots(**edits):
        sl = list(good)
        for k, v in edits.items():
            sl[int(k[1:])] = v
        return b"".join(v.to_bytes(4, "little") for v in sl)

    drej("wrong_length_255", "length", good_stream[:255])
    drej("wrong_length_257", "length", good_stream + b"\0")
    drej("wrong_length_512", "length", verifier_form(good))
    drej("schema_wrong", "schema", with_slots(s0=SCHEMA + 1))
    drej("chain_wrong", "chain", with_slots(s1=OTHER_CHAIN_ID))
    drej("padding_nonzero", "padding", good_stream[:255] + b"\x01")
    drej("padding_nonzero_first_byte", "padding", good_stream[:156] + b"\x01" + good_stream[157:])
    t = with_slots(s21=good[3], s22=good[4])
    drej("terminal_equal_anchor", "order", t)
    drej("terminal_below_anchor", "order", with_slots(s21=good[3] - 1))

    doc = {
        "version": 1,
        "description": "Gnosis rollup public values v1: byte order, fold rule and reject vectors. "
                       "Generated by gen_public_values_v1.py, do not edit by hand.",
        "constants": {
            "schema_u32": {"decimal": str(SCHEMA), "hex": "0x%08X" % SCHEMA},
            "chain_id": CHAIN_ID,
            "chain_name": CHAIN_NAME,
            "goldilocks_p": str(P_GOLDILOCKS),
            "bn254_r": str(R_BN254),
            "bn254_r_source": f"zisk-contracts/{ZISK_FAMILY}/ZiskVerifier.sol@{ZISK_VERSION}:31-32 (_RFIELD)",
            "mock_proof_tag": MOCK_PROOF_TAG,
            "mock_proof_word0": hx(MOCK_WORD0),
            "mock_proof_layout": "uint256[24]: word 0 = bytes32(mock_proof_tag), left-aligned, "
                                 "zero-padded right; word 1 = mock digest; words 2..23 zero",
            "example_keys": {
                "program_vk": hx(KEYS["program_pair"][0]),
                "program_vk_label": "fake: sha256(\"gnosis-l3-test-leaf-vk\")",
                "root_c_vadcop_final": hx(KEYS["program_pair"][1]),
                "root_c_vadcop_final_label": f"real: {ZISK_FAMILY} getRootCVadcopFinal() at {ZISK_VERSION}",
                "recurser_vk": hx(KEYS["aggregate_pair"][0]),
                "recurser_vk_label": "fake: sha256(\"gnosis-l3-test-recurser-vk\")",
            },
            "digest_formula": "int(sha256(programVK || verifier_hex || rootC)) mod bn254_r, as bytes32 big-endian",
        },
        "slot_map": [{"name": n, "first_slot": s, "n_slots": c, "encoding": e}
                     for n, s, c, e in SLOT_MAP],
        "block_proofs": block_proofs,
        "folds": folds,
        "fold_rejects": rejects,
        "decode_rejects": dec,
    }
    return doc


def render(name):
    select_chain(name)
    return json.dumps(build(), indent=2) + "\n"


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    args = sys.argv[1:]
    check = "--check" in args
    if "--family" in args:
        i = args.index("--family")
        if i + 1 >= len(args) or args[i + 1] not in ROOT_C_BY_FAMILY:
            print("--family needs one of " + ", ".join(ROOT_C_BY_FAMILY), file=sys.stderr)
            return 2
        select_family(args[i + 1])
    stale = False
    for name, (_, fname) in CHAINS.items():
        path = os.path.join(here, fname)
        text = render(name)
        if check:
            with open(path, "r", encoding="utf-8") as fh:
                if fh.read() != text:
                    print(fname + " is stale; rerun the generator", file=sys.stderr)
                    stale = True
                else:
                    print("ok: " + fname + " matches the generator")
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            print("wrote", path)
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
