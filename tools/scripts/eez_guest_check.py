#!/usr/bin/env python3
"""EEZ guest vectors: native runner and ziskemu against the stdlib Python oracle.

Positive vectors must give the oracle's publicInputsHash natively and in the emulator, in the 256-byte EEZ
frame (schema 0x455A5631 in slot 0, the hash in bytes 156..187, the rest zero). Negative inputs must fail
natively and commit nothing in the emulator.
"""
import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys

REGISTRY = "0xe78b82b3fee32649dae86645e6a0a3b051038730"
L1 = 7331
EEZ_SCHEMA = 0x455A5631
GNOSIS_SCHEMA = 0x474E5631
HASH_AT = 156


def frame(p):
    return EEZ_SCHEMA.to_bytes(4, "little") + bytes(HASH_AT - 4) + p + bytes(256 - HASH_AT - 32)


def load_oracle(path):
    spec = importlib.util.spec_from_file_location("gen_eez", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Runner:
    def __init__(self, a):
        self.a = a
        os.makedirs(a.out_dir, exist_ok=True)
        self.fails = 0
        self.rows = []

    def build(self, name, fixture, extra=(), rid=1, l1=L1, registry=REGISTRY):
        out = os.path.join(self.a.out_dir, name + ".eez1")
        cmd = [self.a.eez_input, "--fixture", fixture, "--rollup-id", str(rid), "--l1-chain-id", str(l1),
               "--registry", registry, "--out", out, "--l2-block-time", "2", *extra]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"eez_input {name}: {r.stderr.strip()}")
        return out

    def native(self, path):
        r = subprocess.run([self.a.native, path], capture_output=True, text=True)
        m = re.search(r"Public Values: 0x([0-9a-f]+)", r.stdout)
        return r.returncode, (m.group(1) if m else ""), r.stdout + r.stderr

    def emu(self, path, name):
        if not self.a.elf:
            return None
        data = open(path, "rb").read()
        framed = os.path.join(self.a.out_dir, name + ".zin")
        with open(framed, "wb") as f:
            f.write(len(data).to_bytes(8, "little") + data + b"\0" * ((-len(data)) % 8))
        out = os.path.join(self.a.out_dir, name + ".out")
        if os.path.exists(out):
            os.remove(out)
        r = subprocess.run([self.a.ziskemu, "-e", self.a.elf, "-i", framed, "-o", out, "-m"], capture_output=True,
                           text=True)
        os.remove(framed)
        blob = open(out, "rb").read() if os.path.exists(out) else b""
        return r.returncode, blob

    def record(self, name, ok, detail):
        self.rows.append((name, ok, detail))
        if not ok:
            self.fails += 1
        print(("PASS " if ok else "FAIL ") + name + "  " + detail, flush=True)

    def positive(self, name, path, expected):
        rc, pv, log = self.native(path)
        ok = rc == 0 and pv == frame(expected).hex()
        got = pv[2 * HASH_AT:2 * HASH_AT + 16]
        detail = f"native={got}.. oracle={expected.hex()[:16]}.."
        e = self.emu(path, name)
        if e is not None:
            erc, blob = e
            eok = erc == 0 and blob == frame(expected)
            detail += f" emu={blob[HASH_AT:HASH_AT + 8].hex()}.. rc={erc}"
            ok = ok and eok
        self.record(name, ok, detail)

    def gnosis(self, name, path):
        rc, pv, log = self.native(path)
        ok = rc == 0 and pv[:8] == GNOSIS_SCHEMA.to_bytes(4, "little").hex() and not any(bytes.fromhex(pv[2 * HASH_AT:]))
        detail = f"native rc={rc} schema={pv[:8]}"
        e = self.emu(path, name)
        if e is not None:
            erc, blob = e
            ok = ok and erc == 0 and blob.hex() == pv
            detail += f" emu rc={erc} same={blob.hex() == pv}"
        self.record(name, ok, detail)

    def negative(self, name, path):
        rc, pv, log = self.native(path)
        ok = rc != 0 and not any(bytes.fromhex(pv) if pv else b"")
        why = next((l for l in log.splitlines() if "ERROR" in l or "FAIL" in l), "")
        detail = f"native rc={rc} pv_zero={not any(bytes.fromhex(pv) if pv else b'')} [{why[:90]}]"
        e = self.emu(path, name)
        if e is not None:
            erc, blob = e
            eok = not any(blob)
            detail += f" emu rc={erc} out_bytes={len(blob)} committed={any(blob)}"
            ok = ok and eok
        self.record(name, ok, detail)


def rlp_items(b, off):
    """Payload offsets (start, end) of the items of the RLP list at b[off]."""
    first = b[off]
    n = first - 0xF7 if first >= 0xF8 else 0
    hdr = 1 + n
    length = int.from_bytes(b[off + 1:off + 1 + n], "big") if n else first - 0xC0
    pos, end, out = off + hdr, off + hdr + length, []
    while pos < end:
        c = b[pos]
        if c < 0x80:
            s_, e_ = pos, pos + 1
        elif c < 0xB8:
            s_, e_ = pos + 1, pos + 1 + c - 0x80
        elif c < 0xC0:
            k = c - 0xB7
            ln = int.from_bytes(b[pos + 1:pos + 1 + k], "big")
            s_, e_ = pos + 1 + k, pos + 1 + k + ln
        elif c < 0xF8:
            s_, e_ = pos + 1, pos + 1 + c - 0xC0
        else:
            k = c - 0xF7
            ln = int.from_bytes(b[pos + 1:pos + 1 + k], "big")
            s_, e_ = pos + 1 + k, pos + 1 + k + ln
        out.append((s_, e_))
        pos = e_
    return out


HEADER_FIELD = {"gas_limit": 9, "timestamp": 11, "mix_hash": 13, "requests_hash": 20}


def mutate(env_path, out_path, fn):
    b = bytearray(open(env_path, "rb").read())
    b = fn(b) or b
    open(out_path, "wb").write(bytes(b))
    return out_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--native", required=True)
    ap.add_argument("--eez-input", required=True)
    ap.add_argument("--fixture", required=True, help="window-84 directory")
    ap.add_argument("--oracle", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--elf")
    ap.add_argument("--ziskemu", default="ziskemu")
    ap.add_argument("--gnosis-mfbd", help="a Gnosis MFBD input: the same guest program must prove its range")
    ap.add_argument("--devnet-fixtures", help="dir holding devnet-211-216 and devnet-217-222 (signer windows with transactions)")
    ap.add_argument("--provers-fixtures", help="dir holding nonzero-outbound-630, stateless-checkpoint-2175, stateless-block-13")
    a = ap.parse_args()
    R = Runner(a)
    o = load_oracle(a.oracle)

    def expect(fixture, rid=1, l1=L1, reg=REGISTRY, lo=0, hi=1 << 62, bt=2):
        import io
        import contextlib
        sys.argv = ["x", fixture, str(rid), str(l1), reg, str(lo), str(hi), "--l2-block-time", str(bt)]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            o.main()
        return bytes.fromhex(re.search(r"P 0x([0-9a-f]+)", buf.getvalue()).group(1))

    fx = a.fixture
    # positives
    for name, lo, hi in [("w79_84", 79, 84), ("w79_81", 79, 81), ("w82_84", 82, 84), ("w84_84", 84, 84),
                         ("w80_83", 80, 83), ("w83_84", 83, 84)]:
        p = R.build(name, fx, ["--from", str(lo), "--to", str(hi)])
        R.positive(name, p, expect(fx, lo=lo, hi=hi))
    p = R.build("w79_84_rid2", fx, rid=2, l1=1, registry="0x0000000000000000000000000000000000000001")
    R.positive("w79_84_rid2", p, expect(fx, 2, 1, "0x0000000000000000000000000000000000000001"))

    for win in ("devnet-211-216", "devnet-217-222") if a.devnet_fixtures else ():
        d = os.path.join(a.devnet_fixtures, win)
        meta = json.load(open(os.path.join(d, "oracle.json")))
        reg = meta["eez_address"]
        name = win.replace("-", "_")
        p = R.build(name, d, registry=reg)
        R.positive(name, p, expect(d, 1, L1, reg))
        cmd = [a.eez_input, "--fixture", d, "--rollup-id", "1", "--l1-chain-id", str(L1), "--registry", reg, "--l2-block-time", "2", "--raw-vkey",
               meta["proof_system_vkey"]]
        r = subprocess.run(cmd, capture_output=True, text=True)
        m = re.search(r"raw_digest (0x[0-9a-f]+)", r.stdout)
        got = m.group(1) if m else ""
        R.record(name + "_signer_digest", got == meta["public_inputs_hash"], f"native raw vkey {got[:18]}.. signer {meta['public_inputs_hash'][:18]}..")
        pr = subprocess.run(["python3", a.oracle, d, "1", str(L1), reg, "--raw-vkey", meta["proof_system_vkey"]], capture_output=True, text=True)
        m = re.search(r"P (0x[0-9a-f]+)", pr.stdout)
        R.record(name + "_oracle_raw", (m.group(1) if m else "") == meta["public_inputs_hash"], "python oracle raw vkey")

    fee = os.path.join(a.out_dir, "fee_fixture")
    os.makedirs(fee, exist_ok=True)
    for f in os.listdir(fx):
        dst = os.path.join(fee, f)
        if not os.path.lexists(dst):
            os.symlink(os.path.abspath(os.path.join(fx, f)), dst)
    cfg = json.load(open(os.path.join(fx, "chain-config.json")))
    cfg["feeCollector"] = "0x00000000000000000000000000000000000000fe"
    os.remove(os.path.join(fee, "chain-config.json"))
    json.dump(cfg, open(os.path.join(fee, "chain-config.json"), "w"))
    p = R.build("w79_84_fee", fee)
    want = expect(fee)
    R.positive("w79_84_fee", p, want)
    R.record("w79_84_fee_differs", want != expect(fx), "fee collector changes P")

    base = R.build("base", fx)
    raw = open(base, "rb").read()

    # negatives
    R.negative("neg_block_time3", R.build("neg_block_time3", fx, ["--l2-block-time", "3"]))
    R.negative("neg_gas_limit", R.build("neg_gas_limit", fx, ["--l2-gas-limit", "29999999"]))
    R.negative("neg_link_drop81", R.build("neg_link_drop81", fx, ["--blocks", "79,80,82,83,84"]))
    R.negative("neg_order", R.build("neg_order", fx, ["--blocks", "80,79"]))

    def set_bytes(off, val):
        def f(b):
            b[off:off + len(val)] = val
        return f

    hdr = {
        "neg_magic": set_bytes(0, b"EEZ2"),
        "neg_version2": set_bytes(4, (2).to_bytes(4, "little")),
        "neg_rid0": set_bytes(8, bytes(8)),
        "neg_rules_len127": set_bytes(44, (127).to_bytes(4, "little")),
        "neg_reserved": set_bytes(48 + 101, b"\x01"),
        "neg_sysaddr": set_bytes(48 + 61, b"\x00"),
        "neg_eezl2": set_bytes(48 + 81 + 19, b"\x08"),
        "neg_chain0": set_bytes(48, bytes(8)),
        "neg_k0": set_bytes(176 + 8, bytes(8)),
        "neg_k65": set_bytes(176 + 8, (65).to_bytes(8, "little")),
        "neg_k7": set_bytes(176 + 8, (7).to_bytes(8, "little")),
        "neg_k5": set_bytes(176 + 8, (5).to_bytes(8, "little")),
        "neg_mfbd_magic": set_bytes(176, b"MFBX"),
        "neg_trailing": lambda b: b.extend(b"\x01" * 16),
        "neg_truncated": lambda b: b.__delitem__(slice(len(b) - 40, len(b))),
        "neg_short": lambda b: b.__delitem__(slice(100, len(b))),
    }
    for name, fn in hdr.items():
        R.negative(name, mutate(base, os.path.join(a.out_dir, name + ".eez1"), fn))

    def find_block(n):
        h = open(os.path.join(fx, f"block-{n}.rlp.hex")).read().strip()
        return raw.find(bytes.fromhex(h[2:] if h.startswith("0x") else h))

    off82 = find_block(82)
    if off82 < 0:
        R.record("neg_tamper_rlp_locate", False, "block 82 not found in envelope")
    for i, rel in enumerate([5, 40, 150, 300, 400]):
        n = f"neg_rlp82_{rel}"
        R.negative(n, mutate(base, os.path.join(a.out_dir, n + ".eez1"), lambda b, r=rel: b.__setitem__(off82 + r, b[off82 + r] ^ 1)))
    off79 = find_block(79)
    n = "neg_rlp79_parent"
    R.negative(n, mutate(base, os.path.join(a.out_dir, n + ".eez1"), lambda b: b.__setitem__(off79 + 10, b[off79 + 10] ^ 1)))

    off84 = find_block(84)
    header_start = rlp_items(raw, off84)[0][0] - 3
    for field, idx in HEADER_FIELD.items():
        n = f"neg_header_{field}"
        s_, e_ = rlp_items(raw, header_start)[idx]
        R.negative(n, mutate(base, os.path.join(a.out_dir, n + ".eez1"), lambda b, e=e_: b.__setitem__(e - 1, b[e - 1] ^ 1)))

    w = json.load(open(os.path.join(fx, "witness-82.json")))
    node = bytes.fromhex(w["state"][2][2:])
    offn = raw.find(node)
    if offn < 0:
        R.record("neg_tamper_witness_locate", False, "state node not found in envelope")
    for rel in (len(node) // 2, len(node) - 3, 3):
        n = f"neg_witness_node_{rel}"
        R.negative(n, mutate(base, os.path.join(a.out_dir, n + ".eez1"), lambda b, r=rel: b.__setitem__(offn + r, b[offn + r] ^ 0x40)))

    def net(b):
        i = b.find(b"eez", 192)
        b[i:i + 3] = b"ees"
    R.negative("neg_network", mutate(base, os.path.join(a.out_dir, "neg_network.eez1"), net))

    # The input magic selects the statement, the envelope the rules.
    R.negative("neg_mfbd_named_eez", mutate(base, os.path.join(a.out_dir, "neg_mfbd_named_eez.mfbd"), lambda b: b[176:]))
    if a.gnosis_mfbd:
        g = open(a.gnosis_mfbd, "rb").read()
        R.gnosis("gnosis_range", a.gnosis_mfbd)
        R.negative("neg_eez1_wraps_gnosis", mutate(base, os.path.join(a.out_dir, "neg_eez1_wraps_gnosis.eez1"),
                                                   lambda b: bytearray(b[:176] + g)))

    if a.provers_fixtures:
        pf = a.provers_fixtures
        p = R.build("neg_system_tx_630", os.path.join(pf, "nonzero-outbound-630"), ["--force-eez", "--l2-block-time", "1"])
        R.negative("neg_system_tx_630", p)
        p = R.build("pos_630_prefix", os.path.join(pf, "nonzero-outbound-630"), ["--to", "629", "--force-eez", "--l2-block-time", "1"])
        R.positive("pos_630_prefix", p, expect(os.path.join(pf, "nonzero-outbound-630"), hi=629, bt=1))
        cp = os.path.join(pf, "stateless-checkpoint-2175")
        p = R.build("neg_checkpoint_2175", cp, ["--pair", f"{cp}/checkpoint-block-2175.rlp.hex:{cp}/checkpoint-witness-2175.json",
                                                 "--chain-config", f"{cp}/checkpoint-chain-config.json", "--force-eez", "--l2-block-time", "1"])
        R.negative("neg_checkpoint_2175", p)
        b13 = os.path.join(pf, "stateless-block-13")
        p = R.build("pos_block13", b13, ["--pair", f"{b13}/block-13.rlp:{b13}/witness-13.json", "--force-eez", "--l2-block-time", "1"])
        d = os.path.join(a.out_dir, "b13_fixture")
        os.makedirs(d, exist_ok=True)
        shutil.copy(f"{b13}/chain-config.json", d)
        open(os.path.join(d, "block-13.rlp.hex"), "w").write(open(f"{b13}/block-13.rlp", "rb").read().hex())
        R.positive("pos_block13", p, expect(d, bt=1))

    print(f"failures={R.fails} of {len(R.rows)}")
    return 1 if R.fails else 0


if __name__ == "__main__":
    sys.exit(main())
