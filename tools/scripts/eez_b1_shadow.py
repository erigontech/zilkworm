#!/usr/bin/env python3
"""B1 shadow run: re-execute settled Rollup0 batches with the EEZ guest and compare with the signer digest.

Follows the L1 for postAndVerifyBatch txs to the registry; for each settled batch fetches the L2 blocks and
debug_executionWitness, builds the EEZ1 input, runs native (raw-vkey digest and state_transition) and ziskemu,
and compares with the digest the signer's proof verified against (signer log). One JSONL row per batch.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
import importlib.util

SELECTOR = "0xe4a480e4"
SYSTEM_ADDR = "0xfffffffffffffffffffffffffffffffffffffffe"
MAX_BLOCKS = 64
PREFIX_WORDS = 43  # head words before callData bytes, as in rollup/eez_prover/src/settlement.cpp


def rpc(url, method, params):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"content-type": "application/json"})
    r = json.load(urllib.request.urlopen(req, timeout=120))
    if "error" in r:
        raise RuntimeError(f"{method}: {r['error']}")
    return r["result"]


def decode_calldata(cd):
    """(rollup_id, anchor, terminal, callData) for the single-anchor timeless shape, else None."""
    b = bytes.fromhex(cd[2:])
    if len(b) < 4 + PREFIX_WORDS * 32 or b[4:4 + 32] != (0x20).to_bytes(32, "big"):
        return None
    w = lambda i: b[4 + 32 * i:4 + 32 * (i + 1)]
    rid = int.from_bytes(w(21), "big")
    ln = int.from_bytes(w(42), "big")
    # every fixed word the oracle template fixes must be what a single-anchor batch carries
    if int.from_bytes(w(4), "big") != 1 or int.from_bytes(w(9), "big") != 0x520 or w(25) != w(21) or w(37) != w(21):
        return None
    if int.from_bytes(w(10), "big") != 0x520 + 0x20 + (ln + 31) // 32 * 32:
        return None
    start = 4 + PREFIX_WORDS * 32
    return rid, w(27), w(28), b[start:start + ln]


def signer_digests(enclave):
    # docker keeps the full log; kurtosis service logs only the tail (read-only either way)
    names = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
    name = next((n for n in names if n.startswith("eez-proof-signer--")), None)
    if name:
        r = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
        out = r.stdout + r.stderr
    else:
        out = subprocess.run(["kurtosis", "service", "logs", enclave, "eez-proof-signer"], capture_output=True, text=True).stdout
    d = {}
    for l in out.splitlines():
        m = re.search(r'"validated_from_block":(\d+),"validated_to_block":(\d+),"recomputed_public_inputs_hash":"(0x[0-9a-f]+)"', l)
        if m:
            d[(int(m[1]), int(m[2]))] = m[3]
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--l1-rpc", required=True)
    ap.add_argument("--l2-rpc", required=True)
    ap.add_argument("--deployments", required=True, help="devnet/deployments (deployments.env, l2-genesis.json)")
    ap.add_argument("--eez-input", required=True)
    ap.add_argument("--native", required=True, help="state_transition of the EEZ reference build")
    ap.add_argument("--elf", required=True)
    ap.add_argument("--ziskemu", default="ziskemu")
    ap.add_argument("--oracle", required=True, help="rollup/vectors/gen_eez_public_inputs_v1.py")
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True, help="JSONL file")
    ap.add_argument("--enclave", default="zilk-eez-dev")
    ap.add_argument("--from-l1", type=int, default=1)
    ap.add_argument("--to-l1", type=int)
    ap.add_argument("--max-batches", type=int, default=1 << 30)
    ap.add_argument("--l1-chain-id", type=int, default=7331)
    ap.add_argument("--l2-block-time", type=int, default=2, help="seconds between L2 blocks, part of the rules record")
    a = ap.parse_args()

    spec = importlib.util.spec_from_file_location("gen_eez", a.oracle)
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)

    env = dict(l.strip().split("=", 1) for l in open(os.path.join(a.deployments, "deployments.env")) if "=" in l and not l.startswith("#"))
    registry = env["EEZ_REGISTRY_ADDRESS"].lower()
    raw_vkey = "0x" + "00" * 12 + env["EEZ_ATTESTER_ADDRESS"][2:]
    os.makedirs(a.work, exist_ok=True)
    cfg = json.load(open(os.path.join(a.deployments, "l2-genesis.json")))["config"]
    signer = signer_digests(a.enclave)
    head = a.to_l1 or int(rpc(a.l1_rpc, "eth_blockNumber", []), 16)
    done = 0
    rows = open(a.out, "a")

    def emit(row):
        rows.write(json.dumps(row) + "\n")
        rows.flush()
        print(json.dumps(row), flush=True)

    for n in range(a.from_l1, head + 1):
        blk = rpc(a.l1_rpc, "eth_getBlockByNumber", [hex(n), True])
        for tx in blk["transactions"]:
            if (tx.get("to") or "").lower() != registry or not tx["input"].startswith(SELECTOR):
                continue
            if done >= a.max_batches:
                return 0
            rc = rpc(a.l1_rpc, "eth_getTransactionReceipt", [tx["hash"]])
            row = {"l1_block": n, "l1_tx": tx["hash"], "calldata_bytes": (len(tx["input"]) - 2) // 2}
            if rc["status"] != "0x1":
                continue
            done += 1
            dec = decode_calldata(tx["input"])
            if dec is None:
                emit({**row, "status": "out_of_scope", "reason": "calldata is not the single-anchor timeless calldata batch (live or custom data)"})
                continue
            rid, anchor, term, call_data = dec
            ab = rpc(a.l2_rpc, "eth_getBlockByHash", ["0x" + anchor.hex(), False])
            tb = rpc(a.l2_rpc, "eth_getBlockByHash", ["0x" + term.hex(), True])
            if ab is None or tb is None:
                emit({**row, "status": "error", "reason": "L2 block not found by hash"})
                continue
            lo, hi = int(ab["number"], 16) + 1, int(tb["number"], 16)
            row.update(window=f"{lo}-{hi}", blocks=hi - lo + 1)
            sd = signer.get((lo, hi))
            row["signer_digest"] = sd
            if row["blocks"] > MAX_BLOCKS:
                emit({**row, "status": "out_of_scope", "reason": "more than 64 blocks"})
                continue
            fx = os.path.join(a.work, f"w{lo}-{hi}")
            os.makedirs(fx, exist_ok=True)
            txs, bad = 0, None
            for k in range(lo, hi + 1):
                full = rpc(a.l2_rpc, "eth_getBlockByNumber", [hex(k), True])
                txs += len(full["transactions"])
                for t in full["transactions"]:
                    if t["type"] == "0x45" or t["from"].lower() == SYSTEM_ADDR:
                        bad = bad or f"block {k} holds a type 0x45 or system-address tx"
                if k == hi and full["transactions"]:
                    bad = bad or "non-empty terminal block"
                if bad:
                    break
                raw = rpc(a.l2_rpc, "debug_getRawBlock", [hex(k)])
                open(f"{fx}/block-{k}.rlp.hex", "w").write(raw[2:] if raw.startswith("0x") else raw)
                open(f"{fx}/witness-{k}.json", "w").write(json.dumps(rpc(a.l2_rpc, "debug_executionWitness", [hex(k)]), separators=(",", ":")))
            row["txs"] = txs
            if bad:
                emit({**row, "status": "out_of_scope", "reason": bad})
                continue
            json.dump(cfg, open(f"{fx}/chain-config.json", "w"))
            env1 = f"{fx}/input.eez1"
            common = [a.eez_input, "--fixture", fx, "--rollup-id", str(rid), "--l1-chain-id", str(a.l1_chain_id), "--registry", registry,
                      "--l2-block-time", str(a.l2_block_time)]
            r = subprocess.run(common + ["--raw-vkey", raw_vkey, "--print-vkey", "--out", env1], capture_output=True, text=True)
            if r.returncode != 0:
                emit({**row, "status": "error", "reason": "eez_input: " + r.stderr.strip()[:200]})
                continue
            raw_digest = re.search(r"raw_digest (0x[0-9a-f]+)", r.stdout)
            vkey = re.search(r"\nvkey (0x[0-9a-f]+)", "\n" + r.stdout)
            row["input_bytes"] = os.path.getsize(env1)
            t0 = time.time()
            nat = subprocess.run([a.native, env1], capture_output=True, text=True)
            row["native_ms"] = round((time.time() - t0) * 1000)
            m = re.search(r"Public Values: 0x([0-9a-f]+)", nat.stdout)
            native_p = m.group(1) if m else ""
            data = open(env1, "rb").read()
            zin = f"{fx}/input.zin"
            open(zin, "wb").write(len(data).to_bytes(8, "little") + data + b"\0" * ((-len(data)) % 8))
            outp = f"{fx}/emu.out"
            if os.path.exists(outp):
                os.remove(outp)
            t0 = time.time()
            emu = subprocess.run([a.ziskemu, "-e", a.elf, "-i", zin, "-o", outp, "-m"], capture_output=True, text=True)
            row["emu_ms"] = round((time.time() - t0) * 1000)
            ms = re.search(r"steps=(\d+)", emu.stdout + emu.stderr)
            row["emu_steps"] = int(ms[1]) if ms else None
            emu_p = open(outp, "rb").read()[:32].hex() if os.path.exists(outp) and emu.returncode == 0 else ""
            # derived-vkey P rebuilt from the posted calldata must equal what the guest committed
            derived = gen.public_inputs(rid, bytes.fromhex(vkey[1][2:]), anchor, term, call_data).hex() if vkey else ""
            row.update(raw_digest=raw_digest[1] if raw_digest else None, native_p="0x" + native_p, emu_p="0x" + emu_p,
                       derived_from_calldata="0x" + derived)
            ok = (sd is not None and raw_digest is not None and raw_digest[1] == sd and native_p == emu_p == derived and native_p != "")
            row["status"] = "match" if ok else "mismatch"
            row["match"] = ok
            if not ok:
                row["reason"] = "no signer record" if sd is None else "digest or P differs"
            row["native_rc"], row["emu_rc"] = nat.returncode, emu.returncode
            emit(row)
    return 0


if __name__ == "__main__":
    sys.exit(main())
