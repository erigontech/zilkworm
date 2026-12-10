#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""fund.py: exactly one value transfer on Sepolia from the pinned posting wallet, signed by cast on a pty through
settle_signer's key handling (key read by path, never argv or env). A marker file in --work-dir makes a second
run refuse; --after-revert moves aside a marker whose transfer reverted with no value moved. --top-up is one further
transfer of at most 1 ETH, after the first, with its own marker, inside the owner's 5 ETH allowance. Gas comes from
eth_estimateGas: a transfer that creates an account costs about 207k gas on Sepolia. Prints only the tx hash."""
import json
import argparse
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "live"))
import settle_signer as ss  # noqa: E402

CHAIN_ID = 11155111
ETH = 10 ** 18
MAX_VALUE_WEI = 2 * ETH // 10
DEFAULT_VALUE_WEI = MAX_VALUE_WEI
MARKER = "fund_done.json"
TOPUP_MARKER = "topup_done.json"
MAX_TOPUP_WEI = ETH
ALLOWANCE_WEI = 5 * ETH
MAX_GAS = 300000
MAX_FEE_WEI = 5 * 10 ** 9
MIN_LEFT_WEI = 2 * ETH


def parse(argv):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--to", required=True)
    p.add_argument("--value-wei", type=ss.wei, default=DEFAULT_VALUE_WEI, help="at most 0.2 ETH")
    p.add_argument("--key-file", required=True)
    p.add_argument("--work-dir", required=True)
    p.add_argument("--chain", default="sepolia")
    p.add_argument("--rpc", default="")
    p.add_argument("--min-left-wei", type=ss.wei, default=MIN_LEFT_WEI, help="wallet balance that must remain")
    p.add_argument("--receipt-timeout-s", type=float, default=240)
    p.add_argument("--after-revert", action="store_true", help="retry once the recorded transfer reverted")
    p.add_argument("--top-up", action="store_true", help="the one top-up after the first transfer, at most 1 ETH")
    return p.parse_args(argv)


def sign_transfer(key, rpc_url, nonce, prio, max_fee, to, value, sender, gas):
    args = ["mktx", "--interactive", "--rpc-url", rpc_url, "--chain", str(CHAIN_ID), "--nonce", str(nonce),
            "--gas-limit", str(gas), "--gas-price", str(max_fee), "--priority-gas-price", str(prio),
            "--value", str(value), to]
    text = ss.cast_with_key(args, key)
    raw = [w for w in text.split() if w.startswith("0x02")]
    if not raw:
        raise ss.Stop("refused", "cast mktx printed no signed transaction")
    d = ss.decode_tx(raw[-1])
    got = (int(d["chainId"], 16), int(d["nonce"], 16), int(d["gas"], 16), int(d["value"], 16),
           (d.get("to") or "").lower(), str(d.get("signer")).lower(), d.get("input", "0x") in ("0x", ""))
    if got != (CHAIN_ID, nonce, gas, value, to, sender, True):
        raise ss.Stop("refused", "cast signed a transaction that differs from the request")
    return raw[-1], d["hash"].lower()


def move_reverted(a, rpc, marker, to):
    try:
        rec = json.load(open(marker))
    except (OSError, ValueError):
        raise ss.Stop("refused", "--after-revert needs a readable marker")
    r = rpc("eth_getTransactionReceipt", rec["txHash"])
    if not r or int(r["status"], 16) != 0 or rec["to"] != to:
        raise ss.Stop("refused", "the recorded transfer did not revert")
    if int(rpc("eth_getBalance", to, "latest"), 16) >= a.value_wei:
        raise ss.Stop("refused", "recipient already holds the value")
    dest = os.path.join(a.work_dir, "fund_reverted_%d.json" % rec["nonce"])
    if os.path.exists(dest):
        raise ss.Stop("refused", "%s exists" % dest)
    os.rename(marker, dest)


def run(a, rpc=None, signer=sign_transfer, read_key=ss.read_key, key_address=ss.key_address, sleep=time.sleep):
    to = a.to.lower()
    if not ss.ADDRESS.match(to):
        raise ss.Stop("refused", "--to is not an address")
    cap = MAX_TOPUP_WEI if a.top_up else MAX_VALUE_WEI
    if not 0 < a.value_wei <= cap:
        raise ss.Stop("cost_cap", "value %d wei is outside (0, %d]" % (a.value_wei, cap))
    marker = os.path.join(a.work_dir, TOPUP_MARKER if a.top_up else MARKER)
    if a.top_up:
        if a.after_revert:
            raise ss.Stop("refused", "--top-up does not retry")
        try:
            first = json.load(open(os.path.join(a.work_dir, MARKER)))
        except (OSError, ValueError):
            raise ss.Stop("refused", "--top-up needs the first transfer's marker")
        if first["to"] != to:
            raise ss.Stop("refused", "--top-up goes to the first transfer's recipient only")
        if first["valueWei"] + a.value_wei > ALLOWANCE_WEI:
            raise ss.Stop("cost_cap", "funding would exceed the %d wei allowance" % ALLOWANCE_WEI)
    if os.path.exists(marker) and not a.after_revert:
        raise ss.Stop("refused", "marker %s exists: the one transfer was already attempted" % marker)
    chain = ss.load_chain(a.chain)
    if chain["chainId"] != CHAIN_ID:
        raise ss.Stop("chain_id", "refusing: chain %s is not %d" % (a.chain, CHAIN_ID))
    url = a.rpc or chain["rpc"]
    ss.check_rpc_host(chain, url)
    rpc = rpc or ss.Rpc(url)
    ss.check_chain(rpc, CHAIN_ID)
    sender = chain["wallet"]
    if to == sender:
        raise ss.Stop("refused", "recipient is the sending wallet")
    latest = int(rpc("eth_getTransactionCount", sender, "latest"), 16)
    if int(rpc("eth_getTransactionCount", sender, "pending"), 16) != latest:
        raise ss.Stop("pending_other", "wallet has a pending tx")
    base = int(rpc("eth_getBlockByNumber", "latest", False)["baseFeePerGas"], 16)
    prio = min(10 ** 9, max(0, MAX_FEE_WEI - base))
    max_fee = min(2 * base + prio, MAX_FEE_WEI)
    if base + prio > MAX_FEE_WEI:
        raise ss.Stop("fee_cap", "base fee %d wei above the cap" % base)
    gas = int(rpc("eth_estimateGas", {"from": sender, "to": to, "value": hex(a.value_wei)}), 16) * 6 // 5
    if gas > MAX_GAS:
        raise ss.Stop("cost_cap", "transfer estimate %d gas above %d" % (gas, MAX_GAS))
    bal = int(rpc("eth_getBalance", sender, "latest"), 16)
    if bal - a.value_wei - gas * max_fee < a.min_left_wei:
        raise ss.Stop("low_balance", "balance %d wei would drop below %d wei after the transfer" % (bal, a.min_left_wei))
    key = read_key(a.key_file)
    if key_address(key) != sender:
        raise ss.Stop("refused", "key file address is not the pinned wallet")
    os.makedirs(a.work_dir, exist_ok=True)
    if a.after_revert and os.path.exists(marker):
        move_reverted(a, rpc, marker, to)
    try:
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ss.Stop("refused", "marker %s exists" % marker)
    ss.check_chain(rpc, CHAIN_ID)
    raw, h = signer(key, url, latest, prio, max_fee, to, a.value_wei, sender, gas)
    os.write(fd, ('{"to":"%s","valueWei":%d,"txHash":"%s","nonce":%d}\n' % (to, a.value_wei, h, latest)).encode())
    os.close(fd)
    ss.broadcast(rpc, ss.ethtx.hexb(raw), [h])
    deadline = time.time() + a.receipt_timeout_s
    while time.time() < deadline:
        r = rpc("eth_getTransactionReceipt", h)
        if r:
            if int(r["status"], 16) != 1:
                raise ss.Stop("reverted", "transfer reverted", txHash=h)
            return h
        sleep(3)
    raise ss.Stop("stuck", "transfer not mined yet", txHash=h)


def main(argv=None):
    a = parse(sys.argv[1:] if argv is None else argv)
    try:
        ss.no_dumps()
        print(run(a))
        return 0
    except ss.Stop as ex:
        h = ex.extra.get("txHash")
        if h:
            print(h)
        print("fund: %s: %s" % (ex.error, ex.message), file=sys.stderr)
        return ss.EXIT.get(ex.error, 1)
    except (OSError, ValueError, ss.RpcError) as ex:
        print("fund: %s" % ex, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
