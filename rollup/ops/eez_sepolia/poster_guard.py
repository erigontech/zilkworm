#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""JSON-RPC forwarder in front of the L1 RPC for the composer's poster. eth_sendRawTransaction and eth_sendBundle
are checked before they are relayed (bundles are relayed as ordered raw transactions); everything else passes through.
Checks: chain id, sender, fee cap, cost per tx, balance floor, pause file. Skips and stops go to the events file.
usage: poster_guard.py --listen-port N --upstream-file F --poster ADDRESS --events FILE [options]"""
import argparse
import hashlib
import json
import logging.handlers
import os
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ethlite  # noqa: E402

ALLOWED_CHAINS = (11155111, 7331, 31337)
GWEI, ETH = 10 ** 9, 10 ** 18
DEFAULTS = {"max_fee_wei": GWEI // 20, "max_tx_cost_wei": ETH // 20, "min_balance_wei": 5 * ETH // 1000}
BLOB_GAS = 131072
SEPOLIA_GENESIS = 1655733600
BACKOFF = (1, 2, 4, 8)
HANDLED = ("eth_sendRawTransaction", "eth_sendBundle")
SEND_LIKE = re.compile(r"send|submit|bundle|private|mev|sign|broadcast|builder|relay", re.I)
HEXTX = re.compile(r"^(0x)?([0-9a-fA-F]{2})+$")


class Refuse(Exception):
    def __init__(self, kind, reason, **extra):
        super().__init__(reason)
        self.kind, self.reason, self.extra = kind, reason, extra


def _int(b):
    return int.from_bytes(b, "big")


def _to(b):
    return "0x" + b.hex() if len(b) == 20 else None


def decode_tx(raw):
    """Fields of a signed tx (legacy, types 1 to 4, blob wrapper)."""
    if not raw:
        raise ValueError("empty tx")
    t = raw[0]
    if t >= 0xC0:
        f = ethlite.rlp_decode(raw)
        if len(f) != 9:
            raise ValueError("bad legacy tx")
        v = _int(f[6])
        chain = (v - 35) // 2 if v >= 35 else None
        pre = f[:6] + ([chain, 0, 0] if chain is not None else [])
        digest = ethlite.keccak256(ethlite.rlp_encode(pre))
        rec = (v - 35) % 2 if v >= 35 else v - 27
        return dict(chain_id=chain, max_fee=_int(f[1]), gas=_int(f[2]), value=_int(f[4]), blobs=0, max_blob_fee=0,
                    to=_to(f[3]), sender=ethlite.ecrecover(digest, _int(f[7]), _int(f[8]), rec))
    if t not in (1, 2, 3, 4):
        raise ValueError("unsupported tx type")
    f = ethlite.rlp_decode(raw[1:])
    body = f[0] if f and isinstance(f[0], list) else f
    if not isinstance(body, list) or len(body) < 11:
        raise ValueError("bad tx body")
    digest = ethlite.keccak256(bytes([t]) + ethlite.rlp_encode(body[:-3]))
    sender = ethlite.ecrecover(digest, _int(body[-2]), _int(body[-1]), _int(body[-3]))
    if t == 1:
        fee, gas, value, blobs, bfee, to = _int(body[2]), _int(body[3]), _int(body[5]), 0, 0, _to(body[4])
    else:
        fee, gas, value, blobs, bfee, to = _int(body[3]), _int(body[4]), _int(body[6]), 0, 0, _to(body[5])
        if t == 3:
            bfee, blobs = _int(body[9]), len(body[10])
    return dict(chain_id=_int(body[0]), max_fee=fee, gas=gas, value=value, blobs=blobs, max_blob_fee=bfee, to=to, sender=sender)


class Guard:
    def __init__(self, upstream, poster, chain_id, events, max_fee_wei, max_tx_cost_wei, min_balance_wei,
                 pause_file="", backoff=BACKOFF, clock=time.time, stop_file="", allow_to=(), blob_dir="", blob_keep=300,
                 genesis_time=SEPOLIA_GENESIS, seconds_per_slot=12):
        if chain_id not in ALLOWED_CHAINS:
            raise ValueError("chain id %d not allowed" % chain_id)
        self.upstream, self.poster, self.chain_id = upstream, poster.lower(), chain_id
        self.max_fee, self.max_cost, self.floor = max_fee_wei, max_tx_cost_wei, min_balance_wei
        self.pause_file, self.backoff, self.clock = pause_file, backoff, clock
        self.stop_file = stop_file
        self.blob_dir, self.blob_keep = blob_dir, blob_keep
        self.genesis, self.slot_s = genesis_time, seconds_per_slot
        self.allow_to = {a.lower() for a in allow_to}
        self.stopped = bool(stop_file and os.path.exists(stop_file))
        self.send_lock = threading.RLock()
        self.log = logging.getLogger("guard-events-%d" % id(self))
        self.log.setLevel(logging.INFO)
        self.log.propagate = False
        h = logging.handlers.RotatingFileHandler(events, maxBytes=2_000_000, backupCount=5)
        h.setFormatter(logging.Formatter("%(message)s"))
        self.log.addHandler(h)

    def event(self, kind, **kw):
        t = self.clock()
        rec = {"t": int(t), "slot": int((t - self.genesis) // self.slot_s), "event": kind}
        rec.update(kw)
        self.log.info(json.dumps(rec, sort_keys=True))

    def rpc(self, method, params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        last = None
        for wait in (0,) + tuple(self.backoff):
            time.sleep(wait)
            try:
                req = urllib.request.Request(self.upstream(), body, {"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=20) as r:
                    return json.load(r)
            except urllib.error.HTTPError as ex:
                last = "HTTP %d" % ex.code
                if ex.code < 500 and ex.code != 429:
                    break
            except (urllib.error.URLError, OSError, ValueError) as ex:
                last = str(ex)
        return {"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "upstream: %s" % last}}

    def result(self, method, params):
        r = self.rpc(method, params)
        if "error" in r:
            raise RuntimeError(r["error"].get("message"))
        return r["result"]

    def check_chain(self):
        cid = int(self.result("eth_chainId", []), 16)
        if cid != self.chain_id:
            raise ValueError("upstream chain id %d, expected %d" % (cid, self.chain_id))

    def check_txs(self, raws):
        """Raises Refuse for the first violated limit; records skip or stop events."""
        if self.pause_file and os.path.exists(self.pause_file):
            raise Refuse("skip", "paused")
        try:
            bal = int(self.result("eth_getBalance", [self.poster, "latest"]), 16)
            base = int(self.result("eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)
        except (RuntimeError, KeyError, TypeError, ValueError) as ex:
            raise Refuse("skip", "upstream unavailable: %s" % ex)
        txs = []
        for raw in raws:
            try:
                txs.append(decode_tx(bytes.fromhex(raw[2:] if raw.startswith("0x") else raw)))
            except (ValueError, IndexError, TypeError) as ex:
                raise Refuse("refuse", "undecodable tx: %s" % ex)
        total = sum(self.cost(t) for t in txs)
        if bal - total < self.floor:
            if not self.stopped:
                self.event("stop", reason="balance after the tx would be below the floor", balanceWei=bal, costWei=total,
                           floorWei=self.floor)
                self.set_stop(True)
            self.stopped = True
            raise Refuse("stop", "balance %d wei minus cost %d wei is below the floor %d wei" % (bal, total, self.floor))
        if self.stopped:
            self.stopped = False
            self.set_stop(False)
            self.event("resume", balanceWei=bal)
        if base > self.max_fee:
            raise Refuse("skip", "base fee %d wei above the cap %d wei" % (base, self.max_fee), baseFeeWei=base)
        for tx in txs:
            if tx["chain_id"] is None:
                raise Refuse("refuse", "tx has no EIP-155 chain id")
            if tx["chain_id"] != self.chain_id:
                raise Refuse("refuse", "tx chain id %s is not %d" % (tx["chain_id"], self.chain_id))
            if tx["sender"] != self.poster:
                raise Refuse("refuse", "tx sender %s is not the poster" % tx["sender"])
            if self.allow_to and tx["to"] is not None and tx["to"] not in self.allow_to:
                raise Refuse("refuse", "tx target %s is not allowed" % tx["to"])
            cost = self.cost(tx)
            if tx["max_fee"] > self.max_fee:
                raise Refuse("skip", "max fee %d wei above the cap %d wei" % (tx["max_fee"], self.max_fee),
                             maxFeeWei=tx["max_fee"])
            if cost > self.max_cost:
                raise Refuse("skip", "tx cost %d wei above %d wei" % (cost, self.max_cost), costWei=cost)

    def store_blobs(self, raw):
        """Writes the blobs of a network-form type 3 tx as <versioned hash>.hex; returns the hashes."""
        if not self.blob_dir or not raw or raw[0] != 3:
            return []
        f = ethlite.rlp_decode(raw[1:])
        if not f or not isinstance(f[0], list) or len(f) not in (4, 5):
            return []
        blobs, commits = f[-3], f[-2]
        if len(blobs) != len(commits):
            raise ValueError("blob and commitment counts differ")
        os.makedirs(self.blob_dir, exist_ok=True)
        out = []
        for blob, c in zip(blobs, commits):
            vh = "0x01" + hashlib.sha256(c).hexdigest()[2:]
            fd, tmp = tempfile.mkstemp(dir=self.blob_dir, suffix=".tmp")
            with os.fdopen(fd, "w") as fh:
                fh.write(blob.hex())
            os.replace(tmp, os.path.join(self.blob_dir, vh + ".hex"))
            out.append(vh)
        files = sorted((e for e in os.scandir(self.blob_dir) if e.name.endswith(".hex")), key=lambda e: e.stat().st_mtime_ns)
        for e in files[:max(0, len(files) - self.blob_keep)]:
            os.unlink(e.path)
        return out

    def blob(self, vh):
        if not re.fullmatch(r"0x01[0-9a-f]{62}", vh) or not self.blob_dir:
            return None
        try:
            return "0x" + Path(self.blob_dir, vh + ".hex").read_text()
        except OSError:
            return None

    def finalized_slot(self):
        try:
            ts = int(self.result("eth_getBlockByNumber", ["finalized", False])["timestamp"], 16)
        except (RuntimeError, KeyError, TypeError, ValueError):
            return None
        return (ts - self.genesis) // self.slot_s

    def beacon_get(self, path, query):
        """(status, json body) for the beacon subset the composer reads."""
        path = path.strip("/")
        ok = lambda d: (200, {"data": d})
        if path == "eth/v1/beacon/genesis":
            return ok({"genesis_time": str(self.genesis)})
        if path == "eth/v1/config/spec":
            return ok({"SECONDS_PER_SLOT": str(self.slot_s)})
        if path.startswith("eth/v1/beacon/blobs/") and path[20:].isdigit():
            hs = [h for v in query.get("versioned_hashes", []) for h in v.split(",") if h]
            held = [b for b in map(self.blob, hs) if b]
            return ok(held) if held else (404, {"message": "not found"})
        if path == "eth/v1/beacon/headers/finalized":
            s = self.finalized_slot()
            if s is None:
                return 503, {"message": "upstream unavailable"}
            return ok({"header": {"message": {"slot": str(s)}}})
        return 404, {"message": "not found"}

    def watch_once(self):
        """Balance floor to the stop marker, so the prover stops before another proof is made."""
        try:
            bal = int(self.result("eth_getBalance", [self.poster, "latest"]), 16)
        except (RuntimeError, ValueError, TypeError):
            return
        with self.send_lock:
            if bal < self.floor and not self.stopped:
                self.event("stop", reason="balance below floor", balanceWei=bal, floorWei=self.floor)
                self.stopped = True
                self.set_stop(True)
            elif bal >= self.floor and self.stopped:
                self.stopped = False
                self.set_stop(False)
                self.event("resume", balanceWei=bal)

    @staticmethod
    def cost(tx):
        return tx["gas"] * tx["max_fee"] + tx["blobs"] * BLOB_GAS * tx["max_blob_fee"] + tx["value"]

    def set_stop(self, on):
        if not self.stop_file:
            return
        if on:
            Path(self.stop_file).touch()
        else:
            try:
                os.unlink(self.stop_file)
            except FileNotFoundError:
                pass

    def handle(self, req):
        m, params = req.get("method"), req.get("params") or []
        rid = req.get("id")

        def err(code, msg):
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": "poster_guard: %s" % msg}}

        if not isinstance(m, str) or not isinstance(params, list):
            return err(-32600, "invalid request")
        if m not in HANDLED:
            if SEND_LIKE.search(m):
                self.event("refuse", reason="method not allowed", method=m[:64])
                return err(-32601, "method %s is not allowed" % m[:64])
            return self.rpc(m, params) | {"id": rid}
        if m == "eth_sendRawTransaction":
            if len(params) != 1 or not isinstance(params[0], str) or not HEXTX.match(params[0]):
                return err(-32602, "malformed eth_sendRawTransaction params")
            raws = [params[0]]
        else:
            b = params[0] if len(params) == 1 and isinstance(params[0], dict) else None
            txs = b.get("txs") if b else None
            if (not isinstance(txs, list) or not 0 < len(txs) <= 8 or
                    not all(isinstance(x, str) and HEXTX.match(x) for x in txs)):
                return err(-32602, "malformed eth_sendBundle params")
            raws = list(txs)
        with self.send_lock:
            try:
                self.check_txs(raws)
            except Refuse as ex:
                if ex.kind != "stop":
                    self.event(ex.kind, reason=ex.reason, method=m, **ex.extra)
                return err(-32000, ex.reason)
            try:
                for raw in raws:
                    self.store_blobs(bytes.fromhex(raw[2:] if raw.startswith("0x") else raw))
            except (ValueError, IndexError, TypeError, OSError) as ex:
                self.event("error", reason="blob store: %s" % str(ex)[:200], method=m)
                return err(-32000, "blob store failed")
            sent = []
            for raw in raws:
                r = self.rpc("eth_sendRawTransaction", [raw])
                if "error" in r:
                    if "already known" not in str(r["error"].get("message", "")).lower():
                        self.event("error", reason=str(r["error"].get("message"))[:200], method=m)
                        return {"jsonrpc": "2.0", "id": rid, "error": r["error"]}
                    r = {"result": "0x" + ethlite.keccak256(bytes.fromhex(raw[2:] if raw.startswith("0x") else raw)).hex()}
                sent.append(r.get("result"))
        self.event("sent", method=m, n=len(raws), hashes=sent)
        if m == "eth_sendRawTransaction":
            return {"jsonrpc": "2.0", "id": rid, "result": sent[0]}
        return {"jsonrpc": "2.0", "id": rid, "result": {"bundleHash": "0x" + hashlib.sha256("".join(raws).encode()).hexdigest()}}


def make_server(guard, ip, port):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            u = urlsplit(self.path)
            code, out = guard.beacon_get(u.path, parse_qs(u.query))
            b = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            try:
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                bad = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
                if isinstance(req, dict):
                    out = guard.handle(req)
                elif isinstance(req, list) and 0 < len(req) <= 100:
                    out = [guard.handle(r) if isinstance(r, dict) else bad for r in req]
                else:
                    out = bad
            except ValueError:
                out = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
            b = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
    return ThreadingHTTPServer((ip, port), H)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--listen-ip", default="127.0.0.1")
    p.add_argument("--listen-port", type=int, required=True)
    p.add_argument("--upstream-file", required=True, help="file holding the real RPC URL, re-read per request")
    p.add_argument("--poster", required=True, help="EEZ key address")
    p.add_argument("--chain-id", type=int, default=11155111)
    p.add_argument("--events", required=True)
    p.add_argument("--pause-file", default="")
    p.add_argument("--max-fee-wei", type=int, default=DEFAULTS["max_fee_wei"])
    p.add_argument("--max-tx-cost-wei", type=int, default=DEFAULTS["max_tx_cost_wei"])
    p.add_argument("--stop-file", default="", help="created when the balance floor stops posting, removed on resume")
    p.add_argument("--allow-to", action="append", default=[], help="only these targets (and contract creation) may be sent to")
    p.add_argument("--blob-dir", default="", help="keep blobs of relayed blob txs here and serve them as beacon sidecars")
    p.add_argument("--blob-keep", type=int, default=300)
    p.add_argument("--beacon-genesis-time", type=int, default=SEPOLIA_GENESIS)
    p.add_argument("--seconds-per-slot", type=int, default=12)
    p.add_argument("--min-balance-wei", type=int, default=DEFAULTS["min_balance_wei"])
    a = p.parse_args(argv)
    # Limits may be tightened by flags, never loosened past the defaults.
    a.max_fee_wei = min(a.max_fee_wei, DEFAULTS["max_fee_wei"])
    a.max_tx_cost_wei = min(a.max_tx_cost_wei, DEFAULTS["max_tx_cost_wei"])
    a.min_balance_wei = max(a.min_balance_wei, DEFAULTS["min_balance_wei"])
    g = Guard(lambda: open(a.upstream_file).read().strip(), a.poster, a.chain_id, a.events, a.max_fee_wei,
              a.max_tx_cost_wei, a.min_balance_wei, a.pause_file, stop_file=a.stop_file, allow_to=a.allow_to,
              blob_dir=a.blob_dir, blob_keep=a.blob_keep, genesis_time=a.beacon_genesis_time, seconds_per_slot=a.seconds_per_slot)
    g.check_chain()

    def watch():
        while True:
            g.watch_once()
            time.sleep(30)
    threading.Thread(target=watch, daemon=True).start()
    make_server(g, a.listen_ip, a.listen_port).serve_forever()


if __name__ == "__main__":
    main()
