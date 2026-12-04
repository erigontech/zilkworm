#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Live proving loop: leaf-proves every block at the tip, settles ranges on a local anvil."""
import argparse
import collections
import hashlib
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

SETTLE_SIG = "submitRange(bytes,bytes,bool)"
STAGES = ("witness", "leaf", "fold", "wrap", "calldata")
BACKOFF = (10, 30, 60)
BLOCK_BACKOFF = (2, 5, 10)
MAX_UNSETTLED = 2000
ANVIL_DOWN_EXIT_S = 120
EVENTS_KEEP_BYTES = 20 << 20
EVENTS_ROTATE_BYTES = 50 << 20
LOG_KEEP_FILES = 500
LOCAL_CHAIN_ID = 31337
# Mirrors rollup/driver/chain_defaults.hpp.
CHAINS = {"chiado": (10200, "http://127.0.0.1:18545", "http://127.0.0.1:18572"),
          "gnosis": (100, "http://127.0.0.1:28545", "http://127.0.0.1:28572")}


def iso(t=None):
    t = time.time() if t is None else t
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (int(t * 1000) % 1000)


def parse_iso(s):
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, TypeError):
        return None


def http_json(url, payload=None, timeout=5):
    req = urllib.request.Request(url, data=None if payload is None else json.dumps(payload).encode(),
                                 headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def rpc(url, method, params=(), timeout=5):
    j = http_json(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}, timeout)
    if "error" in j:
        raise RuntimeError("rpc %s: %s" % (method, j["error"]))
    return j["result"]


def host_port(url):
    return urlparse(url).netloc


def atomic_write(path, text):
    tmp = "%s.tmp.%d.%d" % (path, os.getpid(), threading.get_ident())
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)


class Fatal(Exception):
    pass


class Job:
    """One z6m_rollup process: a single block (kind block) or a settlement range (kind range)."""

    def __init__(self, kind, f, t, attempt, store):
        self.kind, self.f, self.t, self.attempt, self.store = kind, f, t, attempt, store
        self.name = "%d-%d" % (f, t)
        self.proc = None
        self.log = None
        self.started = time.time()
        self.stage, self.stage_since = "witness", time.time()
        self.ev_pos = 0
        self.counts = {k: 0 for k in STAGES}
        self.tmin, self.tmax = {}, {}
        self.running, self.done = set(), set()
        self.ms = {}
        self.leaf_steps = {}
        self.job_error = self.job_failed_kind = self.run_error = None
        self.durations = {}


class Loop:
    def __init__(self, a):
        self.a = a
        self.R = Path(a.run_dir)
        self.live = self.R / "live"
        self.store = str(self.R / "stores" / "tip")
        self.stores_root = str(self.R / "stores")
        self.logs = self.R / "logs"
        self.tmp = self.R / "tmp"
        for d in (self.live, self.logs, self.tmp, Path(self.store)):
            d.mkdir(parents=True, exist_ok=True)
        self.events = open(self.live / "events.jsonl", "a")
        self.stop = False
        self.job = None
        self.attempts = {}
        self.retry_at = {}
        self.blocks = {}
        self.terminal = None
        self.terminal_hash = None
        self.rv = None
        self.poster = None
        self.tip = None
        self.head_hash = None
        self.head_root = None
        self.head_seen = None
        self.tip_ts = None
        self.node_head = None
        self.erigon_ok = True
        self.node_ok = True
        self.anvil_ok = True
        self.last_error = None
        self.state = "starting"
        self.elf_sha = sha256_file(a.elf) if a.elf and os.path.isfile(a.elf) else ""
        self.leaf_ms = collections.deque(maxlen=64)
        self.job_ms = collections.deque(maxlen=64)
        self.ts_samples = collections.deque(maxlen=64)
        self.lag_samples = collections.deque(maxlen=4000)
        self.block_time = float(a.chain_block_time_s) if a.chain_block_time_s else None
        self.behind = False
        self.behind_reason = ""
        self.last_behind_warn = 0.0
        self.reorgs = 0
        self.halted = False
        self.halt_reason = ""
        self.proven_head = None
        self.outage = set()
        self.outage_warn = {}
        self.last_terminal_read = 0.0
        self.emit_lock = threading.Lock()
        self.exit_code = 0
        self.anvil_down_since = None
        self.head_history = collections.deque(maxlen=64)
        self.last_housekeeping = 0.0
        self.last_warn = {}
        self.pending = None
        self.pending_seen = None
        self.pending_at = 0.0
        self.dir_start = None

    # ---- events and status ----
    def emit(self, stage, status, rg=None, **kw):
        e = {"v": 1, "ts": iso(), "stage": stage, "status": status, "backend": self.a.backend}
        if rg is not None:
            e.update(range=rg.name, **{"from": rg.f, "to": rg.t}, attempt=rg.attempt)
        e.update(kw)
        with self.emit_lock:
            self.events.write(json.dumps(e, separators=(",", ":")) + "\n")
            self.events.flush()

    def loop_event(self, status, **kw):
        self.emit("loop", status, settledTerminal=self.terminal, nextFrom=self.next_from(), pid=os.getpid(), **kw)

    def next_from(self):
        return None if self.terminal is None else self.terminal + 1

    def avg(self, d):
        return sum(d) / len(d) if d else None

    def sources(self):
        if self.a.witness_source in ("node", "dir"):
            src = self.a.witness_source
            return {"tip": src, "hashes": src, "timestamps": "store", "witness": src, "settlement": "anvil"}
        return {"tip": "erigon", "hashes": "erigon", "timestamps": "store", "witness": "erigon", "settlement": "anvil"}

    def witness_url(self):
        if self.a.witness_source == "dir":
            return self.a.witness_dir
        return host_port(self.a.node_url if self.a.witness_source == "node" else self.a.erigon_rpc)

    def lags(self):
        if self.tip is None or self.terminal is None:
            return None, None
        ph = self.proven_head if self.proven_head is not None else self.terminal
        return max(0, self.tip - ph), max(0, self.tip - self.terminal)

    def write_status(self):
        a = self.a
        job = self.job
        in_flight = [] if job is None else [{"range": job.name, "stage": job.stage, "since": iso(job.stage_since),
                                             "attempt": job.attempt}]
        pb = self.avg(self.leaf_ms)
        pl, sl = self.lags()
        s = {"v": 1, "updatedAt": iso(), "pid": os.getpid(), "state": self.compute_state(), "backend": a.backend,
             "rangeSize": a.range_size, "depth": a.settle_depth, "settleDepth": a.settle_depth, "parallel": 1,
             "chain": a.chain, "chainId": a.chain_id, "elfSha256": self.elf_sha[:16], "witnessUrl": self.witness_url(),
             "chainTip": self.tip, "chainTipTimestamp": self.tip_ts, "nodeHead": self.node_head,
             "settledTerminal": self.terminal, "settledTerminalHash": self.terminal_hash,
             "nextFrom": self.next_from(), "inFlight": in_flight, "rangeVerifier": self.rv,
             "anvilRpc": a.anvil_rpc, "witnessSource": a.witness_source, "sources": self.sources(),
             "provenHead": self.proven_head, "provenLag": pl, "settledLag": sl, "reorgs": self.reorgs,
             "pending": None if self.pending is None else self.pending.name, "settleHalted": self.halted, "settleHaltReason": self.halt_reason,
             "perBlockMs": None if pb is None else round(pb),
             "chainBlockTimeS": None if self.block_time is None else round(self.block_time, 3),
             "behind": self.behind, "behindReason": self.behind_reason, "lastError": self.last_error}
        atomic_write(str(self.live / "status.json"), json.dumps(s))

    def compute_state(self):
        if self.state in ("error", "starting"):
            return self.state
        if self.halted:
            return "settle_halted"
        src_ok = {"node": self.node_ok, "rpc": self.erigon_ok, "dir": True}[self.a.witness_source]
        if not src_ok or not self.anvil_ok:
            return "retrying"
        if any(self.attempts.get(k, 0) and v > time.time() for k, v in list(self.retry_at.items())):
            return "retrying"
        return "proving" if self.job else "waiting_for_tip"

    # ---- tip, head and lag ----
    def head_poller(self):
        while not self.stop:
            self.poll_head()
            time.sleep(1)

    def heartbeat(self):
        last_lag = last_rotate = 0.0
        while not self.stop:
            now = time.time()
            if self.tip is not None and self.terminal is not None and now - last_lag >= 10:
                last_lag = now
                self.guarded(self.update_behind, now)
            if now - last_rotate >= 60:
                last_rotate = now
                self.guarded(self.rotate_events)
            self.guarded(self.write_status)
            time.sleep(1.5)

    def guarded(self, fn, *args):
        try:
            fn(*args)
        except Exception:  # keep the heartbeat alive
            traceback.print_exc()

    def rotate_events(self):
        path = self.live / "events.jsonl"
        with self.emit_lock:
            if path.stat().st_size <= EVENTS_ROTATE_BYTES:
                return
            with open(path, "rb") as f:
                f.seek(-EVENTS_KEEP_BYTES, 2)
                f.readline()
                tail = f.read()
            tmp = str(path) + ".rotate"
            with open(tmp, "wb") as f:
                f.write(tail)
            os.replace(tmp, path)
            old, self.events = self.events, open(path, "a")
            old.close()

    def clear_error(self, prefix):
        err = self.last_error
        if err and err.startswith(prefix):
            self.last_error = None

    def poll_head(self):
        a = self.a
        if a.witness_source == "dir":
            return self.poll_dir_head()
        ok = False
        try:
            try:
                ck = http_json(a.node_url.rstrip("/") + "/checkpoint", timeout=5)
            except Exception:
                time.sleep(0.3)
                ck = http_json(a.node_url.rstrip("/") + "/checkpoint", timeout=5)
            self.node_head = int(ck["head"])
            self.node_ok = True
            self.mark_outage("node", True)
            self.clear_error("node:")
            if a.witness_source == "node":
                self.set_head(int(ck["head"]), ck["block_hash"], ck.get("state_root"))
                ok = True
        except Exception as ex:
            self.node_head = None
            self.node_ok = False
            self.mark_outage("node", False, str(ex))
            if a.witness_source == "node":
                self.last_error = "node: %s" % ex
        if a.witness_source == "rpc":
            try:
                b = rpc(a.erigon_rpc, "eth_getBlockByNumber", ["latest", False])
                self.set_head(int(b["number"], 16), b["hash"], b["stateRoot"])
                self.tip_ts = int(b["timestamp"], 16)
                self.erigon_ok = True
                self.mark_outage("erigon", True)
                self.clear_error("erigon:")
                ok = True
            except Exception as ex:
                self.erigon_ok = False
                self.mark_outage("erigon", False, str(ex))
                self.last_error = "erigon: %s" % ex
        return ok

    def dir_block(self, n):
        try:
            with open(os.path.join(self.a.witness_dir, str(n), "block.json")) as f:
                b = json.load(f)
        except (OSError, ValueError):
            return None
        return b.get("result", b)

    def poll_dir_head(self):
        a = self.a
        if self.dir_start is None:
            self.dir_start = time.time()
        first = a.dir_from + a.settle_depth
        n = first + int((time.time() - self.dir_start) / (a.chain_block_time_s or 5.0))
        if a.dir_to:
            n = min(n, a.dir_to)
        lo = a.dir_from if self.tip is None else self.tip + 1
        for m in range(lo, n + 1):
            b = self.dir_block(m)
            try:
                if b is None or int(b["number"], 16) != m:
                    break
                h, root, ts = b["hash"], b["stateRoot"], int(b["timestamp"], 16)
            except (KeyError, ValueError, TypeError, AttributeError):
                break
            self.set_head(m, h, root)
            self.tip_ts = ts
        return self.tip is not None

    def set_head(self, n, h, root):
        h = h.lower()
        if self.tip != n or self.head_hash != h:
            self.head_seen = int(time.time())
            self.head_history.append((n, h, root))
        self.tip, self.head_hash, self.head_root = n, h, root
        if self.a.witness_source == "node":
            known = self.blocks.get(n)
            self.tip_ts = known["timestamp"] if known and known["hash"] == h else self.head_seen

    def update_behind(self, now):
        a = self.a
        pl, sl = self.lags()
        self.lag_samples.append((now, pl, sl))
        while self.lag_samples and self.lag_samples[0][0] < now - 600:
            self.lag_samples.popleft()
        reasons = []
        if pl > 6:
            reasons.append("proven lag %d blocks exceeds 6" % pl)
        bt = self.block_time or 5.0
        limit = a.settle_depth + 4 * a.range_size + math.ceil(a.settle_max_wait_s / bt)
        if not self.halted and sl > limit:
            reasons.append("settled lag %d blocks exceeds %d" % (sl, limit))
        if not reasons and self.lag_samples and now - self.lag_samples[0][0] >= 300:
            mid = now - (now - self.lag_samples[0][0]) / 2
            old = [x[1] for x in self.lag_samples if x[0] <= mid]
            new = [x[1] for x in self.lag_samples if x[0] > mid]
            if old and new and min(new) - min(old) >= 2:
                reasons.append("proven lag growing: minimum %d blocks over the older half, %d over the newer half" % (
                    min(old), min(new)))
        was = self.behind
        self.behind, self.behind_reason = bool(reasons), "; ".join(reasons)
        if self.behind and (not was or now - self.last_behind_warn > 300):
            self.last_behind_warn = now
            self.loop_event("warning", message="behind: %s. %s" % (self.behind_reason, self.recommend()))

    def recommend(self):
        pj, lm, bt = self.avg(self.job_ms), self.avg(self.leaf_ms), self.block_time
        if not (pj and bt):
            return "no timing data yet for a recommendation"
        util = pj / (bt * 1000.0)
        msg = "a block job takes %.0f ms (leaf %.0f ms) against a block every %.1f s, %.0f%% of one sequential driver; " % (
            pj, lm or 0, bt, 100 * util)
        if util > 0.8:
            return msg + "one driver cannot keep up: speed up the leaf or add parallel catch-up (not implemented)"
        return msg + "proving capacity is not the limit, check node and settlement delays"

    def measure_block_time(self):
        if self.a.chain_block_time_s or len(self.ts_samples) < 2:
            return
        (n0, t0), (n1, t1) = min(self.ts_samples), max(self.ts_samples)
        if n1 - n0 >= 8 and t1 > t0:
            self.block_time = (t1 - t0) / (n1 - n0)

    # ---- chain access ----
    def cast(self, *args, timeout=60):
        p = subprocess.run(["cast", *args], capture_output=True, text=True, timeout=timeout)
        if p.returncode != 0:
            raise RuntimeError(last_line(p.stderr) or "cast %s failed" % args[0])
        return p.stdout.strip()

    def anvil_guard(self):
        host = urlparse(self.a.anvil_rpc).hostname
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise Fatal("refusing: settlement RPC %s is not loopback" % self.a.anvil_rpc)
        cid = self.cast("chain-id", "--rpc-url", self.a.anvil_rpc, timeout=15)
        if cid != str(LOCAL_CHAIN_ID):
            raise Fatal("refusing: settlement RPC chain id is %s, only %d is allowed" % (cid, LOCAL_CHAIN_ID))

    def read_terminal(self):
        n = int(self.cast("call", self.rv, "terminalNumber()(uint64)", "--rpc-url", self.a.anvil_rpc).split()[0])
        h = self.cast("call", self.rv, "terminalHash()(bytes32)", "--rpc-url", self.a.anvil_rpc)
        self.terminal, self.terminal_hash = n, h.lower()
        self.last_terminal_read = time.time()
        return n

    def mark_outage(self, kind, ok, msg=""):
        now = time.time()
        if not ok:
            if kind not in self.outage or now - self.outage_warn.get(kind, 0) > 300:
                self.outage_warn[kind] = now
                self.outage.add(kind)
                self.loop_event("retrying", message="%s unreachable: %s" % (kind, msg))
        else:
            self.outage.discard(kind)

    def rate_warn(self, key, message, every=300):
        now = time.time()
        if now - self.last_warn.get(key, 0) > every:
            self.last_warn[key] = now
            self.loop_event("warning", message=message)

    def set_anvil(self, ok, msg=""):
        if not ok:
            self.anvil_ok = False
            self.anvil_down_since = self.anvil_down_since or time.time()
            self.last_error = "anvil: %s" % msg
            self.mark_outage("anvil", False, msg)
            return
        was_down = self.anvil_down_since is not None
        self.anvil_ok, self.anvil_down_since = True, None
        self.clear_error("anvil:")
        self.mark_outage("anvil", True)
        if was_down and not self.halted:
            try:
                code = self.cast("code", self.rv, "--rpc-url", self.a.anvil_rpc)
            except Exception:
                return
            if code in ("", "0x"):
                self.halt("anvil came back without code at %s; run reset_anchor.sh" % self.rv)

    # ---- deployment ----
    def load_keys(self):
        a = self.a
        vec = json.load(open(a.vectors)) if a.vectors and os.path.isfile(a.vectors) else {}
        k = vec.get("constants", {}).get("example_keys", {})
        self.leaf_vk = a.leaf_vk or k.get("leaf_program_vk")
        self.root_c = a.root_c or k.get("root_c_vadcop_final")
        self.recurser_vk = a.recurser_vk or k.get("recurser_vk")
        if not (self.leaf_vk and self.root_c and self.recurser_vk):
            raise Fatal("keys missing: pass --leaf-vk --root-c --recurser-vk or --vectors")

    def ensure_deployment(self):
        a = self.a
        dep = self.live / "deployment.json"
        self.anvil_guard()
        self.poster = json.loads(self.cast("rpc", "--rpc-url", a.anvil_rpc, "eth_accounts"))[0]
        if dep.exists():
            with open(dep) as f:
                d = json.load(f)
            if d.get("chainId") != LOCAL_CHAIN_ID:
                raise Fatal("deployment.json chainId is not %d" % LOCAL_CHAIN_ID)
            if d.get("chain") != a.chain or d.get("sourceChainId") != a.chain_id:
                raise Fatal("deployment.json is for chain %s (%s) but the config says %s (%s); run reset_anchor.sh" % (
                    d.get("chain"), d.get("sourceChainId"), a.chain, a.chain_id))
            self.rv = d["rangeVerifier"]
            code = self.cast("code", self.rv, "--rpc-url", a.anvil_rpc)
            if code in ("", "0x"):
                raise Fatal("deployment.json names %s but anvil has no code there; run reset_anchor.sh" % self.rv)
            return
        want = (self.tip or 0) - a.settle_depth
        seen = [h for h in self.head_history if want - 3 <= h[0] <= want and h[2]]
        if not seen:
            raise RuntimeError("waiting for the head to advance %d blocks (anchor)" % a.settle_depth)
        anchor, ahash, aroot = seen[-1]
        env = dict(os.environ, POSTER=self.poster, LEAF_VK=self.leaf_vk, LEAF_ROOTC=self.root_c,
                   RECURSER_VK=self.recurser_vk, CHAIN_ID=str(a.chain_id), ANCHOR_NUMBER=str(anchor),
                   ANCHOR_HASH=ahash, ANCHOR_STATE_ROOT=aroot,
                   FOUNDRY_BROADCAST=str(self.logs / "broadcast"), TMPDIR=str(self.tmp))
        if a.backend != "mock":
            if not a.verifier_address:
                raise Fatal("--verifier-address is required for backend %s" % a.backend)
            env["VERIFIER"] = a.verifier_address
        p = subprocess.run(["forge", "script", "script/DeployAndSubmit.s.sol:DeployAndSubmit", "--rpc-url", a.anvil_rpc,
                            "--broadcast", "--unlocked", "--sender", self.poster], cwd=a.contracts_dir, env=env,
                           capture_output=True, text=True, timeout=600)
        (self.logs / "deploy.log").write_text(p.stdout + p.stderr)
        if p.returncode != 0:
            raise RuntimeError("forge deploy failed: %s" % last_line(p.stderr or p.stdout))
        m_rv = re.search(r"^\s*RANGE_VERIFIER=(0x[0-9a-fA-F]{40})", p.stdout, re.M)
        m_v = re.search(r"^\s*VERIFIER=(0x[0-9a-fA-F]{40})", p.stdout, re.M)
        if not (m_rv and m_v):
            raise RuntimeError("deploy output has no RANGE_VERIFIER")
        self.rv = m_rv.group(1)
        if self.read_terminal() != anchor:
            raise Fatal("deployed terminalNumber %s != anchor %d" % (self.terminal, anchor))
        atomic_write(str(dep), json.dumps({
            "chainId": LOCAL_CHAIN_ID, "rpc": a.anvil_rpc, "rangeVerifier": self.rv, "mockVerifier": m_v.group(1),
            "anchor": {"number": anchor, "hash": ahash, "stateRoot": aroot},
            "deployedAt": iso(), "backend": a.backend, "chain": a.chain, "settlementChainId": LOCAL_CHAIN_ID,
            "sourceChainId": a.chain_id}))
        self.loop_event("deployed", message="range verifier %s anchored at block %d" % (self.rv, anchor))

    # ---- store helpers ----
    def chain_dir(self):
        return Path(self.store) / str(self.a.chain_id)

    def facts(self, n):
        try:
            return json.load(open(self.chain_dir() / "jobs" / "block" / str(n) / "facts.json"))
        except (OSError, ValueError):
            return {}

    def wbytes(self, f):
        return int(f.get("mfbdBytes" if self.a.witness_source == "node" else "witnessBytes") or 0)

    def safe_rmtree(self, p):
        rp, root = os.path.realpath(str(p)), os.path.realpath(self.stores_root)
        if rp.startswith(root + os.sep):
            shutil.rmtree(rp, ignore_errors=True)

    def prune_store(self):
        keep = (self.terminal or 0) - 64
        base = self.chain_dir()
        try:
            for d in (base / "jobs" / "block").iterdir():
                if d.name.isdigit() and int(d.name) < keep:
                    self.safe_rmtree(d)
            for d in (base / "ranges").iterdir():
                m = re.match(r"(\d+)-(\d+)$", d.name)
                if m and int(m.group(2)) < keep:
                    self.safe_rmtree(d)
            for sub in ("leaf", "fold", "wrap", "calldata"):
                for f in (base / self.a.backend / sub).iterdir():
                    m = re.match(r"(\d+)-(\d+)\.", f.name)
                    if m and int(m.group(2)) < keep:
                        f.unlink()
        except OSError:
            pass

    # ---- drivers ----
    def start_job(self, kind, f, t):
        a = self.a
        key = (kind, f)
        self.attempts[key] = self.attempts.get(key, 0) + 1
        job = Job(kind, f, t, self.attempts[key], self.store)
        evf = Path(self.store) / "events.jsonl"
        job.ev_pos = evf.stat().st_size if evf.exists() else 0
        cmd = ["nice", "-n", "10", a.driver, "--chain", a.chain, "--from", str(f), "--to", str(t),
               "--store", self.store, "--leaf-cmd", a.leaf_cmd, "--backend", a.backend,
               "--leaf-vk", self.leaf_vk, "--root-c", self.root_c, "--recurser-vk", self.recurser_vk,
               "--witness-source", a.witness_source, "--leaf-timeout", str(a.leaf_timeout_s)]
        if a.witness_source == "node":
            cmd += ["--node", a.node_url]
        elif a.witness_source == "dir":
            cmd += ["--witness-dir", a.witness_dir]
        else:
            cmd += ["--rpc", a.erigon_rpc, "--rpc-concurrency", str(a.rpc_concurrency)]
        if a.witness_generator:
            cmd += ["--witness-generator", a.witness_generator]
        env = dict(os.environ, TMPDIR=str(self.tmp))
        if a.elf:
            env["Z6M_ZISK_ELF"] = a.elf
            env["Z6M_ZISK_ELF_SHA256"] = a.elf_sha256.lower() if a.elf_sha256 else self.elf_full_sha()
        if a.ziskemu:
            env["ZISKEMU"] = a.ziskemu
        job.hashes = {n: (self.blocks.get(n) or {}).get("hash") for n in range(f, t + 1)} if kind == "range" else {}
        job.log = self.logs / ("%s.%s.attempt%d.log" % (kind, job.name, job.attempt))
        lf = open(job.log, "w")
        job.proc = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        lf.close()
        self.job = job
        if kind == "block":
            self.emit("block", "running", block=f, attempt=job.attempt)
        else:
            self.emit("witness", "running", job)
            job.running.add("witness")

    def elf_full_sha(self):
        if not hasattr(self, "_elf_full"):
            self._elf_full = sha256_file(self.a.elf)
        return self._elf_full

    def poll_events(self, job):
        evf = Path(job.store) / "events.jsonl"
        if not evf.exists():
            return
        with open(evf, "rb") as f:
            f.seek(job.ev_pos)
            data = f.read()
        end = data.rfind(b"\n")
        if end < 0:
            return
        job.ev_pos += end + 1
        for line in data[:end].splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            self.handle_driver_event(job, e)
        if job.kind == "range":
            self.advance(job)

    def handle_driver_event(self, job, e):
        kind, res = e.get("kind"), e.get("result")
        if e.get("event") == "warning":
            return
        if kind == "run":
            if res == "stopped":
                job.run_error = e.get("error")
            return
        if kind not in STAGES:
            return
        if res in ("done", "skipped"):
            job.counts[kind] += 1
            st, en = parse_iso(e.get("startedAt")), parse_iso(e.get("endedAt"))
            if st is not None:
                job.tmin[kind] = min(job.tmin.get(kind, st), st)
            if en is not None:
                job.tmax[kind] = max(job.tmax.get(kind, en), en)
            if res == "done":
                job.ms[kind] = job.ms.get(kind, 0) + e.get("durationMs", 0)
            if kind == "leaf" and e.get("steps") is not None:
                job.leaf_steps[e.get("block")] = e["steps"]
            if job.kind == "block":
                nxt = STAGES[min(STAGES.index(kind) + 1, len(STAGES) - 1)]
                job.stage, job.stage_since = nxt, time.time()
        elif res in ("failed", "not_provable") and job.job_failed_kind is None:
            job.job_failed_kind = kind
            job.job_error = e.get("error") or res
            if job.kind == "range":
                self.emit(kind, "failed", job, durationMs=e.get("durationMs", 0), error=job.job_error)
        elif res == "interrupted":
            job.job_failed_kind = job.job_failed_kind or kind

    def expected(self, job, kind):
        n = job.t - job.f + 1
        return {"witness": n, "leaf": n, "fold": n - 1, "wrap": 1, "calldata": 1}[kind]

    def advance(self, job):
        prev_done = True
        for k in STAGES:
            if k in job.done:
                continue
            if k not in job.running and (job.counts[k] > 0 or prev_done):
                self.emit(k, "running", job)
                job.running.add(k)
                job.stage, job.stage_since = k, time.time()
            if job.counts[k] >= self.expected(job, k):
                self.stage_done(job, k)
                job.done.add(k)
                prev_done = True
            else:
                break

    def stage_done(self, job, k):
        nums = list(range(job.f, job.t + 1))
        if k in ("witness", "leaf") and all("%sMs" % k in self.blocks.get(n, {}) for n in nums):
            d = sum(self.blocks[n]["%sMs" % k] for n in nums)
        else:
            d = int(round((job.tmax.get(k, 0) - job.tmin.get(k, 0)) * 1000)) if k in job.tmin and k in job.tmax else 0
        job.durations[k] = d
        extra = {}
        if k == "witness":
            fs = [self.blocks.get(n) or self.facts(n) for n in nums]
            extra = {"blocks": len(fs), "txs": sum(int(f.get("txs", f.get("txCount")) or 0) for f in fs),
                     "gasUsed": sum(int(f.get("gasUsed") or 0) for f in fs),
                     "witnessBytes": sum(self.wbytes(self.facts(n)) for n in nums)}
        elif k == "leaf":
            per = []
            for n in nums:
                s = (self.blocks.get(n) or {}).get("steps")
                s = s if s is not None else job.leaf_steps.get(n)
                if s is not None:
                    per.append({"block": n, "steps": int(s)})
            extra = {"blocks": len(nums), "stepsTotal": sum(p["steps"] for p in per) if per else None,
                     "stepsPerBlock": per}
        elif k == "fold":
            extra = {"folds": job.counts["fold"]}
        elif k == "wrap":
            extra = {"wrapper": self.wrapper_id(job)}
        elif k == "calldata":
            try:
                extra = {"calldataBytes": os.path.getsize(self.calldata_path(job))}
            except OSError:
                extra = {"calldataBytes": None}
        self.emit(k, "done", job, durationMs=d, **extra)

    def calldata_path(self, job):
        return str(self.chain_dir() / "ranges" / job.name / "calldata.json")

    def wrapper_id(self, job):
        try:
            return json.load(open(self.calldata_path(job))).get("wrapperId", "mock")
        except (OSError, ValueError):
            return "mock"

    def check_job(self):
        job = self.job
        self.poll_events(job)
        rc = job.proc.poll()
        if rc is None:
            limit = max(120.0, 10 * (self.avg(self.job_ms) or 1500) / 1000.0 * (job.t - job.f + 1))
            if time.time() - job.started > limit:
                self.kill_job()
                self.job = None
                return self.fail_job(job, "watchdog", error="watchdog: driver ran longer than %d s" % limit)
            return
        self.poll_events(job)
        self.job = None
        if job.kind == "block":
            return self.block_finished(job, rc)
        if rc == 0 and os.path.isfile(self.calldata_path(job)):
            for k in STAGES:
                job.counts[k] = max(job.counts[k], self.expected(job, k))
            self.advance(job)
            return self.settle_job(job)
        self.fail_job(job, rc)

    # ---- tip proving ----
    def block_finished(self, job, rc):
        n = job.f
        wall = int((time.time() - job.started) * 1000)
        f = self.facts(n) if rc == 0 else {}
        if rc != 0 or f.get("number") != n or not f.get("hash"):
            return self.fail_job(job, rc if rc != 0 else 1, error=None if rc != 0 else "no facts for block %d" % n)
        steps = job.leaf_steps.get(n)
        rec = {"hash": f["hash"].lower(), "parentHash": f.get("parentHash", "").lower(),
               "timestamp": int(f.get("timestamp") or 0), "txs": int(f.get("txCount") or 0),
               "gasUsed": int(f.get("gasUsed") or 0), "steps": steps, "startedAt": job.started,
               "provenAt": time.time(), "witnessMs": job.ms.get("witness", 0), "leafMs": job.ms.get("leaf", 0),
               "witnessBytes": self.wbytes(f)}
        self.attempts.pop(("block", n), None)
        self.retry_at.pop(("block", n), None)
        self.clear_error("block ")
        self.blocks[n] = rec
        self.job_ms.append(wall)
        if job.ms.get("leaf"):
            self.leaf_ms.append(job.ms["leaf"])
        self.ts_samples.append((n, rec["timestamp"]))
        self.measure_block_time()
        self.emit("block", "proven", block=n, hash=rec["hash"], txs=rec["txs"], gasUsed=rec["gasUsed"], steps=steps,
                  durationMs=wall, attempt=job.attempt)
        self.verify_links(n)

    def verify_links(self, n):
        b = self.blocks[n]
        p = self.blocks.get(n - 1)
        if p and b["parentHash"] and p["hash"] != b["parentHash"]:
            self.replace(n - 1, b["parentHash"])
        q = self.blocks.get(n + 1)
        if q and q["parentHash"] and q["parentHash"] != b["hash"]:
            self.replace(n + 1, None)

    def replace(self, n, new_hash):
        old = self.blocks.pop(n, None)
        if old is None:
            return
        self.reorgs += 1
        self.emit("block", "reorged", block=n, oldHash=old["hash"], hash=new_hash)
        self.safe_rmtree(self.chain_dir() / "jobs" / "block" / str(n))
        self.attempts.pop(("block", n), None)
        self.retry_at.pop(("block", n), None)

    def check_reorgs(self):
        if self.tip is not None and self.head_hash:
            b = self.blocks.get(self.tip)
            if b and b["hash"] != self.head_hash and not (self.job and self.job.kind == "block" and self.job.f == self.tip):
                self.replace(self.tip, self.head_hash)
        if self.terminal is not None and not self.halted:
            nxt = self.blocks.get(self.terminal + 1)
            if nxt and nxt["parentHash"] and self.terminal_hash and nxt["parentHash"] != self.terminal_hash:
                self.halt("block %d names parent %s but the contract terminal %d has hash %s" % (
                    self.terminal + 1, nxt["parentHash"], self.terminal, self.terminal_hash))
        h = self.terminal
        ph = h if h is not None else None
        if ph is not None:
            while ph + 1 in self.blocks:
                ph += 1
        self.proven_head = ph

    def chain_verified(self, t):
        if self.tip is None or self.tip < t:
            return False
        top = self.blocks.get(self.tip)
        if not top or top["hash"] != self.head_hash:
            return False
        return all(m in self.blocks and (m == t or self.blocks[m]["parentHash"] == self.blocks[m - 1]["hash"])
                   for m in range(t, self.tip + 1))

    def halt(self, reason):
        self.halted, self.halt_reason = True, reason
        self.loop_event("warning", message="settlement halted: %s. Tip proving continues; recover with reset_anchor.sh" % reason)

    # ---- scheduling ----
    def next_job(self, now):
        a = self.a
        if self.tip is None or self.terminal is None or self.proven_head is None:
            return
        n = self.proven_head + 1
        if len(self.blocks) >= MAX_UNSETTLED:
            self.rate_warn("backlog", "%d unsettled blocks cached; tip proving paused until settlement resumes" % len(self.blocks))
        elif n <= self.tip and self.retry_at.get(("block", n), 0) <= now:
            return self.start_job("block", n, n)
        if self.pending is not None:
            seen = (self.tip, self.head_hash, self.proven_head)
            if seen != self.pending_seen or now - self.pending_at >= 3:
                self.pending_seen, self.pending_at = seen, now
                return self.settle_job(self.pending)
            return
        if self.halted:
            return
        f = self.terminal + 1
        t = min(self.proven_head, self.tip - a.settle_depth, f + a.range_size - 1)
        if t < f:
            return
        if t < f + a.range_size - 1 and now - self.blocks[f]["provenAt"] < a.settle_max_wait_s:
            return
        if self.retry_at.get(("range", f), 0) > now:
            return
        if not self.chain_verified(t):
            return
        if any(self.blocks[m]["parentHash"] != self.blocks[m - 1]["hash"] for m in range(f + 1, t + 1)):
            return
        self.start_job("range", f, t)

    def fail_job(self, job, rc, error=None):
        err = error or job.job_error or job.run_error or last_line(read_tail(job.log)) or ("driver exit %s" % rc)
        key = (job.kind, job.f)
        att = job.attempt
        if job.kind == "block":
            wait = BLOCK_BACKOFF[min(att - 1, len(BLOCK_BACKOFF) - 1)]
            self.emit("block", "failed", block=job.f, error=err, durationMs=int((time.time() - job.started) * 1000),
                      attempt=att)
            self.last_error = "block %d: %s" % (job.f, err)
            if "null_result" in err or "outside" in err:
                self.rate_warn("window", "block %d is outside the witness window (%s); run reset_anchor.sh (runbook)" % (job.f, err))
        else:
            stage = job.job_failed_kind or ("settle" if rc == "settle" else job.stage)
            wait = BACKOFF[min(att - 1, len(BACKOFF) - 1)]
            if job.job_failed_kind is None and stage != "settle":
                self.emit(stage, "failed", job, durationMs=int((time.time() - job.stage_since) * 1000), error=err)
            self.emit("range", "failed", job, failedStage=stage, error=err)
            self.last_error = "%s %s: %s" % (job.name, stage, err)
            if "null_result" in err or "outside" in err:
                self.rate_warn("window", "range %s fell out of the witness window (%s); run reset_anchor.sh (runbook)" % (job.name, err))
        self.retry_at[key] = time.time() + wait

    # ---- settlement ----
    def drop_range(self, job, message):
        self.pending = None
        self.retry_at.pop(("range", job.f), None)
        self.loop_event("warning", message="range %s dropped before settling: %s" % (job.name, message))

    def settle_job(self, job):
        a = self.a
        self.pending = None
        try:
            self.anvil_guard()
            term = self.read_terminal()
            self.set_anvil(True)
        except Fatal as ex:
            self.anvil_ok, self.last_error = False, str(ex)
            return self.fail_job(job, "settle", error=str(ex))
        except Exception as ex:
            self.set_anvil(False, str(ex))
            return self.fail_job(job, "settle", error=str(ex))
        if term >= job.t:
            return self.finish_range(job, None, "already settled")
        if term != job.f - 1:
            return self.drop_range(job, "contract terminal %d does not match the range" % term)
        if self.halted or any(n not in self.blocks or self.blocks[n]["hash"] != job.hashes.get(n)
                              for n in range(job.f, job.t + 1)):
            return self.drop_range(job, "settlement halted or its blocks changed")
        if not self.poll_head():
            self.pending = job
            self.rate_warn("reread", "range %s waits to settle: the chain head could not be re-read" % job.name, every=60)
            return
        if not self.chain_verified(job.t):
            self.pending = job
            return
        t0 = time.time()
        job.stage, job.stage_since = "settle", t0
        self.emit("settle", "running", job)
        try:
            cd = json.load(open(self.calldata_path(job)))
            if cd["publicValues"][2 + 2 * 92: 2 + 2 * 124].lower() != self.blocks[job.t]["hash"][2:]:
                raise RuntimeError("calldata terminal hash differs from the proven block %d" % job.t)
            proof = "0x" + "".join(str(w)[2:] if str(w).startswith("0x") else str(w) for w in cd["proof"])
            out = subprocess.run(["cast", "send", self.rv, SETTLE_SIG, cd["publicValues"], proof,
                                  "true" if cd["isAggregate"] else "false", "--from", self.poster, "--unlocked",
                                  "--rpc-url", a.anvil_rpc, "--json"], capture_output=True, text=True, timeout=120)
            (self.logs / ("%s.settle.attempt%d.json" % (job.name, job.attempt))).write_text(out.stdout)
            (self.logs / ("%s.settle.attempt%d.err" % (job.name, job.attempt))).write_text(out.stderr)
            if out.returncode != 0:
                raise RuntimeError(last_line(out.stderr) or "cast send failed")
            rc = json.loads(out.stdout)
            if rc.get("status") not in ("0x1", 1, "1"):
                raise RuntimeError("settle transaction reverted: %s" % rc.get("transactionHash"))
            gas = int(str(rc["gasUsed"]), 0)
            if self.read_terminal() != job.t:
                raise RuntimeError("terminal %d after settle, expected %d" % (self.terminal, job.t))
        except Exception as ex:
            err = str(ex)
            self.emit("settle", "failed", job, durationMs=int((time.time() - t0) * 1000), error=err)
            return self.fail_job(job, "settle", error=err)
        ms = int((time.time() - t0) * 1000)
        job.durations["settle"] = ms
        self.emit("settle", "done", job, durationMs=ms, txHash=rc.get("transactionHash"), settleGas=gas,
                  settledTerminal=self.terminal, terminalHash=self.terminal_hash)
        self.finish_range(job, rc.get("transactionHash"), None, gas)

    def finish_range(self, job, tx, message, gas=0):
        if message:
            self.emit("settle", "done", job, durationMs=0, txHash=None, settleGas=0, settledTerminal=self.terminal,
                      terminalHash=self.terminal_hash, message=message)
        nums = list(range(job.f, job.t + 1))
        recs = [self.blocks.get(n) or {} for n in nums]
        steps = [r.get("steps") for r in recs]
        started = min([r["startedAt"] for r in recs if "startedAt" in r] or [job.started])
        self.emit("range", "done", job, blocks=len(nums), txs=sum(r.get("txs", 0) for r in recs),
                  gasUsed=sum(r.get("gasUsed", 0) for r in recs),
                  stepsTotal=sum(steps) if all(s is not None for s in steps) else None,
                  durations=dict(job.durations), totalMs=int((time.time() - started) * 1000), txHash=tx)
        self.last_error = None
        self.attempts.pop(("range", job.f), None)
        self.retry_at.pop(("range", job.f), None)
        for n in list(self.blocks):
            if n <= job.t:
                del self.blocks[n]
        self.prune_store()

    def kill_job(self):
        job = self.job
        if job is None or job.proc is None or job.proc.poll() is not None:
            return
        try:
            os.killpg(job.proc.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            job.proc.wait(15)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(job.proc.pid, signal.SIGKILL)
            except OSError:
                pass

    # ---- main ----
    def run(self):
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "stop", True))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "stop", True))
        self.load_keys()
        self.loop_event("started", message="chain %s (%d), settle depth %d, range %d, max wait %d s, witness source %s, backend %s" % (
            self.a.chain, self.a.chain_id, self.a.settle_depth, self.a.range_size, self.a.settle_max_wait_s,
            self.a.witness_source, self.a.backend), elfSha256=self.elf_sha)
        threading.Thread(target=self.head_poller, daemon=True).start()
        threading.Thread(target=self.heartbeat, daemon=True).start()
        deployed = False
        while not self.stop and not deployed:
            try:
                self.ensure_deployment()
                self.read_terminal()
                deployed = True
                self.anvil_ok = True
            except Fatal as ex:
                self.state, self.last_error = "error", str(ex)
                self.sleep(10)
            except Exception as ex:
                self.last_error = str(ex)
                self.anvil_ok = "anvil" not in str(ex)
                self.sleep(3)
        if self.stop:
            return self.shutdown()
        self.state = "proving"
        self.last_error = None
        self.proven_head = self.terminal
        self.loop_event("started", message="resumed at terminal %d on %s" % (self.terminal, self.rv))
        while not self.stop:
            now = time.time()
            if now - self.last_terminal_read > 15 and self.job is None:
                try:
                    self.read_terminal()
                    self.set_anvil(True)
                except Exception as ex:
                    self.set_anvil(False, str(ex))
                    self.last_terminal_read = time.time() - 10
            if self.anvil_down_since and now - self.anvil_down_since > ANVIL_DOWN_EXIT_S:
                self.loop_event("warning", message="anvil unreachable for %d s; exiting so the supervisor restarts it" % ANVIL_DOWN_EXIT_S)
                self.exit_code, self.stop = 3, True
                break
            try:
                if self.job:
                    self.check_job()
                self.check_reorgs()
                if self.job is None:
                    self.next_job(now)
                    if now - self.last_housekeeping > 60:
                        self.last_housekeeping = now
                        self.housekeeping()
            except Fatal as ex:
                self.last_error = str(ex)
                self.halt(str(ex))
            except Exception as ex:
                traceback.print_exc()
                self.last_error = "internal error %s: %s" % (type(ex).__name__, ex)
                self.rate_warn("internal", self.last_error)
            self.sleep(0.5)
        return self.shutdown()

    def housekeeping(self):
        if self.job is not None:
            return
        if self.terminal is not None:
            for n in [n for n in self.blocks if n <= self.terminal]:
                del self.blocks[n]
        self.prune_store()
        now = time.time()
        try:
            for f in (self.chain_dir() / "work").iterdir():
                if f.is_file() and now - f.stat().st_mtime > 600:
                    f.unlink()
        except OSError:
            pass
        evf = Path(self.store) / "events.jsonl"
        try:
            if evf.stat().st_size > 2 * EVENTS_KEEP_BYTES:
                with open(evf, "rb") as f:
                    f.seek(-EVENTS_KEEP_BYTES, 2)
                    f.readline()
                    tail = f.read()
                tmp = str(evf) + ".trim"
                with open(tmp, "wb") as f:
                    f.write(tail)
                os.replace(tmp, evf)
        except OSError:
            pass
        try:
            files = sorted((f for f in self.logs.iterdir() if f.is_file() and f.name != "deploy.log"),
                           key=lambda f: f.stat().st_mtime)
            for f in files[:-LOG_KEEP_FILES]:
                f.unlink()
        except OSError:
            pass

    def sleep(self, s):
        end = time.time() + s
        while not self.stop and time.time() < end:
            time.sleep(min(0.25, max(0, end - time.time())))

    def shutdown(self):
        self.kill_job()
        self.loop_event("stopped", message="signal")
        try:
            self.write_status()
        except Exception:
            pass
        return self.exit_code


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def last_line(s):
    lines = [l.strip() for l in (s or "").splitlines() if l.strip()]
    errs = [l for l in lines if re.search(r"error|fail|revert|stops the range", l, re.I)]
    return (errs or lines or [""])[-1]


def read_tail(p, n=4096):
    try:
        with open(p, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - n))
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def parse_args(argv):
    repo = Path(__file__).resolve().parents[2]
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", help="JSON file; keys are flag names with underscores; flags override it")
    p.add_argument("--run-dir")
    p.add_argument("--chain", help="source chain: %s" % " or ".join(CHAINS))
    p.add_argument("--chain-id", type=int, help="source chain id; must match --chain")
    p.add_argument("--driver", default=str(repo / "build_rollup/rollup/driver/z6m_rollup"))
    p.add_argument("--leaf-cmd", default=str(repo / "rollup/leaf/z6m_zisk_leaf.sh"))
    p.add_argument("--elf", default=str(repo / "prover/guest_zisk/build-rollup/z6m_guest.elf"))
    p.add_argument("--elf-sha256", default="", help="refuse to start unless the ELF has this sha256")
    p.add_argument("--ziskemu", default="ziskemu")
    p.add_argument("--erigon-rpc", help="default per chain (CHAINS)")
    p.add_argument("--node-url", help="default per chain (CHAINS)")
    p.add_argument("--witness-source", choices=("rpc", "node", "dir"), default="node")
    p.add_argument("--witness-dir", default="", help="dir source: <dir>/<n>/block.json and witness files")
    p.add_argument("--dir-from", type=int, default=0, help="dir source: anchor block, replay starts after it")
    p.add_argument("--dir-to", type=int, default=0, help="dir source: last block to replay")
    p.add_argument("--anvil-rpc", default="http://127.0.0.1:18595")
    p.add_argument("--range-size", type=int, default=4)
    p.add_argument("--settle-depth", type=int, default=2)
    p.add_argument("--settle-max-wait-s", type=int, default=60)
    p.add_argument("--parallel", type=int, default=1, help="one driver per store; only 1 is supported")
    p.add_argument("--backend", choices=("mock", "zisk"), default="mock")
    p.add_argument("--contracts-dir", default=str(repo / "contracts"))
    p.add_argument("--vectors", default=str(repo / "rollup/vectors/public_values_v1.json"))
    p.add_argument("--witness-generator", default="")
    p.add_argument("--leaf-vk")
    p.add_argument("--root-c")
    p.add_argument("--recurser-vk")
    p.add_argument("--verifier-address", default="")
    p.add_argument("--rpc-concurrency", type=int, default=2)
    p.add_argument("--leaf-timeout-s", type=int, default=100)
    p.add_argument("--chain-block-time-s", type=float, default=0.0, help="override the measured chain block time")
    pre, _ = p.parse_known_args(argv)
    if pre.config:
        with open(pre.config) as f:
            cfg = json.load(f)
        known = {a.dest for a in p._actions}
        bad = [k for k in cfg if k.replace("-", "_") not in known]
        if bad:
            p.error("unknown config keys: %s" % ", ".join(bad))
        p.set_defaults(**{k.replace("-", "_"): v for k, v in cfg.items()})
    a = p.parse_args(argv)
    for req in ("run_dir", "chain", "chain_id"):
        if getattr(a, req) in (None, ""):
            p.error("--%s is required (flag or --config)" % req.replace("_", "-"))
    if a.parallel != 1:
        p.error("--parallel: the tip loop runs one driver on one store")
    if a.chain not in CHAINS:
        p.error("--chain must be %s, got %r" % (" or ".join(CHAINS), a.chain))
    cid, rpc_url, node_url = CHAINS[a.chain]
    if a.chain_id != cid:
        p.error("--chain-id %d does not match --chain %s (%d)" % (a.chain_id, a.chain, cid))
    a.erigon_rpc = a.erigon_rpc or rpc_url
    a.node_url = a.node_url or node_url
    if a.witness_source == "dir" and not (a.witness_dir and a.dir_from > 0):
        p.error("--witness-source dir needs --witness-dir and --dir-from")
    if not a.elf_sha256 and a.witness_source != "dir":
        p.error("--elf-sha256 is required (pin the rollup ELF); only the dir source may omit it")
    if a.elf_sha256:
        if not os.path.isfile(a.elf):
            p.error("--elf %s not found (sha256 pinned)" % a.elf)
        got = sha256_file(a.elf)
        if got != a.elf_sha256.lower():
            p.error("--elf sha256 %s differs from the pinned --elf-sha256 %s" % (got, a.elf_sha256))
    return a


def main():
    a = parse_args(sys.argv[1:])
    return Loop(a).run()


if __name__ == "__main__":
    sys.exit(main())
