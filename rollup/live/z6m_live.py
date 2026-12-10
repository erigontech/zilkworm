#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Live proving loop: proves every block at the tip, settles ranges on a local anvil."""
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
import ipaddress
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

SETTLE_SIG = "submitRange(bytes,bytes,bool)"
STAGES = ("witness", "block", "fold", "wrap", "calldata")
BACKOFF = (10, 30, 60)
BLOCK_BACKOFF = (2, 5, 10)
MAX_UNSETTLED = 2000
ANVIL_DOWN_EXIT_S = 120
EVENTS_KEEP_BYTES = 20 << 20
EVENTS_ROTATE_BYTES = 50 << 20
FAILURE_EVENTS_MAX_BYTES = 8 << 20
FAILURE_INDEX_TAIL_BYTES = 8 << 20
INDEX_BLOCK = re.compile(rb'\s*\{\s*"block"\s*:\s*(\d+)')
LOG_KEEP_FILES = 500
BROADCAST_KEEP_FILES = 20
WORK_KEEP_S = 86400
LOCAL_CHAIN_ID = 31337
# block, fold, wrap s; 0 keeps the job-time watchdog.
TIMEOUTS = {"mock": (100, 0, 0), "zisk": (1800, 1800, 3600)}
WITNESS_MARGIN_S = 300
ZISK_PATH_FLAGS = ("zisk_cli", "zisk_dev_cli", "zisk_host", "guest_elf", "aggregation_toml", "proving_key",
                   "proving_key_snark", "keys_json")
ZISK_TOOL_FLAGS = ("zisk_cli", "zisk_dev_cli", "zisk_host", "aggregation_toml")
FORWARD = ("tool", "hardwareId", "remoteJob", "prover")
FORWARD_INT = ("gpu",)
FORWARD_BOOL = ("localInspect", "real", "resident")
# remote prover: transport retries and result downloads per job
REMOTE_MARGIN_S = 300
BYTES32 = re.compile(r"^0x[0-9a-fA-F]{64}$")
# Mirrors rollup/driver/chain_defaults.hpp.
CHAINS = {"chiado": (10200, "http://127.0.0.1:18572"),
          "gnosis": (100, "http://127.0.0.1:28572")}
# Node witness dumps: <dir>/<n>.mfbd plus index.jsonl; read only.
DUMP_DIRS = {"gnosis": os.path.expanduser("~/nodes/gnosis/witness_dump")}
sys.path.insert(0, str(Path(__file__).resolve().parent))
import airbender_leg  # noqa: E402
import deployments  # noqa: E402
import ethtx  # noqa: E402
import settle_poster  # noqa: E402
import settle_public  # noqa: E402
import settle_signer  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "beacon"))
from beacon_blocks import Beacon  # noqa: E402

LOW_BALANCE_EXIT = 5
TWO_LEGS = "zisk,airbender"
MULTI_SIG = "constructor(uint64,(address,bytes32,bytes32,bytes32)[],uint256,address,uint64,bytes32,bytes32)"
BREAKER_REVERTS, BREAKER_BUMPS = 2, 3
ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
RESUME_TRIES = 5
REORG = re.compile(r"reorg_detected: block (\d+)(?: was replaced \((\S+) -> (\S+)\)| is now (0x[0-9a-fA-F]{64}))")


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


def host_port(url):
    return urlparse(url).netloc


def atomic_write(path, text):
    tmp = "%s.tmp.%d.%d" % (path, os.getpid(), threading.get_ident())
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)


class Fatal(Exception):
    pass


class ResumeRefused(Exception):
    """The recorded contract does not fit this run: deploy a fresh one."""


class ResumeWait(RuntimeError):
    """Not yet known whether the recorded contract fits: try again."""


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
        self.block_steps = {}
        self.block_spans = []  # [first, last] of every block proof
        self.fold_events = 0
        self.fwd = {}
        self.block_fwd = {}
        self.job_error = self.job_failed_kind = self.run_error = None
        self.durations = {}
        self.work = {}  # real work per stage, as against the first-to-last-event span in durations
        self.range_id = None  # --range-job: the server's range id
        self.ab_waiting = None  # 2 of 2: when settlement began waiting for the Airbender leg
        self.hashes = {}


class DumpTail:
    """Incremental index.jsonl reader; the last line per block wins."""
    CHUNK = 8 << 20
    KEEP = 4096

    def __init__(self, path):
        self.path = path
        self.reset(None)

    def reset(self, ident):
        self.off, self.ident, self.part, self.hashes, self.top, self.replaced = 0, ident, b"", {}, None, {}

    def refresh(self):
        st = os.stat(self.path)
        ident = (st.st_dev, st.st_ino)
        if ident != self.ident or st.st_size < self.off:
            self.reset(ident)
        if st.st_size == self.off:
            return
        with open(self.path, "rb") as f:
            f.seek(self.off)
            while self.off < st.st_size:
                chunk = f.read(min(self.CHUNK, st.st_size - self.off))
                if not chunk:
                    break
                self.off += len(chunk)
                lines = (self.part + chunk).split(b"\n")
                self.part = lines.pop()[-(1 << 20):]
                for line in lines:
                    self.apply(line)
        if len(self.hashes) > 2 * self.KEEP and self.top is not None:
            self.hashes = {n: h for n, h in self.hashes.items() if n >= self.top - self.KEEP}
            self.replaced = {n: h for n, h in self.replaced.items() if n >= self.top - self.KEEP}

    def apply(self, line):
        try:
            d = json.loads(line)
            n = int(d["block"])
            h = None if d.get("removed") else d["hash"].lower()
        except (ValueError, KeyError, TypeError, AttributeError):
            return
        old = self.hashes.get(n)
        if old and h and old != h:
            self.replaced[n] = (old, time.time())
        self.hashes[n] = h
        if h and (self.top is None or n > self.top):
            self.top = n
        elif not h and n == self.top:
            self.top = max((m for m, x in self.hashes.items() if x and m < n), default=None)

    def head(self):
        return (self.top, self.hashes[self.top]) if self.top is not None else (None, None)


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
        self.verifier = None
        self.verifier_kind = None
        self.hardware = None
        self.hardware_mtime = None
        self.poster = None
        self.tip = None
        self.head_hash = None
        self.head_root = None
        self.head_seen = None
        self.tip_ts = None
        self.node_head = None
        self.node_ok = True
        self.anvil_ok = True
        self.last_error = None
        self.state = "starting"
        self.elf_sha = sha256_file(a.elf) if a.elf and os.path.isfile(a.elf) else ""
        self.block_ms = collections.deque(maxlen=64)
        self.job_ms = collections.deque(maxlen=64)
        self.range_tail = collections.deque(maxlen=32)  # --range-job: (blocks, last block to done ms, fold, wrap, chain ms)
        self.ts_samples = collections.deque(maxlen=64)
        self.lag_samples = collections.deque(maxlen=4000)
        self.block_time = float(a.chain_block_time_s) if a.chain_block_time_s else None
        self.behind = False
        self.behind_reason = ""
        self.last_behind_warn = 0.0
        self.reorgs = 0
        self.halted = False
        self.halt_reason = ""
        self.revert_streak = 0
        self.settle_bumps = 0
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
        self.dump = DumpTail(os.path.join(a.dump_dir, "index.jsonl")) if a.witness_source == "dump" or a.dump_auto else None
        self.prefeed = None
        self.reorg_wait = {}  # range first block -> (replaced block, old hash, new hash)
        self.dump_ok = True
        self.ck_roots = collections.OrderedDict()
        self.terminal_root = None
        self.settle = None
        self.test = a.mode == "test"
        self.jumps = 0
        self.resume = self.test and a.test_resume
        self.resume_tries = 0
        self.resumed = None
        self.need_anchor = False
        self.jump_info = None
        self.anchor_base = None  # the unaligned anchor point, kept while an aligned anchor is awaited
        self.anchored_at = None
        self.two = a.legs == TWO_LEGS
        self.ab = None
        self.rv_single = None
        self.ab_events = None
        self.last_create = None
        self.ab_stack = None  # Airbender verifier stack on this anvil, reused across jumps
        self.initcodes = {}
        if self.two:
            self.ab_events = open(self.live / "airbender_events.jsonl", "a")
            self.ab = airbender_leg.AirbenderLeg(a.prover_url, a.dump_dir, a.airbender_elf_sha256, a.airbender_program_vk,
                                                 self.emit_leg, lambda n: self.dump.hashes.get(n) if self.dump else None,
                                                 a.airbender_max_blocks, batch_blocks=a.airbender_batch_blocks)
        self.pub = None
        self.epoch = 0
        if self.test and a.settle_chain != "anvil":
            self.pub = self.public_settle()
        elif a.settle_chain != "anvil":
            self.settle = settle_poster.SettlePoster(
                a.settle_chain_cfg, a.settle_rpc, a.settle_contract, a.poster_key_file,
                int(a.settle_max_fee_gwei * 10 ** 9), int(a.settle_max_cost_eth * 10 ** 18),
                None if a.settle_priority_gwei is None else int(a.settle_priority_gwei * 10 ** 9),
                int(a.settle_min_balance_eth * 10 ** 18), a.settle_min_balance_submits, a.settle_receipt_timeout_s,
                a.settle_max_bumps, journal=str(self.live / "settle_journal.json"), tmp_dir=str(self.tmp))

    def settle_chain_id(self):
        if self.pub:
            return self.pub.chain_id
        return self.settle.chain_id if self.settle else LOCAL_CHAIN_ID

    def public_settle(self):
        a = self.a
        caps = {"maxFeeWei": int(round(a.settle_max_fee_gwei * 10 ** 9)), "maxCostWei": int(round(a.settle_max_cost_eth * 10 ** 18)),
                "minBalanceWei": int(round(a.settle_min_balance_eth * 10 ** 18)), "receiptTimeoutS": a.settle_receipt_timeout_s,
                "maxBumps": a.settle_max_bumps,
                "priorityWei": None if a.settle_priority_gwei is None else int(round(a.settle_priority_gwei * 10 ** 9))}
        return settle_public.PublicSettle(a.settle_chain_cfg, a.settle_rpc, a.poster_key_file, a.contracts_dir, a.settle_reuse_map,
                                          {"sourceChainId": a.chain_id, "airbenderProgramVK": a.airbender_program_vk},
                                          caps, str(self.live), str(self.tmp), self.emit, on_done=self.public_done)

    # ---- events and status ----
    def emit(self, stage, status, rg=None, **kw):
        e = {"v": 1, "ts": iso(), "stage": stage, "status": status, "backend": self.a.backend}
        if self.test:
            e["mode"] = "test"
        if rg is not None:
            e.update(range=rg.name, **{"from": rg.f, "to": rg.t}, attempt=rg.attempt)
            if rg.kind == "range":
                e.update(self.lag_fields(rg.t))
        e.update(kw)
        with self.emit_lock:
            self.events.write(json.dumps(e, separators=(",", ":")) + "\n")
            self.events.flush()

    def emit_leg(self, stage, status, **kw):
        """Airbender leg events: the loop's feed, and block and range events in the Airbender prover's feed."""
        self.emit(stage, status, **kw)
        if stage != "airbender" or status not in ("done", "failed"):
            return
        f, t = kw.get("from"), kw.get("to")
        base = {"backend": self.a.backend, "prover": "airbender", "tool": kw.get("tool"), "real": kw.get("real"), "gpu": kw.get("gpu")}
        if status == "failed":
            return self.emit_ab("range", "failed", f, t, error=kw.get("error"), failedStage="airbender")
        spans = kw.get("batches") or [{"from": f, "to": t, "jobId": kw.get("jobId"), "proveMs": kw.get("proveMs"),
                                       "cycles": kw.get("cycles"), "publicValues": kw.get("publicValues")}]
        for b in spans:
            bf, bt = b["from"], b["to"]
            k = bt - bf + 1
            if kw.get("batches"):
                self.emit_ab("batch", "done", bf, bt, remoteJob=b.get("jobId"), proveMs=b.get("proveMs"), steps=b.get("cycles"),
                             publicValues=b.get("publicValues"), publicValuesKeccak=b.get("publicValuesKeccak"),
                             rangeFirst=f, rangeLast=t, **base)
            for i, n in enumerate(range(bf, bt + 1)):
                h = self.dump.hashes.get(n) if self.dump else None
                if h:
                    self.emit_ab("block", "proven", None, None, block=n, hash=h, proofFirst=bf, proofLast=bt, proofBlocks=k,
                                 rangeFirst=f, rangeLast=t, batchJob=b.get("jobId"), proofProveMs=b.get("proveMs"),
                                 proveMs=share_of(b.get("proveMs"), k, i), steps=share_of(b.get("cycles"), k, i), **base)
        self.emit_ab("wrap", "done", f, t, wrapper="airbender-l1", proveMs=kw.get("proveMs"), proofBytes=kw.get("proofBytes"),
                     remoteJob=kw.get("jobId"), remoteStageMs=kw.get("remoteStageMs"), publicValues=kw.get("publicValues"),
                     aggregated=bool(kw.get("batches")), batchJobs=[b.get("jobId") for b in kw.get("batches") or []] or None, **base)

    def emit_ab(self, stage, status, f, t, **kw):
        if self.ab_events is None:
            return
        e = {"v": 1, "ts": iso(), "stage": stage, "status": status, "backend": self.a.backend}
        if self.test:
            e["mode"] = "test"
        if f is not None:
            e.update(range="%d-%d" % (f, t), **{"from": f, "to": t}, attempt=1)
        e.update({k: v for k, v in kw.items() if v is not None})
        with self.emit_lock:
            self.ab_events.write(json.dumps(e, separators=(",", ":")) + "\n")
            self.ab_events.flush()

    def lag_fields(self, t):
        ts = (self.blocks.get(t) or {}).get("timestamp")
        return {"tipBlock": self.tip, "rangeEnd": t, "lagBlocks": None if self.tip is None else max(0, self.tip - t),
                "lagSeconds": round(max(0.0, time.time() - ts), 1) if ts else None}

    def loop_event(self, status, **kw):
        self.emit("loop", status, settledTerminal=self.terminal, nextFrom=self.next_from(), pid=os.getpid(), **kw)

    def next_from(self):
        return None if self.terminal is None else self.terminal + 1

    def avg(self, d):
        return sum(d) / len(d) if d else None

    def sources(self):
        src = self.a.witness_source
        return {"tip": src, "hashes": src, "timestamps": "store", "witness": src, "settlement": self.a.settle_chain}

    def witness_url(self):
        if self.a.witness_source == "dir":
            return self.a.witness_dir
        if self.a.witness_source == "dump":
            return self.a.dump_dir
        return host_port(self.a.node_url)

    def lags(self):
        if self.tip is None or self.terminal is None:
            return None, None
        ph = self.proven_head if self.proven_head is not None else self.terminal
        return max(0, self.tip - ph), max(0, self.tip - self.terminal)

    def write_status(self):
        a = self.a
        job = self.job
        in_flight = [] if job is None else [{"range": job.name, "stage": job.stage, "since": iso(job.stage_since),
                                             "attempt": job.attempt, "rangeId": job.range_id,
                                             "blocksProven": len(job.hashes) if job.range_id else None}]
        pb = self.avg(self.block_ms)
        pl, sl = self.lags()
        s = {"v": 1, "updatedAt": iso(), "pid": os.getpid(), "state": self.compute_state(), "backend": a.backend,
             "rangeSize": a.range_size, "depth": a.settle_depth, "settleDepth": a.settle_depth, "parallel": 1,
             "chain": a.chain, "chainId": a.chain_id, "elfSha256": self.elf_sha[:16], "witnessUrl": self.witness_url(),
             "chainTip": self.tip, "chainTipTimestamp": self.tip_ts, "nodeHead": self.node_head,
             "settledTerminal": self.terminal, "settledTerminalHash": self.terminal_hash,
             "nextFrom": self.next_from(), "inFlight": in_flight, "rangeVerifier": self.rv,
             "verifier": self.verifier, "verifierKind": self.verifier_kind, "hardware": self.read_hardware(),
             "proverUrl": a.prover_url or None, "prover": a.prover if a.backend == "zisk" else "mock",
             "anvilRpc": None if self.settle or self.pub else a.anvil_rpc, "witnessSource": a.witness_source, "sources": self.sources(),
             "settleChain": a.settle_chain, "settleChainId": self.settle_chain_id(),
             "settleRpcHost": urlparse(a.settle_rpc or (a.settle_chain_cfg or {}).get("rpc") or "").hostname if self.settle or self.pub else None,
             "settledTerminalStateRoot": self.terminal_root,
             "provenHead": self.proven_head, "provenLag": pl, "settledLag": sl, "reorgs": self.reorgs,
             "pending": None if self.pending is None else self.pending.name, "settleHalted": self.halted, "settleHaltReason": self.halt_reason,
             "perBlockMs": None if pb is None else round(pb),
             "chainBlockTimeS": None if self.block_time is None else round(self.block_time, 3),
             "behind": self.behind, "behindReason": self.behind_reason, "lastError": self.last_error}
        if self.test:
            s.update(mode="test", testMaxLag=a.test_max_lag, jumps=self.jumps)
        s["legs"] = a.legs.split(",")
        if self.ab:
            s.update(threshold=2, airbenderProgramVk=a.airbender_program_vk, airbender=self.ab.summary())
        if self.pub:
            ps = self.pub.snapshot()
            s.update(publicSettle=ps, rangeVerifier=ps["contract"])
        atomic_write(str(self.live / "status.json"), json.dumps(s))

    def read_hardware(self):
        path = Path(self.store) / "hardware.json"
        try:
            mt = path.stat().st_mtime
            if mt != self.hardware_mtime:
                with open(path) as f:
                    hw = json.load(f)
                self.hardware, self.hardware_mtime = hw if isinstance(hw, dict) else None, mt
        except (OSError, ValueError):
            self.hardware, self.hardware_mtime = None, None
        return self.hardware

    def compute_state(self):
        if self.state in ("error", "starting"):
            return self.state
        if self.need_anchor:
            return "anchoring"
        if self.halted:
            return "settle_halted"
        src_ok = {"node": self.node_ok, "dir": True, "dump": self.dump_ok}[self.a.witness_source]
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
        self.rotate("events.jsonl", "events")
        if self.ab_events is not None:
            self.rotate("airbender_events.jsonl", "ab_events")

    def rotate(self, name, attr):
        path = self.live / name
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
            old = getattr(self, attr)
            setattr(self, attr, open(path, "a"))
            old.close()

    def clear_error(self, prefix):
        err = self.last_error
        if err and err.startswith(prefix):
            self.last_error = None

    def poll_head(self):
        a = self.a
        if a.witness_source == "dir":
            return self.poll_dir_head()
        ok, ck = False, None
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
            self.note_root(int(ck["head"]), ck["block_hash"], ck.get("state_root"))
            if a.witness_source == "node":
                self.set_head(int(ck["head"]), ck["block_hash"], ck.get("state_root"))
                ok = True
        except Exception as ex:
            self.node_head = None
            self.node_ok = False
            self.mark_outage("node", False, str(ex))
            if a.witness_source == "node":
                self.last_error = "node: %s" % ex
        if a.dump_auto and self.pick_auto_source() == "node" and self.node_ok and ck:
            self.set_head(int(ck["head"]), ck["block_hash"], ck.get("state_root"))
            ok = True
        if a.witness_source == "dump":
            ok = self.poll_dump_head()
        return ok

    def note_root(self, n, h, root):
        if not root:
            return
        self.ck_roots[n] = (h.lower(), root)
        while len(self.ck_roots) > 256:
            self.ck_roots.popitem(last=False)
        hist = list(self.head_history)
        if any(x[0] == n and x[1] == h.lower() and not x[2] for x in hist):
            self.head_history.clear()
            self.head_history.extend((m, hh, root if (m, hh) == (n, h.lower()) and not r else r) for m, hh, r in hist)

    def pick_auto_source(self):
        """auto: the dump while its head is near the node head."""
        if self.node_head is None:
            return self.a.witness_source
        try:
            self.dump.refresh()
            n = self.dump.head()[0]
        except OSError:
            n = None
        # Return at half the lag: no flapping.
        lag = self.a.dump_max_lag if self.a.witness_source == "dump" else self.a.dump_max_lag // 2
        want = "dump" if n is not None and self.node_head - n <= lag else "node"
        if want != self.a.witness_source:
            self.a.witness_source = want
            self.loop_event("warning", message="witness source auto: %s (dump head %s, node head %d)" % (want, n, self.node_head))
        return want

    def poll_dump_head(self):
        try:
            self.dump.refresh()
            n, h = self.dump.head()
            if n is None:
                raise RuntimeError("%s has no kept block" % self.dump.path)
        except Exception as ex:
            self.dump_ok = False
            self.mark_outage("dump", False, str(ex))
            self.last_error = "dump: %s" % ex
            return False
        self.dump_ok = True
        self.mark_outage("dump", True)
        self.clear_error("dump:")
        ck = self.ck_roots.get(n)
        self.set_head(n, h, ck[1] if ck and ck[0] == h else None)
        return True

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
        if self.a.witness_source in ("node", "dump"):
            known = self.blocks.get(n)
            self.tip_ts = known["timestamp"] if known and known["hash"] == h else self.head_seen

    def update_behind(self, now):
        a = self.a
        pl, sl = self.lags()
        self.lag_samples.append((now, pl, sl))
        while self.lag_samples and self.lag_samples[0][0] < now - 600:
            self.lag_samples.popleft()
        reasons = []
        most = a.test_max_lag if self.test else 6
        if pl > most:
            reasons.append("proven lag %d blocks exceeds %d" % (pl, most))
        bt = self.block_time or 5.0
        limit = a.settle_depth + 4 * a.range_size + math.ceil(a.settle_max_wait_s / bt)
        if not self.halted and sl > limit:
            reasons.append("settled lag %d blocks exceeds %d" % (sl, limit))
        if not reasons and self.lag_samples and now - self.lag_samples[0][0] >= 300:
            mid = now - (now - self.lag_samples[0][0]) / 2
            old = [x[1] for x in self.lag_samples if x[0] <= mid]
            new = [x[1] for x in self.lag_samples if x[0] > mid]
            # a range job's lag is a sawtooth one range high
            grow = max(2, a.range_size // 2) if a.range_job else 2
            if old and new and min(new) - min(old) >= grow:
                reasons.append("proven lag growing: minimum %d blocks over the older half, %d over the newer half" % (
                    min(old), min(new)))
        was = self.behind
        self.behind, self.behind_reason = bool(reasons), "; ".join(reasons)
        if self.behind and (not was or now - self.last_behind_warn > 300):
            self.last_behind_warn = now
            rec = self.recommend()
            self.loop_event("warning", message="behind: %s.%s" % (self.behind_reason, " " + rec if rec else ""))

    def recommend(self):
        if self.a.range_job:
            return self.recommend_range()
        pj, lm, bt = self.avg(self.job_ms), self.avg(self.block_ms), self.block_time
        if not (pj and bt):
            return "no timing data yet for a recommendation"
        util = pj / (bt * 1000.0)
        msg = "a block job takes %.0f ms (block proof %.0f ms) against a block every %.1f s, %.0f%% of one sequential driver; " % (
            pj, lm or 0, bt, 100 * util)
        if util > 0.8:
            return msg + "one driver cannot keep up: speed up the block proof or add parallel catch-up (not implemented)"
        return msg + "proving capacity is not the limit, check node and settlement delays"

    def recommend_range(self):
        per = [x[4] / (x[0] - 1) / 1000.0 for x in self.range_tail if x[4] and x[0] > 1]
        bt = self.block_time or self.avg(per)
        if not (self.range_tail and bt):
            return ""
        n = self.avg([x[0] for x in self.range_tail])
        tail = self.avg([x[1] for x in self.range_tail])
        fold = self.avg([x[2] for x in self.range_tail if x[2] is not None]) or 0
        wrap = self.avg([x[3] for x in self.range_tail if x[3] is not None]) or 0
        util = tail / (n * bt * 1000.0)
        msg = "a %.0f-block range is proved %.0f s after its last block (fold %.0f s, wrap %.0f s) against %.0f s of chain time " \
              "per range, %.0f%% of one sequential driver; " % (n, tail / 1000.0, fold / 1000.0, wrap / 1000.0, n * bt, 100 * util)
        if util > 0.8:
            return msg + "one driver cannot keep up: speed up the range proof or add parallel ranges (not implemented)"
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
        if self.pub:
            return
        if self.settle:
            try:
                self.settle.chain_guard()
            except settle_poster.SettleError as ex:
                raise Fatal(str(ex))
            return
        host = urlparse(self.a.anvil_rpc).hostname
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise Fatal("refusing: settlement RPC %s is not loopback" % self.a.anvil_rpc)
        cid = self.cast("chain-id", "--rpc-url", self.a.anvil_rpc, timeout=15)
        if cid != str(LOCAL_CHAIN_ID):
            raise Fatal("refusing: settlement RPC chain id is %s, only %d is allowed" % (cid, LOCAL_CHAIN_ID))

    def read_terminal(self):
        if self.pub:
            self.last_terminal_read = time.time()
            return self.terminal
        if self.settle:
            n, h, root = self.settle.read_terminal()
            self.terminal, self.terminal_hash, self.terminal_root = n, h, root
            self.last_terminal_read = time.time()
            return n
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
                code = self.settle.code() if self.settle else self.cast("code", self.rv, "--rpc-url", self.a.anvil_rpc)
            except Exception:
                return
            if code in ("", "0x"):
                self.halt("anvil came back without code at %s; run reset_anchor.sh" % self.rv)

    # ---- deployment ----
    def load_keys(self):
        a = self.a
        kj = {}
        if a.keys_json:
            try:
                with open(a.keys_json) as f:
                    kj = json.load(f)
            except (OSError, ValueError) as ex:
                raise Fatal("cannot read --keys-json %s: %s" % (a.keys_json, ex))
            for flag, key in (("program_vk", "programVK"), ("root_c", "rootC"), ("recurser_vk", "recurserVK")):
                got, mine = kj.get(key), getattr(a, flag)
                if not (isinstance(got, str) and BYTES32.match(got)):
                    raise Fatal("keys.json %s is not a bytes32: %r" % (key, got))
                if mine and mine.lower() != got.lower():
                    raise Fatal("--%s %s differs from keys.json %s %s" % (flag.replace("_", "-"), mine, key, got))
            pinned = str(kj.get("guestElfSha256") or "").lower().removeprefix("0x")
            if pinned and a.guest_elf:
                try:
                    got = sha256_file(a.guest_elf)
                except OSError as ex:
                    raise Fatal("cannot read --guest-elf %s: %s" % (a.guest_elf, ex))
                if got != pinned:
                    raise Fatal("keys.json guestElfSha256 %s differs from --guest-elf sha256 %s" % (pinned, got))
            elif pinned and a.elf_sha256 and pinned != a.elf_sha256.lower().removeprefix("0x"):
                raise Fatal("keys.json guestElfSha256 %s differs from --elf-sha256 %s" % (pinned, a.elf_sha256))
        k = {}
        if a.backend == "mock":
            vec = {}
            if a.vectors and os.path.isfile(a.vectors):
                with open(a.vectors) as f:
                    vec = json.load(f)
            k = vec.get("constants", {}).get("example_keys", {})
        self.program_vk = a.program_vk or kj.get("programVK") or k.get("program_vk")
        self.root_c = a.root_c or kj.get("rootC") or k.get("root_c_vadcop_final")
        self.recurser_vk = a.recurser_vk or kj.get("recurserVK") or k.get("recurser_vk")
        if not (self.program_vk and self.root_c and self.recurser_vk):
            if a.backend == "zisk":
                raise Fatal("zisk keys missing: pass --keys-json or --program-vk --root-c --recurser-vk")
            raise Fatal("keys missing: pass --program-vk --root-c --recurser-vk or --vectors")

    def ensure_settle_chain(self):
        a, s = self.a, self.settle
        self.anvil_guard()
        if s.code() in ("", "0x", None):
            raise Fatal("no code at --settle-contract %s on chain %d" % (s.contract, s.chain_id))
        info = s.contract_info()
        if info["chainId"] != a.chain_id:
            raise Fatal("contract %s is for source chain %d, the config says %d" % (s.contract, info["chainId"], a.chain_id))
        if not info["proofSystem"].startswith("zisk"):
            raise Fatal("contract %s has proofSystem %r, not zisk" % (s.contract, info["proofSystem"]))
        for k, mine in (("programVK", self.program_vk), ("rootC", self.root_c), ("recurserVK", self.recurser_vk)):
            if info[k] != mine.lower():
                raise Fatal("contract %s %s %s differs from the loop's %s" % (s.contract, k, info[k], mine))
        try:
            self.poster = s.address()
        except settle_poster.SettleError as ex:
            raise Fatal("poster key: %s" % ex)
        if info["poster"] != self.poster:
            raise Fatal("contract poster %s is not the key file's address %s" % (info["poster"], self.poster))
        self.rv, self.verifier, self.verifier_kind = s.contract, info["verifier"], info["proofSystem"]
        atomic_write(str(self.live / "deployment.json"), json.dumps({
            "chainId": s.chain_id, "settleChain": s.name, "rangeVerifier": self.rv, "verifier": self.verifier,
            "verifierKind": self.verifier_kind, "poster": self.poster, "chain": a.chain, "sourceChainId": a.chain_id,
            "settlementChainId": s.chain_id, "backend": a.backend, "checkedAt": iso()}))
        self.loop_event("deployed", message="settling on %s (%d) contract %s, poster %s" % (
            s.name, s.chain_id, self.rv, self.poster), chain=s.name, chainId=s.chain_id, contract=self.rv)

    def ensure_deployment(self):
        if not (self.resume and self.try_resume()):
            self.ensure_contracts()
        self.load_breaker()

    # ---- test mode: resume the recorded contract after a restart ----
    def try_resume(self):
        """True after keeping the recorded contract; False after giving up on it (deploy as usual)."""
        try:
            got = self.resume_check()
        except (Fatal, ResumeWait):
            raise
        except ResumeRefused as ex:
            why = str(ex)
        except Exception as ex:
            self.resume_tries += 1
            if self.resume_tries < RESUME_TRIES:
                raise RuntimeError("resume: %s" % ex)
            why = "%s (%d tries)" % (ex, self.resume_tries)
        else:
            self.resume = False
            self.apply_resume(got)
            return True
        self.resume = False
        self.loop_event("warning", message="test mode: not resuming the recorded contract: %s; deploying a fresh one" % why)
        self.retire_deployment()
        return False

    def resume_check(self):
        a, dep = self.a, self.live / "deployment.json"
        try:
            d = json.loads(dep.read_text())
        except OSError:
            raise ResumeRefused("no deployment.json")
        except ValueError as ex:
            raise ResumeRefused("deployment.json unreadable: %s" % ex)
        if not isinstance(d, dict):
            raise ResumeRefused("deployment.json is not an object")
        if self.tip is None:
            raise ResumeWait("waiting for the head (resume)")
        c, term, h, root = self.resume_public(d) if self.pub else self.resume_anvil(d)
        if self.tip - term > a.test_max_lag:
            raise ResumeRefused("terminal %d is %d blocks behind the tip %d, over --test-max-lag %d" % (
                term, self.tip - term, self.tip, a.test_max_lag))
        canon = self.canonical_hash(term)
        if canon is None:
            if term > self.tip:
                raise ResumeWait("waiting for the head to reach the terminal %d" % term)
            raise ResumeRefused("block %d is not in the witness source" % term)
        if canon.lower() != h.lower():
            raise ResumeRefused("contract terminal %d has hash %s, the source has %s" % (term, h, canon))
        if term < self.tip and not self.witness_kept(term + 1):
            raise ResumeRefused("the witness of block %d is no longer available" % (term + 1))
        return {"record": d, "contract": c, "terminal": term, "hash": h.lower(), "root": root}

    def witness_kept(self, n):
        if self.dump is not None and self.a.witness_source == "dump":
            return bool(self.dump.hashes.get(n)) and os.path.isfile(os.path.join(self.a.dump_dir, "%d.mfbd" % n))
        if self.a.witness_source == "dir":
            return self.dir_block(n) is not None
        return True

    def resume_public(self, d):
        a, pub = self.a, self.pub
        self.public_checked()
        want = {"chainId": pub.chain_id, "settleChain": pub.name, "threshold": 2, "legs": ["zisk", "airbender"],
                "reused": pub.reuse, "poster": pub.wallet, "sourceChainId": a.chain_id}
        bad = [k for k, v in want.items() if d.get(k) != v]
        ab = d.get("airbender") if isinstance(d.get("airbender"), dict) else {}
        if str(ab.get("programVK") or "").lower() != a.airbender_program_vk.lower():
            bad.append("airbender.programVK")
        if str(ab.get("rootC") or "").lower() != pub.ab_root:
            bad.append("airbender.rootC")
        c = str(d.get("rangeVerifier") or "").lower()
        if not ADDRESS.match(c):
            bad.append("rangeVerifier")
        if bad:
            raise ResumeRefused("deployment.json %s differ from this run" % ", ".join(bad))
        on = self.read_public_contract(c)
        if not on["code"]:
            raise ResumeRefused("no code at %s on %s" % (c, pub.name))
        if on["legs"] != pub.legs() or (on["threshold"], on["legCount"]) != (2, 2):
            raise ResumeRefused("contract %s legs, keys or threshold differ from this run's" % c)
        if on["poster"] != pub.wallet or on["chainId"] != a.chain_id:
            raise ResumeRefused("contract %s poster or source chain differs from this run's" % c)
        if on["pendingTxs"] > 0:
            raise RuntimeError("%d transaction(s) of the poster still pending" % on["pendingTxs"])
        try:
            self.check_airbender_server()
        except Fatal:
            raise
        except RuntimeError as ex:
            raise ResumeWait(str(ex))
        return c, on["terminal"], on["hash"], on["root"]

    def read_public_contract(self, c):
        pub = self.pub
        if pub.rpc("eth_getCode", c, "latest") in ("0x", "", None):
            return {"code": False}
        legs = []
        for i in (0, 1):
            raw = pub.call(c, "leg(uint256)", i.to_bytes(32, "big"))[2:]
            if len(raw) < 64 * 4:
                raise RuntimeError("leg %d of %s unreadable" % (i, c))
            legs.append(tuple("0x" + raw[64 * j + (24 if j == 0 else 0): 64 * (j + 1)].lower() for j in range(4)))
        n, h = pub.terminal(c)
        nonce = lambda tag: int(pub.rpc("eth_getTransactionCount", pub.wallet, tag), 16)  # noqa: E731
        return {"code": True, "legs": legs, "threshold": int(pub.word(c, "threshold()"), 16),
                "legCount": int(pub.word(c, "legCount()"), 16), "poster": pub.addr(c, "poster()"),
                "chainId": int(pub.word(c, "chainId()"), 16), "terminal": n, "hash": h,
                "root": pub.word(c, "terminalStateRoot()"), "pendingTxs": nonce("pending") - nonce("latest")}

    def resume_anvil(self, d):
        a = self.a
        self.anvil_guard()
        self.poster = json.loads(self.cast("rpc", "--rpc-url", a.anvil_rpc, "eth_accounts"))[0].lower()
        kind = str(d.get("verifierKind") or "")
        bad = [k for k, v in (("chainId", LOCAL_CHAIN_ID), ("chain", a.chain), ("sourceChainId", a.chain_id),
                              ("backend", a.backend)) if d.get(k) != v]
        if kind.startswith("2of2:") != self.two:
            bad.append("verifierKind")
        ab = d.get("airbender") if isinstance(d.get("airbender"), dict) else {}
        if self.two and str(ab.get("programVK") or "").lower() != a.airbender_program_vk.lower():
            bad.append("airbender.programVK")
        c = str(d.get("rangeVerifier") or "").lower()
        if not ADDRESS.match(c):
            bad.append("rangeVerifier")
        if bad:
            raise ResumeRefused("deployment.json %s differ from this run" % ", ".join(bad))
        if self.cast("code", c, "--rpc-url", a.anvil_rpc) in ("", "0x"):
            raise ResumeRefused("no code at %s on the anvil" % c)
        on = self.read_anvil_contract(c)
        keys = (self.program_vk.lower(), self.root_c.lower(), self.recurser_vk.lower())
        if self.two:
            want = [(str(d.get("verifier") or "").lower(),) + keys,
                    (str(ab.get("adapter") or "").lower(), a.airbender_program_vk.lower(), str(ab.get("rootC") or "").lower(),
                     "0x" + "00" * 32)]
            ok = on.get("legs") == want
        else:
            ok = on.get("keys") == keys
        if not ok:
            raise ResumeRefused("contract %s legs or keys differ from this run's" % c)
        if on["poster"] != self.poster:
            raise ResumeRefused("contract %s poster %s is not %s" % (c, on["poster"], self.poster))
        return c, on["terminal"], on["hash"], on.get("root")

    def read_anvil_contract(self, c):
        call = lambda sig, *args: self.cast("call", c, sig, *args, "--rpc-url", self.a.anvil_rpc)  # noqa: E731
        out = {"poster": call("poster()(address)").lower(), "terminal": int(call("terminalNumber()(uint64)").split()[0]),
               "hash": call("terminalHash()(bytes32)").lower(), "root": call("terminalStateRoot()(bytes32)").lower()}
        if self.two:
            out["legs"] = [tuple(x.strip().lower() for x in call("leg(uint256)((address,bytes32,bytes32,bytes32))", str(i))
                                 .strip().strip("()").split(",")) for i in (0, 1)]
        else:
            out["keys"] = tuple(call(sig).lower() for sig in ("programVK()(bytes32)", "rootC()(bytes32)", "recurserVK()(bytes32)"))
        return out

    def apply_resume(self, got):
        d, c, term = got["record"], got["contract"], got["terminal"]
        prev = (self.jump_info or {}).get("provenHead")
        self.jump_info = None
        self.terminal, self.terminal_hash, self.terminal_root = term, got["hash"], got["root"]
        if self.pub:
            pub = self.pub
            self.epoch += 1
            with pub.cv:
                pub.epoch, pub.contract, pub.anchor = self.epoch, c, d.get("anchor")
                pub.deploy_tx, pub.deploy_reason = d.get("deployTx"), "resume"
                pub.expect[c] = (term, got["hash"])
            self.rv, self.verifier, self.verifier_kind = None, pub.reuse["ziskAdapter"], "2of2"
        else:
            self.rv, self.verifier, self.verifier_kind = c, d.get("verifier"), d.get("verifierKind")
            ab = d.get("airbender")
            if self.two and isinstance(ab, dict) and all(ab.get(k) for k in ("setupData", "registry", "wrapVerifier", "adapter")):
                self.ab_stack = {k: ab.get(k) for k in ("setupData", "registry", "wrapVerifier", "adapter", "rootC", "proofSystem")}
        self.resumed = c
        self.loop_event("resumed", message="test mode: resumed contract %s at terminal %d, proving from %d" % (c, term, term + 1),
                        contract=c, terminal=term, terminalHash=got["hash"], blocksLost=0, lagBlocks=self.tip - term,
                        reproved=max(0, prev - term) if prev is not None else None, chain=self.a.settle_chain,
                        chainId=self.settle_chain_id())

    def pick_anchor(self):
        want = (self.tip or 0) - self.a.settle_depth
        seen = [h for h in self.head_history if want - 3 <= h[0] <= want and h[2]]
        if not seen:
            raise RuntimeError("waiting for the head to advance %d blocks (anchor)" % self.a.settle_depth)
        al = self.a.range_align
        if not al:
            return seen[-1]
        if self.anchor_base is None:
            self.anchor_base = seen[-1][0]
        up = [h for h in self.head_history if self.anchor_base <= h[0] <= want and h[0] % al == 0 and h[2]]
        if not up:
            raise RuntimeError("waiting for a block divisible by %d to anchor (past %d)" % (al, self.anchor_base))
        return up[0]

    def public_checked(self):
        """Reads the reused legs once and starts the posting worker."""
        pub = self.pub
        if not pub.checked:
            pub.keys.update(programVK=self.program_vk, rootC=self.root_c, recurserVK=self.recurser_vk)
            try:
                info = pub.check()
            except settle_public.PublicSettleError as ex:
                raise Fatal(str(ex))
            try:
                self.poster = pub.address()
            except settle_public.PublicSettleError as ex:
                raise Fatal("poster key: %s" % ex)
            self.loop_event("warning", message="settling 2 of 2 on %s (%d): reused legs checked, Airbender rootC %s" % (
                pub.name, pub.chain_id, info["airbenderRootC"]), chain=pub.name, chainId=pub.chain_id)
            if pub.thread is None:
                pub.start()

    def ensure_public(self):
        """Test mode on a public chain: the anchor is local; the worker deploys the Multi over the reused legs."""
        pub = self.pub
        self.public_checked()
        self.check_airbender_server()
        anchor, ahash, aroot = self.pick_anchor()
        reason = (self.jump_info or {}).get("reason") or "start"
        self.epoch += 1
        pub.reanchor(self.epoch, {"number": anchor, "hash": ahash, "stateRoot": aroot}, reason)
        self.terminal, self.terminal_hash, self.terminal_root = anchor, ahash.lower(), aroot
        self.rv, self.verifier, self.verifier_kind = None, pub.reuse["ziskAdapter"], "2of2"
        self.loop_event("anchored", message="anchor %d; GnosisRangeVerifierMulti deploy queued on %s (%s)" % (
            anchor, pub.name, reason), anchor=anchor, chain=pub.name, chainId=pub.chain_id)

    def ensure_contracts(self):
        a = self.a
        if self.pub:
            return self.ensure_public()
        if self.settle:
            return self.ensure_settle_chain()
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
            self.verifier = d.get("verifier") or d.get("mockVerifier")
            self.verifier_kind = d.get("verifierKind") or ("mock" if a.backend == "mock" else None)
            code = self.cast("code", self.rv, "--rpc-url", a.anvil_rpc)
            if code in ("", "0x"):
                raise Fatal("deployment.json names %s but anvil has no code there; run reset_anchor.sh" % self.rv)
            if a.backend == "zisk":
                if self.verifier_kind == "mock" or not self.verifier:
                    raise Fatal("deployment.json verifier is %s (%s); zisk needs the real verifier, run reset_anchor.sh" % (
                        self.verifier, self.verifier_kind))
                self.require_real_verifier(self.verifier)
                self.require_real_verifier(self.rv)
                self.verifier_kind = self.verifier_kind or "zisk"
            return
        anchor, ahash, aroot = self.pick_anchor()
        if a.deploy_verifier == "zisk":
            rv, verifier, kind, extra = self.deploy_zisk(anchor, ahash, aroot)
        else:
            rv, verifier, kind, extra = self.deploy_forge(anchor, ahash, aroot)
        if a.backend == "zisk":
            self.require_real_verifier(verifier if self.two else rv)
        if self.two:
            self.check_airbender_server()
            rv, multi = self.deploy_multi(verifier, anchor, ahash, aroot)
            extra = dict(extra, singleRangeVerifier=extra.get("singleRangeVerifier") or self.rv_single, **multi)
            kind = "2of2:" + kind
        self.rv, self.verifier, self.verifier_kind = rv, verifier, kind
        if self.read_terminal() != anchor:
            raise Fatal("deployed terminalNumber %s != anchor %d" % (self.terminal, anchor))
        rec = dict({
            "chainId": LOCAL_CHAIN_ID, "rpc": a.anvil_rpc, "rangeVerifier": self.rv, "verifier": verifier,
            "verifierKind": kind, "anchor": {"number": anchor, "hash": ahash, "stateRoot": aroot},
            "deployedAt": iso(), "backend": a.backend, "chain": a.chain, "settlementChainId": LOCAL_CHAIN_ID,
            "sourceChainId": a.chain_id, "reason": (self.jump_info or {}).get("reason") or "start"}, **extra)
        rc = self.last_create if self.two else None
        if rc:
            rec["deployTx"], rec["deployGas"] = rc.get("transactionHash"), int(rc.get("gasUsed") or "0x0", 16)
        atomic_write(str(dep), json.dumps(rec))
        deployments.deployed(self.live, rec)
        self.loop_event("deployed", message="range verifier %s (verifier %s, %s) anchored at block %d" % (
            self.rv, verifier, kind, anchor))

    def require_real_verifier(self, addr):
        try:
            ps = bytes32_str(self.cast("call", addr, "proofSystem()(bytes32)", "--rpc-url", self.a.anvil_rpc))
        except RuntimeError as ex:
            raise Fatal("cannot read proofSystem of %s: %s" % (addr, ex))
        if not ps.startswith("zisk"):
            raise Fatal("verifier %s has proofSystem %r, not zisk; --backend zisk needs the real verifier" % (addr, ps))

    def deploy_forge(self, anchor, ahash, aroot):
        a = self.a
        if a.backend != "mock":
            if not a.verifier_address:
                raise Fatal("--verifier-address is required for backend %s" % a.backend)
            self.require_real_verifier(a.verifier_address)
        env = dict(os.environ, POSTER=self.poster, PROGRAM_VK=self.program_vk, ROOT_C=self.root_c,
                   RECURSER_VK=self.recurser_vk, CHAIN_ID=str(a.chain_id), ANCHOR_NUMBER=str(anchor),
                   ANCHOR_HASH=ahash, ANCHOR_STATE_ROOT=aroot,
                   FOUNDRY_BROADCAST=str(self.logs / "broadcast"), TMPDIR=str(self.tmp))
        if a.backend != "mock":
            env["VERIFIER"] = a.verifier_address
        p = subprocess.run(["forge", "script", "script/DeployAndSubmit.s.sol:DeployAndSubmit", "--rpc-url", a.anvil_rpc,
                            "--broadcast", "--unlocked", "--sender", self.poster], cwd=a.contracts_dir, env=env,
                           capture_output=True, text=True, timeout=600)
        (self.logs / "deploy.log").write_text(p.stdout + p.stderr)
        self.prune_broadcast()
        if p.returncode != 0:
            raise RuntimeError("forge deploy failed: %s" % last_line(p.stderr or p.stdout))
        m_rv = re.search(r"^\s*RANGE_VERIFIER=(0x[0-9a-fA-F]{40})", p.stdout, re.M)
        m_v = re.search(r"^\s*VERIFIER=(0x[0-9a-fA-F]{40})", p.stdout, re.M)
        if not (m_rv and m_v):
            raise RuntimeError("deploy output has no RANGE_VERIFIER")
        return m_rv.group(1), m_v.group(1), "mock" if a.backend == "mock" else "zisk", {}

    def deploy_zisk(self, anchor, ahash, aroot):
        a = self.a
        out = self.logs / "zisk_deployment.json"
        cmd = [a.deploy_script, "--rpc-url", a.anvil_rpc, "--keys-json", a.keys_json, "--out", str(out),
               "--anchor-number", str(anchor), "--anchor-hash", ahash, "--anchor-state-root", aroot,
               "--chain-id", str(a.chain_id), "--poster", self.poster, "--sender", self.poster, "--kind", "zisk"]
        p = subprocess.run(cmd, env=dict(os.environ, TMPDIR=str(self.tmp)), capture_output=True, text=True, timeout=900)
        (self.logs / "deploy.log").write_text(p.stdout + p.stderr)
        self.prune_broadcast()
        if p.returncode != 0:
            raise RuntimeError("deploy_zisk_verifier.sh failed: %s" % last_line(p.stderr or p.stdout))
        try:
            with open(out) as f:
                d = json.load(f)
            rv, verifier, kind = d["rangeVerifier"], d["verifier"], d["verifierKind"]
        except (OSError, ValueError, KeyError) as ex:
            raise RuntimeError("deploy_zisk_verifier.sh output %s unreadable: %s" % (out, ex))
        if kind == "mock":
            raise Fatal("deploy_zisk_verifier.sh deployed the mock verifier")
        self.rv_single = rv
        return rv, verifier, kind, {"ziskVerifier": d.get("ziskVerifier")}

    # ---- 2 of 2: Airbender verifier stack and GnosisRangeVerifierMulti on the local anvil ----
    def rpc(self, method, *params, timeout=30):
        req = urllib.request.Request(self.a.anvil_rpc, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                                                                       "params": list(params)}).encode(),
                                     headers={"content-type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:
            out = json.loads(r.read())
        if "error" in out:
            raise RuntimeError("%s: %s" % (method, out["error"].get("message") or out["error"]))
        return out["result"]

    def send_tx(self, to, data, gas=None):
        """eth_sendTransaction from the unlocked poster; returns the receipt (anvil mines at once)."""
        tx = {"from": self.poster, "data": "0x" + data.hex()}
        if to:
            tx["to"] = to
        if gas:
            tx["gas"] = hex(gas)
        h = self.rpc("eth_sendTransaction", tx, timeout=120)
        for _ in range(240):
            rc = self.rpc("eth_getTransactionReceipt", h)
            if rc:
                return rc
            time.sleep(0.25)
        raise RuntimeError("no receipt for %s" % h)

    def create(self, name, args=b""):
        if name not in self.initcodes:
            try:
                self.initcodes[name] = settle_signer.initcode(self.a.contracts_dir, name)
            except settle_signer.Stop as ex:
                raise Fatal("initcode of %s: %s" % (name, ex))
        rc = self.send_tx(None, self.initcodes[name] + args, gas=29_000_000)
        if int(rc["status"], 16) != 1 or not rc.get("contractAddress"):
            raise RuntimeError("%s deploy reverted: %s" % (name, rc.get("transactionHash")))
        self.last_create = rc
        return rc["contractAddress"].lower()

    def deploy_airbender_stack(self):
        st = self.ab_stack
        if st and all(self.rpc("eth_getCode", st[k], "latest") not in ("0x", "") for k in ("setupData", "registry", "wrapVerifier", "adapter")):
            return st
        manifest = json.load(open(os.path.join(self.a.contracts_dir, "airbender", "setup.json")))
        sd = self.create("AirbenderSetupData")
        sd_hash = self.cast("codehash", sd, "--rpc-url", self.a.anvil_rpc).lower()
        if sd_hash != manifest["contract"]["runtime_hash"].lower():
            raise Fatal("Airbender setup data code hash %s is not the manifest's" % sd_hash)
        nr = self.create("AirbenderNullRegistry")
        wv = self.create("GkrWhirVerifier", ethtx.hexb(self.cast("abi-encode", "constructor(address,address,bytes32,uint32)", nr, sd,
                                                                 sd_hash, str(manifest["final_pc"]))))
        aa = self.create("AirbenderVerifierAdapter", ethtx.hexb(self.cast("abi-encode", "constructor(address)", wv)))
        root = self.cast("codehash", wv, "--rpc-url", self.a.anvil_rpc).lower()
        ps = bytes32_str(self.cast("call", aa, "proofSystem()(bytes32)", "--rpc-url", self.a.anvil_rpc))
        self.ab_stack = {"setupData": sd, "registry": nr, "wrapVerifier": wv, "adapter": aa, "rootC": root, "proofSystem": ps}
        self.loop_event("deployed", message="Airbender verifier stack: wrap verifier %s (code hash %s), adapter %s (%s)" % (
            wv, root, aa, ps))
        return self.ab_stack

    def deploy_multi(self, zisk_adapter, anchor, ahash, aroot):
        a, st = self.a, self.deploy_airbender_stack()
        legs = "[(%s,%s,%s,%s),(%s,%s,%s,0x%064x)]" % (zisk_adapter, self.program_vk, self.root_c, self.recurser_vk,
                                                     st["adapter"], a.airbender_program_vk, st["rootC"], 0)
        args = ethtx.hexb(self.cast("abi-encode", MULTI_SIG, str(a.chain_id), legs, "2", self.poster, str(anchor), ahash, aroot))
        rv = self.create("GnosisRangeVerifierMulti", args)
        for sig, want in (("threshold()(uint256)", "2"), ("legCount()(uint256)", "2"), ("terminalNumber()(uint64)", str(anchor))):
            got = self.cast("call", rv, sig, "--rpc-url", a.anvil_rpc).split()[0]
            if got != want:
                raise Fatal("GnosisRangeVerifierMulti %s %s = %s, want %s" % (rv, sig, got, want))
        return rv, {"threshold": 2, "legs": ["zisk", "airbender"], "airbender": dict(st, programVK=a.airbender_program_vk)}

    def check_airbender_server(self):
        try:
            h = http_json(self.a.prover_url.rstrip("/") + "/v1/health", timeout=10)
        except Exception as ex:
            raise RuntimeError("proving service health: %s" % ex)
        p = next((x for x in h.get("provers", []) if x.get("name") == "airbender"), None)
        want = self.a.airbender_elf_sha256.lower().removeprefix("0x")
        if not p or not p.get("rangeProofs"):
            raise Fatal("the proving service has no Airbender range prover (--airbender-range-guest)")
        if str(p.get("rangeGuestSha256") or "").lower().removeprefix("0x") != want:
            raise Fatal("the service's Airbender rollup guest program %s is not the pinned %s" % (p.get("rangeGuestSha256"), want))

    # ---- store helpers ----
    def chain_dir(self):
        return Path(self.store) / str(self.a.chain_id)

    def facts(self, n):
        try:
            return json.load(open(self.chain_dir() / "jobs" / "block" / str(n) / "facts.json"))
        except (OSError, ValueError):
            return {}

    def wbytes(self, f):
        return int(f.get("mfbdBytes" if self.a.witness_source in ("node", "dump") else "witnessBytes") or 0)

    def safe_rmtree(self, p):
        rp, root = os.path.realpath(str(p)), os.path.realpath(self.stores_root)
        if rp.startswith(root + os.sep):
            shutil.rmtree(rp, ignore_errors=True)

    def prune_broadcast(self):
        try:
            for d in self.logs.iterdir():
                if not (d.is_dir() and (d.name == "broadcast" or d.name.endswith(".broadcast"))):
                    continue
                runs = sorted((f for f in d.glob("*/*/run-*.json") if f.name != "run-latest.json"),
                              key=lambda f: f.stat().st_mtime, reverse=True)
                for f in runs[BROADCAST_KEEP_FILES:]:
                    f.unlink()
        except OSError:
            pass

    def prune_store(self):
        keep = (self.terminal or 0) - 64
        base = self.chain_dir()
        now = time.time()
        try:
            for f in (base / "work" / "remote").iterdir():
                m = re.match(r"(?:block|fold|wrap)-(\d+)(?:-(\d+))?[.]", f.name)
                end = int(m.group(2) or m.group(1)) if m else 0
                if f.is_file() and ((m and end < keep) or now - f.stat().st_mtime > WORK_KEEP_S):
                    f.unlink()
        except OSError:
            pass
        try:
            for d in (base / "jobs" / "block").iterdir():
                if d.name.isdigit() and int(d.name) < keep:
                    self.safe_rmtree(d)
            for d in (base / "ranges").iterdir():
                m = re.match(r"(\d+)-(\d+)$", d.name)
                if m and int(m.group(2)) < keep:
                    self.safe_rmtree(d)
            for sub in ("block", "fold", "wrap", "calldata"):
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
        cmd = self.driver_cmd(f, t, kind)
        env = dict(os.environ, TMPDIR=str(self.tmp))
        if a.elf:
            env["Z6M_ZISK_ELF"] = a.elf
            env["Z6M_ZISK_ELF_SHA256"] = a.elf_sha256.lower() if a.elf_sha256 else self.elf_full_sha()
        if a.ziskemu:
            env["ZISKEMU"] = a.ziskemu
        job.hashes = {n: (self.blocks.get(n) or {}).get("hash") for n in range(f, t + 1)} if kind == "range" and not a.range_job else {}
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

    def driver_cmd(self, f, t, kind="range"):
        a = self.a
        cmd = ["nice", "-n", "10", a.driver, "--chain", a.chain, "--from", str(f), "--to", str(t),
               "--store", self.store, "--guest-cmd", a.guest_cmd, "--backend", a.backend,
               "--program-vk", self.program_vk, "--root-c", self.root_c, "--recurser-vk", self.recurser_vk,
               "--witness-source", "dir" if a.witness_source == "dump" else a.witness_source,
               "--guest-timeout", str(a.block_timeout_s)]
        if kind == "block":
            cmd += ["--stop-after", "block"]
        if a.witness_source == "node":
            cmd += ["--node", a.node_url]
        elif a.witness_source == "dump":
            cmd += ["--witness-dir", a.dump_dir, "--node", a.node_url, "--rpc-concurrency", str(a.rpc_concurrency)]
        else:
            cmd += ["--witness-dir", a.witness_dir]
        if a.witness_generator:
            cmd += ["--witness-generator", a.witness_generator]
        if a.backend == "zisk":
            for k in ZISK_PATH_FLAGS:
                if getattr(a, k):
                    cmd += ["--" + k.replace("_", "-"), getattr(a, k)]
            if a.gpu:
                cmd.append("--gpu")
            cmd += ["--zisk-timeout-s", str(a.zisk_timeout_s)]
            if a.prover_url:
                cmd += ["--prover-url", a.prover_url, "--prover-poll-ms", str(a.prover_poll_ms), "--prover", a.prover]
                if a.prover_url_allow_remote:
                    cmd.append("--prover-url-allow-remote")
                if a.remote_no_local_inspect:
                    cmd.append("--remote-no-local-inspect")
                if a.range_job and kind == "range":
                    cmd.append("--range-job")
        return cmd

    def watchdog_s(self, job):
        a = self.a
        if a.watchdog_s:
            return float(a.watchdog_s)
        n = job.t - job.f + 1
        if a.range_job and job.kind == "range":
            # Blocks arrive meanwhile; ZisK timeout per job.
            z = a.zisk_timeout_s + REMOTE_MARGIN_S
            return float(WITNESS_MARGIN_S + n * (a.block_timeout_s + (self.block_time or 10)) + (2 * n + 1) * z)
        if a.fold_timeout_s or a.wrap_timeout_s:
            z = a.zisk_timeout_s if a.backend == "zisk" else 0
            remote = bool(z and a.prover_url)
            if remote:
                z += REMOTE_MARGIN_S
            # remote fold and wrap each run a verify job too
            per = 2 if remote else 1
            blk = a.block_timeout_s + z
            if job.kind == "block":
                return float(WITNESS_MARGIN_S + blk)
            return float(WITNESS_MARGIN_S + n * blk + (n - 1) * max(a.fold_timeout_s, per * z) +
                         max(a.wrap_timeout_s, per * z) + z)
        return max(120.0, 10 * (self.avg(self.job_ms) or 1500) / 1000.0 * n)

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
        if e.get("rangeId") and job.range_id is None:
            job.range_id = e["rangeId"]
        if kind == "range" and self.a.range_job:
            if res == "open":
                self.emit("range", "open", job, rangeId=e.get("rangeId"))
            return
        if kind == "block" and res in ("done", "skipped") and self.a.range_job and job.kind == "range":
            self.range_block(job, e)
        if kind == "run":
            if res == "stopped":
                job.run_error = e.get("error")
            return
        if kind not in STAGES:
            return
        if res in ("done", "skipped"):
            job.counts[kind] += span_blocks(e) if kind == "block" else 1
            if kind == "block":
                job.block_spans.append(list(span_of(e)))
            if kind == "fold":
                job.fold_events += 1
            st, en = parse_iso(e.get("startedAt")), parse_iso(e.get("endedAt"))
            if st is not None:
                job.tmin[kind] = min(job.tmin.get(kind, st), st)
            if en is not None:
                job.tmax[kind] = max(job.tmax.get(kind, en), en)
            if res == "done":
                job.ms[kind] = job.ms.get(kind, 0) + e.get("durationMs", 0)
                self.note_work(job, kind, e)
            if kind == "block":
                per = e.get("blockSteps")
                first, last = span_of(e)
                if isinstance(per, list) and len(per) == last - first + 1:
                    for i, v in enumerate(per):
                        if as_int(v) is not None:
                            job.block_steps[first + i] = v
                elif e.get("steps") is not None and first == last:
                    job.block_steps[e.get("block")] = e["steps"]
            self.collect_forward(job, kind, res, e)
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

    def note_work(self, job, kind, e):
        w = job.work
        add = lambda k, v: w.__setitem__(k, w.get(k, 0) + v) if v is not None else None
        if kind == "witness":
            add("witnessMs", max(0, (as_int(e.get("durationMs")) or 0) - (as_int(e.get("witnessWaitMs")) or 0)))
        elif kind == "block":
            add("uploadMs", as_int(e.get("uploadMs")))
            add("queueMs", as_int(e.get("queueMs")))
            add("blockMs", as_int(e.get("proveMs")))
            first, last = span_of(e)
            w.setdefault("blockProofs", []).append({"first": first, "last": last, "proveMs": as_int(e.get("proveMs"))})
        elif kind == "fold":
            add("foldMs", as_int(e.get("foldMs")) if as_int(e.get("foldMs")) is not None else as_int(e.get("proveMs")))
        elif kind == "wrap":
            add("wrapMs", as_int(e.get("wrapMs")) if as_int(e.get("wrapMs")) is not None else as_int(e.get("proveMs")))

    def chain_ms(self, f, t):
        """Chain time: first to last block timestamp."""
        a, b = (self.blocks.get(n) or {} for n in (f, t))
        return (b["timestamp"] - a["timestamp"]) * 1000 if a.get("timestamp") and b.get("timestamp") else None

    def range_work(self, job):
        out = {"v": 1, "chainMs": self.chain_ms(job.f, job.t), **job.work}
        return {k: v for k, v in out.items() if v is not None}

    def range_block(self, job, e):
        """--range-job: a block proof of the running range (one or more blocks), as block_finished records a tip block."""
        if as_int(e.get("block")) is None:
            return
        first, last = span_of(e)
        k = last - first + 1
        per = e.get("blockSteps") if isinstance(e.get("blockSteps"), list) and len(e.get("blockSteps")) == k else None
        for i, n in enumerate(range(first, last + 1)):
            f = self.facts(n)
            if f.get("number") != n or not f.get("hash"):
                continue
            h = f["hash"].lower()
            job.hashes[n] = h
            steps = (per[i] if per else None) if k > 1 else e.get("steps")
            rec = {"hash": h, "parentHash": f.get("parentHash", "").lower(), "timestamp": int(f.get("timestamp") or 0),
                   "txs": int(f.get("txCount") or 0), "gasUsed": int(f.get("gasUsed") or 0), "steps": steps,
                   "startedAt": job.started, "provenAt": time.time(), "witnessBytes": self.wbytes(f),
                   "blockMs": share_of(as_int(e.get("durationMs")) or 0, k, i)}
            self.blocks[n] = rec
            extra = {}
            if k > 1:
                extra = {"proofFirst": first, "proofLast": last, "proofBlocks": k, "proofProveMs": e.get("proveMs")}
            self.emit("block", "proven", block=n, hash=h, txs=rec["txs"], gasUsed=rec["gasUsed"], steps=rec["steps"],
                      rangeId=e.get("rangeId"), gpu=e.get("gpu"),
                      proveMs=share_of(as_int(e.get("proveMs")), k, i) if as_int(e.get("proveMs")) is not None else None,
                      skipped=e.get("result") == "skipped",
                      rangeProgress="%d/%d" % (len([m for m in range(job.f, job.t + 1) if m in job.hashes]), job.t - job.f + 1),
                      **extra)

    def range_chain_ok(self, job):
        """--range-job settle check: the range's blocks link up and match the canonical hashes seen."""
        nums = range(job.f, job.t + 1)
        if any(n not in self.blocks or self.blocks[n]["hash"] != job.hashes.get(n) for n in nums):
            return False
        if any(self.blocks[n]["parentHash"] != self.blocks[n - 1]["hash"] for n in nums if n > job.f):
            return False
        if self.tip is None or self.tip - self.a.settle_depth < job.t:
            return False
        return self.canonical_hash(job.t) == self.blocks[job.t]["hash"]

    def prefeed_next(self, job):
        """--range-job, dump source: open the next range and PUT its blocks while this one wraps."""
        a = self.a
        if self.dump is None or job.counts["block"] < self.expected(job, "block"):
            return
        nf, nt = job.t + 1, job.t + a.range_size
        st = self.prefeed
        if st is None or st["f"] != nf:
            st = self.prefeed = {"f": nf, "id": None, "put": set(), "failed": False}
        if st["failed"]:
            return
        try:
            if st["id"] is None:
                h = http_json(a.prover_url.rstrip("/") + "/v1/health", timeout=10)
                pv = next((x for x in h.get("provers", []) if x.get("name") == a.prover), None)
                if not pv:
                    raise RuntimeError("the server does not serve prover %s" % a.prover)
                body = {"chainId": a.chain_id, "first": nf, "size": a.range_size, "elfSha256": h.get("guestElfSha256"),
                        "keysFingerprint": pv.get("keysFingerprint"), "prover": a.prover}
                st["id"] = http_json(a.prover_url.rstrip("/") + "/v1/range", body, timeout=10)["rangeId"]
                self.emit("range", "prefeed", rangeId=st["id"], range="%d-%d" % (nf, nt), **{"from": nf, "to": nt})
            for n in range(nf, nt + 1):
                if n in st["put"]:
                    continue
                hh = self.dump.hashes.get(n)
                path = os.path.join(a.dump_dir, "%d.mfbd" % n)
                if not hh or not os.path.isfile(path):
                    return
                with open(path, "rb") as fh:
                    data = fh.read()
                req = urllib.request.Request("%s/v1/range/%s/block/%d" % (a.prover_url.rstrip("/"), st["id"], n), data=data,
                                             method="PUT", headers={"Content-Type": "application/octet-stream", "X-Block-Hash": hh})
                with urllib.request.urlopen(req, timeout=60) as r:
                    r.read()
                st["put"].add(n)
                return  # one block per tick
        except Exception as ex:
            st["failed"] = True
            self.rate_warn("prefeed", "next range %d-%d not fed ahead: %s" % (nf, nt, ex), every=60)

    def collect_forward(self, job, kind, res, e):
        fw = job.fwd.setdefault(kind, {})
        got = {k: e[k] for k in ("backend",) + FORWARD if isinstance(e.get(k), str) and e[k]}
        got.update({k: e[k] for k in FORWARD_INT if as_int(e.get(k)) is not None})
        got.update({k: e[k] for k in FORWARD_BOOL if isinstance(e.get(k), bool)})
        if isinstance(e.get("remoteStageMs"), dict):
            got["remoteStageMs"] = {k: v for k, v in e["remoteStageMs"].items() if as_int(v) is not None}
        for k in ("proveMs", "proofBytes"):
            v = as_int(e.get(k))
            if v is not None and (res == "done" or (res == "skipped" and k == "proofBytes")):
                got[k] = v
        if "proveMs" in got:
            got["proveMs"] += fw.get("proveMs", 0)
        fw.update(got)
        if kind == "block" and res in ("done", "skipped") and as_int(e.get("block")) is not None:
            first, last = span_of(e)
            k = last - first + 1
            for i, n in enumerate(range(first, last + 1)):
                one = dict(got)
                if res == "done" and "proveMs" in one:
                    one["proveMs"] = share_of(as_int(e.get("proveMs")), k, i)
                if "remoteStageMs" in one:
                    one["remoteStageMs"] = {kk: share_of(v, k, i) for kk, v in one["remoteStageMs"].items()}
                if res == "skipped":
                    one = dict(job.block_fwd.get(n, {}), **one)
                job.block_fwd[n] = one

    def wrap_tags(self, job):
        return {k: v for k, v in job.fwd.get("wrap", {}).items() if k in FORWARD + FORWARD_INT + FORWARD_BOOL}

    def forwarded(self, job, k):
        if k == "calldata":
            return dict(self.wrap_tags(job), **job.fwd.get(k, {}))
        if k != "block":
            return dict(job.fwd.get(k, {}))
        keep = ("backend", "proofBytes") + FORWARD + FORWARD_INT + FORWARD_BOOL
        out = {kk: v for kk, v in job.fwd.get("block", {}).items() if kk in keep}
        ms, jobs, stage_ms, inspected = [], [], {}, []
        for n in range(job.f, job.t + 1):
            one = dict((self.blocks.get(n) or {}).get("blockFwd") or {})
            one.update(job.block_fwd.get(n, {}))
            out.update({kk: v for kk, v in one.items() if kk not in ("proveMs", "remoteStageMs")})
            if one.get("proveMs") is not None:
                ms.append(one["proveMs"])
            if one.get("remoteJob") and one["remoteJob"] not in jobs:
                jobs.append(one["remoteJob"])
            if isinstance(one.get("localInspect"), bool):
                inspected.append(one["localInspect"])
            for kk, v in (one.get("remoteStageMs") or {}).items():
                stage_ms[kk] = stage_ms.get(kk, 0) + v
        if ms:
            out["proveMs"] = sum(ms)
        if stage_ms:
            out["remoteStageMs"] = stage_ms
        if inspected:
            out["localInspect"] = all(inspected)
        if len(jobs) > 1:
            out.pop("remoteJob", None)
            out["remoteJobs"] = jobs
        return out

    def expected(self, job, kind):
        n = job.t - job.f + 1
        return {"witness": n, "block": n, "fold": n - 1, "wrap": 1, "calldata": 1}[kind]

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
        if k in ("witness", "block") and all("%sMs" % k in self.blocks.get(n, {}) for n in nums):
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
        elif k == "block":
            per = []
            for n in nums:
                s = (self.blocks.get(n) or {}).get("steps")
                s = s if s is not None else job.block_steps.get(n)
                if s is not None:
                    per.append({"block": n, "steps": int(s)})
            extra = {"blocks": len(nums), "stepsTotal": sum(p["steps"] for p in per) if per else None,
                     "stepsPerBlock": per, "proofs": len(job.block_spans) or len(nums),
                     "proofSpans": sorted(job.block_spans) or [[n, n] for n in nums]}
        elif k == "fold":
            extra = {"folds": job.fold_events or job.counts["fold"]}
        elif k == "wrap":
            extra = {"wrapper": self.wrapper_id(job)}
        elif k == "calldata":
            try:
                extra = {"calldataBytes": os.path.getsize(self.calldata_path(job))}
            except OSError:
                extra = {"calldataBytes": None}
        extra.update(self.forwarded(job, k))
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
        if self.a.range_job and job.kind == "range":
            self.prefeed_next(job)
        rc = job.proc.poll()
        if rc is None:
            limit = self.watchdog_s(job)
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
        steps = job.block_steps.get(n)
        rec = {"hash": f["hash"].lower(), "parentHash": f.get("parentHash", "").lower(),
               "timestamp": int(f.get("timestamp") or 0), "txs": int(f.get("txCount") or 0),
               "gasUsed": int(f.get("gasUsed") or 0), "steps": steps, "startedAt": job.started,
               "provenAt": time.time(), "witnessMs": job.ms.get("witness", 0), "blockMs": job.ms.get("block", 0),
               "witnessBytes": self.wbytes(f), "blockFwd": job.block_fwd.get(n, {})}
        self.attempts.pop(("block", n), None)
        self.retry_at.pop(("block", n), None)
        self.clear_error("block ")
        self.blocks[n] = rec
        self.job_ms.append(wall)
        if job.ms.get("block"):
            self.block_ms.append(job.ms["block"])
        self.ts_samples.append((n, rec["timestamp"]))
        self.measure_block_time()
        self.emit("block", "proven", block=n, hash=rec["hash"], txs=rec["txs"], gasUsed=rec["gasUsed"], steps=steps,
                  durationMs=wall, attempt=job.attempt, **rec["blockFwd"])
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

    def running_on(self, n):
        """A driver is working on block n: its store files must stay (a range job holds all of its blocks)."""
        j = self.job
        if j is None:
            return False
        if j.kind == "block" or not self.a.range_job:
            return j.kind == "block" and j.f == n
        return j.f <= n <= j.t

    def check_reorgs(self):
        if self.dump is not None:
            for n, b in list(self.blocks.items()):
                h = self.dump.hashes.get(n)
                if h and h != b["hash"] and not self.running_on(n):
                    self.replace(n, h)
        if self.tip is not None and self.head_hash:
            b = self.blocks.get(self.tip)
            if b and b["hash"] != self.head_hash and not self.running_on(self.tip):
                self.replace(self.tip, self.head_hash)
        if self.terminal is not None and not self.halted and self.terminal_conflict():
            try:
                self.read_terminal()
            except Exception:
                pass
            nxt = self.terminal_conflict()
            if nxt and not self.halted:
                self.halt("block %d names parent %s but the contract terminal %d has hash %s" % (
                    self.terminal + 1, nxt["parentHash"], self.terminal, self.terminal_hash))
        h = self.terminal
        ph = h if h is not None else None
        if ph is not None:
            while ph + 1 in self.blocks:
                ph += 1
        self.proven_head = ph

    def terminal_conflict(self):
        nxt = self.blocks.get(self.terminal + 1) if self.terminal is not None else None
        if nxt and nxt["parentHash"] and self.terminal_hash and nxt["parentHash"] != self.terminal_hash:
            return nxt
        return None

    def chain_verified(self, t):
        if self.tip is None or self.tip < t:
            return False
        top = self.blocks.get(self.tip)
        if not top or top["hash"] != self.head_hash:
            return False
        return all(m in self.blocks and (m == t or self.blocks[m]["parentHash"] == self.blocks[m - 1]["hash"])
                   for m in range(t, self.tip + 1))

    def halt(self, reason):
        if self.test:
            return self.jump("settlement halted: %s" % reason)
        self.halted, self.halt_reason = True, reason
        self.save_breaker()
        self.loop_event("warning", message="settlement halted: %s. Tip proving continues; on anvil recover with reset_anchor.sh, on a public chain deploy a new contract" % reason)

    def breaker_key(self):
        """Breaker state is per contract set."""
        if not self.rv:
            return None
        return "%d:%s:%s" % (self.settle_chain_id(), self.rv.lower(), (self.verifier or "").lower())

    def load_breaker(self):
        key, path = self.breaker_key(), self.live / "settle_breaker.json"
        if key is None or not path.exists():
            return
        try:
            st = json.loads(path.read_text()).get(key) or {}
            streak, bumps = int(st.get("revertStreak") or 0), int(st.get("bumps") or 0)
        except (OSError, ValueError, TypeError, AttributeError) as ex:
            return self.halt("%s is unreadable (%s)" % (path, ex))
        self.revert_streak, self.settle_bumps = streak, bumps
        if st.get("halted") and not self.halted:
            self.halted, self.halt_reason = True, st.get("haltReason") or "halted"
            self.loop_event("warning", message="settlement halted before a restart: %s. On anvil recover with reset_anchor.sh, on a public chain deploy a new contract" % self.halt_reason)

    def save_breaker(self):
        key, path = self.breaker_key(), self.live / "settle_breaker.json"
        if key is None:
            return
        try:
            data = json.loads(path.read_text()) if path.exists() else {}
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data[key] = {"revertStreak": self.revert_streak, "bumps": self.settle_bumps, "halted": self.halted,
                     "haltReason": self.halt_reason, "updatedAt": iso()}
        atomic_write(str(path), json.dumps(data))

    # ---- scheduling ----
    def next_job(self, now):
        a = self.a
        if self.tip is None or self.terminal is None or self.proven_head is None:
            return
        if a.range_job:
            return self.next_range_job(now)
        # Settlement first: tip proving behind the chain must not starve it.
        if self.pending is not None:
            seen = (self.tip, self.head_hash, self.proven_head)
            if seen != self.pending_seen or now - self.pending_at >= 3:
                self.pending_seen, self.pending_at = seen, now
                return self.settle_job(self.pending)
        elif not self.halted:
            r = self.ready_range(now)
            if r is not None:
                return self.start_job("range", *r)
        n = self.proven_head + 1
        if len(self.blocks) >= MAX_UNSETTLED:
            self.rate_warn("backlog", "%d unsettled blocks cached; tip proving paused until settlement resumes" % len(self.blocks))
        elif n <= self.tip and self.retry_at.get(("block", n), 0) <= now:
            self.start_job("block", n, n)

    def ready_range(self, now):
        a = self.a
        f = self.terminal + 1
        t = min(self.proven_head, self.tip - a.settle_depth, f + a.range_size - 1)
        if t < f:
            return None
        if t < f + a.range_size - 1 and now - self.blocks[f]["provenAt"] < a.settle_max_wait_s:
            return None
        if self.retry_at.get(("range", f), 0) > now:
            return None
        if any(self.blocks[m]["parentHash"] != self.blocks[m - 1]["hash"] for m in range(f + 1, t + 1)):
            return None
        if not (self.chain_verified(t) or self.canonical_hash(t) == self.blocks[t]["hash"]):
            return None
        return f, t

    def settle_ready(self, job):
        """The range is on the chain: linked to the proven tip, or its end matches the source while proving lags."""
        if self.a.range_job:
            return self.range_chain_ok(job)
        t = job.t
        if self.chain_verified(t):
            return True
        if self.tip is None or self.tip - self.a.settle_depth < t or t not in self.blocks:
            return False
        if any(self.blocks[m]["parentHash"] != self.blocks[m - 1]["hash"] for m in range(job.f + 1, t + 1)):
            return False
        return self.canonical_hash(t) == self.blocks[t]["hash"]

    def canonical_hash(self, n):
        """Hash of block n on the source's chain, for a range below an unproven tip; None if unknown."""
        a = self.a
        if self.dump is not None:
            return self.dump.hashes.get(n)
        if a.witness_source == "dir":
            b = self.dir_block(n)
            return b.get("hash") if isinstance(b, dict) else None
        if not a.beacon_api:
            return None
        try:
            b = Beacon(a.beacon_api).at_number(n)
            return b["hash"] if b else None
        except Exception:
            return None

    def next_range_job(self, now):
        """--range-job: one driver per range, started when its first block exists; no per-block runs."""
        if self.pending is not None:
            if self.ab:
                self.prefeed_next(self.pending)
            seen = (self.tip, self.head_hash, self.proven_head)
            if seen != self.pending_seen or now - self.pending_at >= 3:
                self.pending_seen, self.pending_at = seen, now
                return self.settle_job(self.pending)
            return
        if self.halted:
            return
        f = self.terminal + 1
        if self.tip < f or self.retry_at.get(("range", f), 0) > now:
            return
        if f in self.reorg_wait:
            if not self.replacement_in(*self.reorg_wait[f]):
                return
            del self.reorg_wait[f]
        if self.ab:
            n = self.a.range_size
            self.ab.want(f, f + n - 1)
            self.ab.want(f + n, f + 2 * n - 1)
        self.start_job("range", f, f + self.a.range_size - 1)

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
            if self.dump is not None and stage != "settle" and "reorg" not in err:
                try:
                    self.dump.refresh()
                except OSError:
                    pass
                rp = [n for n in range(job.f, job.t + 1) if self.dump.replaced.get(n, (None, 0))[1] >= job.started]
                if rp:  # the node rewrote a witness while the range was read
                    err = "reorg_detected: block %d was replaced (%s -> %s) while the range was read; %s" % (
                        rp[0], self.dump.replaced[rp[0]][0], self.dump.hashes.get(rp[0]), err)
            if job.job_failed_kind is None and stage != "settle":
                self.emit(stage, "failed", job, durationMs=int((time.time() - job.stage_since) * 1000), error=err)
            self.emit("range", "failed", job, failedStage=stage, error=err)
            self.guarded(self.keep_failure, job, stage, err)
            self.last_error = "%s %s: %s" % (job.name, stage, err)
            if "null_result" in err or "outside" in err:
                self.rate_warn("window", "range %s fell out of the witness window (%s); run reset_anchor.sh (runbook)" % (job.name, err))
        if self.test:
            if self.retry_reorg(job, err):
                return
            return self.jump("%s %s failed: %s" % (job.kind, job.name, err))
        self.retry_at[key] = time.time() + wait

    def keep_failure(self, job, stage, err):
        """Copies the failed range's inputs and logs to <run>/failures/<range>.<attempt>; the newest failure_keep stay."""
        keep = self.a.failure_keep
        if keep <= 0:
            return
        root = self.R / "failures"
        d = root / ("%s.%d" % (job.name, job.attempt))
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True)
        dump = self.a.dump_dir

        def link(src, dst):
            try:
                os.link(src, dst)
            except OSError:
                try:
                    shutil.copyfile(src, dst)
                except OSError:
                    pass
        blocks = range(job.f, job.t + 1)
        if dump:
            (d / "witness").mkdir()
            for n in blocks:
                src = os.path.join(dump, "%d.mfbd" % n)
                if os.path.isfile(src):
                    link(src, d / "witness" / ("%d.mfbd" % n))
            self.copy_index_lines(os.path.join(dump, "index.jsonl"), blocks, d / "index.jsonl")
        if job.log and os.path.isfile(job.log):
            link(job.log, d / "driver.log")
        evf = Path(self.store) / "events.jsonl"
        try:
            with open(evf, "rb") as f, open(d / "job_events.jsonl", "wb") as o:
                f.seek(min(job.ev_pos, evf.stat().st_size))
                o.write(f.read(FAILURE_EVENTS_MAX_BYTES))
        except OSError:
            pass
        hashes = {str(n): (self.dump.hashes.get(n) if self.dump else None) or job.hashes.get(n) for n in blocks}
        atomic_write(str(d / "failure.json"), json.dumps({
            "range": job.name, "attempt": job.attempt, "stage": stage, "error": err, "at": iso(),
            "startedAt": iso(job.started), "hashes": hashes, "witnessSource": self.a.witness_source}, indent=1))
        try:
            dirs = sorted((x for x in root.iterdir() if x.is_dir()), key=lambda x: x.stat().st_mtime)
            for x in dirs[:-keep]:
                shutil.rmtree(x, ignore_errors=True)
        except OSError:
            pass

    @staticmethod
    def copy_index_lines(index, blocks, dest):
        want = {str(n) for n in blocks}
        try:
            with open(index, "rb") as f:
                size = f.seek(0, 2)
                start = max(0, size - FAILURE_INDEX_TAIL_BYTES)
                f.seek(start)
                lines = f.read().split(b"\n")[1 if start else 0:]
        except OSError:
            return
        keep = []
        for ln in lines:
            m = INDEX_BLOCK.match(ln)
            if m and m.group(1).decode() in want:
                keep.append(ln)
        if keep:
            with open(dest, "wb") as o:
                o.write(b"\n".join(keep) + b"\n")

    def retry_reorg(self, job, err):
        """Test mode: a range read across a reorg runs again on the new chain; the contract stays."""
        m = REORG.search(err)
        if not (m and self.a.range_job and job.kind == "range" and job.attempt <= self.a.test_retry_reorg):
            return False
        n = int(m.group(1))
        hx = lambda v: v.lower() if v and BYTES32.match(v) else None  # noqa: E731
        old = hx(m.group(2)) or hx(job.hashes.get(n)) or hx((self.blocks.get(n) or {}).get("hash"))
        new = hx(m.group(3)) or hx(m.group(4))
        for b in range(job.f, job.t + 1):
            rec, cur = self.blocks.get(b), self.dump.hashes.get(b) if self.dump else None
            if rec and (b == n or (cur and cur != rec["hash"])):
                self.replace(b, (new if b == n else None) or cur)
            self.blocks.pop(b, None)
        try:
            os.unlink(self.calldata_path(job))
        except OSError:
            pass
        if self.ab:
            self.ab.reset(job.f, job.t)
            nxt = self.ab.get(job.t + 1, job.t + self.a.range_size)
            if nxt and (nxt.get("jobId") or nxt.get("batchJob")):  # may hold blocks of the old chain
                self.ab.reset(job.t + 1, job.t + self.a.range_size)
        self.prefeed = None
        self.reorg_wait[job.f] = (n, old, new)
        self.retry_at[("range", job.f)] = time.time()
        self.emit("range", "retrying", job, attempt=job.attempt + 1, failedAttempt=job.attempt, block=n, oldHash=old, hash=new,
                  reason=err, retriesLeft=self.a.test_retry_reorg - job.attempt)
        return True

    def replacement_in(self, n, old, new):
        """The dump holds a witness of block n other than the one the failed attempt read."""
        if self.dump is None:
            return True
        try:
            self.dump.refresh()
        except OSError:
            return False
        h = self.dump.hashes.get(n)
        if not h or not os.path.isfile(os.path.join(self.a.dump_dir, "%d.mfbd" % n)):
            return False
        return h != old if old else (new is None or h == new)

    # ---- test mode: gaps allowed ----
    def retire_deployment(self):
        dep = self.live / "deployment.json"
        if self.pub:
            return
        if dep.exists():
            deployments.retire_file(self.live, dep, self.live / "old", iso().replace(":", ""))

    def jump(self, reason):
        """Drops the open work and re-anchors a fresh contract at the head."""
        if self.need_anchor:
            return
        self.kill_job()
        self.job = None
        self.jump_info = {"reason": reason, "provenHead": self.proven_head, "settledTerminal": self.terminal,
                          "oldContract": self.pub.contract if self.pub else self.rv}
        self.pending = self.prefeed = None
        self.reorg_wait.clear()
        self.anchor_base = None
        self.blocks.clear()
        self.attempts.clear()
        self.retry_at.clear()
        self.halted, self.halt_reason, self.revert_streak, self.settle_bumps = False, "", 0, 0
        self.terminal = self.terminal_hash = self.terminal_root = self.proven_head = None
        self.rv = self.verifier = self.verifier_kind = None
        if self.ab:
            self.ab.clear()
        self.retire_deployment()
        self.jumps += 1
        self.need_anchor = True

    def reanchor(self):
        try:
            self.ensure_deployment()
            self.read_terminal()
        except Fatal as ex:
            self.last_error = str(ex)
            self.rate_warn("anchor", "test mode: re-anchor failed: %s" % ex, every=60)
            return False
        except Exception as ex:
            self.last_error = str(ex)
            return False
        self.need_anchor, self.last_error = False, None
        self.proven_head, self.anchored_at = self.terminal, time.time()
        self.record_skip()
        return True

    def restart_skip(self):
        """A restart leaves the blocks after the previous run's proven head unproved."""
        try:
            st = json.loads((self.live / "status.json").read_text())
        except (OSError, ValueError):
            return
        if st.get("mode") == "test" and as_int(st.get("provenHead")) is not None:
            self.jump_info = {"reason": "restart", "provenHead": as_int(st["provenHead"]), "settledTerminal": None,
                              "oldContract": st.get("rangeVerifier")}

    def record_skip(self):
        info, self.jump_info = self.jump_info, None
        base, self.anchor_base = self.anchor_base, None
        if info is None and base is not None and self.terminal is not None and base < self.terminal:
            info = {"reason": "range alignment", "provenHead": base, "settledTerminal": None, "oldContract": None}
        if info:
            last = info["provenHead"] if info["provenHead"] is not None else info["settledTerminal"]
            f = None if last is None else last + 1
            gap = f is not None and f <= self.terminal
            self.loop_event("skipped", reason=info["reason"], blocks=self.terminal - f + 1 if gap else 0,
                            anchor=self.terminal, contract=self.rv, oldContract=info["oldContract"], jumps=self.jumps,
                            message="test mode: %s; re-anchored at %d" % (info["reason"], self.terminal),
                            **({"from": f, "to": self.terminal} if gap else {}))

    def check_lag(self, now):
        if self.tip is None or self.proven_head is None or self.need_anchor:
            return
        if self.anchored_at and now - self.anchored_at < self.a.test_max_lag * (self.block_time or 5.0):
            return
        lag = self.tip - self.proven_head
        if lag > self.a.test_max_lag:
            self.jump("proven lag %d blocks exceeds %d" % (lag, self.a.test_max_lag))

    # ---- settlement ----
    def drop_range(self, job, message):
        if self.test:
            return self.jump("range %s dropped: %s" % (job.name, message))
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
            if term == job.t and str(self.terminal_hash).lower() != str(job.hashes.get(job.t)).lower() and self.terminal_hash_confirmed(job):
                return self.settle_halted(job, "contract terminal %d has hash %s, this range ends at %s" % (
                    term, self.terminal_hash, job.hashes.get(job.t)))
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
        if not self.settle_ready(job):
            self.pending = job
            return
        ab = None
        if self.ab:
            ab = self.airbender_ready(job)
            if ab is None:
                return
        if self.pub:
            return self.queue_public(job, ab)
        tags = self.wrap_tags(job)
        if self.settle_chain_id() != LOCAL_CHAIN_ID and (tags.get("real") is False or "fake" in str(tags.get("tool") or "")):
            return self.fail_job(job, "settle", error="refusing to settle a fake wrap (real=%s, tool=%s) on chain %d" % (
                tags.get("real"), tags.get("tool"), self.settle_chain_id()))
        t0 = time.time()
        job.stage, job.stage_since = "settle", t0
        self.emit("settle", "running", job)
        try:
            cd = json.load(open(self.calldata_path(job)))
            if cd["publicValues"][2 + 2 * 92: 2 + 2 * 124].lower() != self.blocks[job.t]["hash"][2:]:
                raise RuntimeError("calldata terminal hash differs from the proven block %d" % job.t)
            proof = settle_poster.proof_of(cd)
            read_ms = int((time.time() - t0) * 1000)
            if self.ab:
                rc = self.settle_two(job, cd, proof, ab)
                rc["calldataMs"] = read_ms
            elif self.settle:
                rc = self.settle.submit(cd["publicValues"], proof, cd["isAggregate"], job.name)
                rc["calldataMs"] = read_ms + (rc.get("calldataMs") or 0)
                (self.logs / ("%s.settle.attempt%d.json" % (job.name, job.attempt))).write_text(json.dumps(rc))
                rc["transactionHash"] = rc["txHash"]
            else:
                t_send = time.time()
                out = subprocess.run(["cast", "send", self.rv, SETTLE_SIG, cd["publicValues"], proof,
                                      "true" if cd["isAggregate"] else "false", "--from", self.poster, "--unlocked",
                                      "--rpc-url", a.anvil_rpc, "--json"], capture_output=True, text=True, timeout=120)
                (self.logs / ("%s.settle.attempt%d.json" % (job.name, job.attempt))).write_text(out.stdout)
                (self.logs / ("%s.settle.attempt%d.err" % (job.name, job.attempt))).write_text(out.stderr)
                if out.returncode != 0:
                    raise RuntimeError(last_line(out.stderr) or "cast send failed")
                rc = json.loads(out.stdout)
                rc.update(calldataMs=read_ms, submitMs=None, confirmMs=int((time.time() - t_send) * 1000))
                if rc.get("status") not in ("0x1", 1, "1"):
                    raise RuntimeError("settle transaction reverted: %s" % rc.get("transactionHash"))
            gas = int(str(rc["gasUsed"]), 0)
            if self.read_terminal() != job.t:
                raise RuntimeError("terminal %d after settle, expected %d" % (self.terminal, job.t))
        except settle_poster.LowBalance as ex:
            return self.low_balance(job, t0, ex)
        except Exception as ex:
            err = str(ex)
            self.emit("settle", "failed", job, durationMs=int((time.time() - t0) * 1000), error=err,
                      **self.chain_fields())
            self.fail_job(job, "settle", error=err)
            return self.breaker(job, ex)
        bumps = int(rc.get("bumps") or 0)
        self.revert_streak, self.settle_bumps = 0, (self.settle_bumps + bumps if bumps else 0)
        self.save_breaker()
        ms = int((time.time() - t0) * 1000)
        job.durations["settle"] = ms
        legs = {}
        if self.ab:
            legs = dict(legs=["zisk", "airbender"], threshold=2, verifiedLegs=rc.get("verifiedLegs"), airbenderJob=ab.get("jobId"),
                        airbenderProveMs=ab.get("proveMs"), airbenderJobMs=ab.get("jobMs"), airbenderGpu=ab.get("gpu"),
                        airbenderWaitMs=int(((job.ab_waiting and time.time() - job.ab_waiting) or 0) * 1000),
                        airbenderDoneAgoMs=int((time.time() - ab["doneAt"]) * 1000))
        self.emit("settle", "done", job, durationMs=ms, txHash=rc.get("transactionHash"), settleGas=gas,
                  settledTerminal=self.terminal, terminalHash=self.terminal_hash, **self.chain_fields(),
                  gasUsed=gas, effectiveGasPrice=as_hex_int(rc.get("effectiveGasPrice")),
                  blockNumber=as_hex_int(rc.get("blockNumber")), explorerUrl=rc.get("explorerUrl"), calldataMs=rc.get("calldataMs"),
                  submitMs=rc.get("submitMs"), confirmMs=rc.get("confirmMs"), **self.settle_tags(job), **legs)
        if self.ab:
            self.emit_ab("settle", "done", job.f, job.t, txHash=rc.get("transactionHash"), settleGas=gas, terminalHash=self.terminal_hash,
                         prover="airbender", real=ab.get("real"))
            self.emit_ab("range", "done", job.f, job.t, prover="airbender", real=ab.get("real"), txHash=rc.get("transactionHash"),
                         totalMs=ab.get("readyToProofMs"), durations={"upload": ab.get("uploadMs"), "proof": ab.get("jobMs")},
                         work=self.ab_work(job, ab), blocks=job.t - job.f + 1)
        self.store_settle_event(job, t0, ms, rc)
        self.finish_range(job, rc.get("transactionHash"), None, gas)

    def ab_work(self, job, ab):
        sm = ab.get("stageMs") or {}
        wrap = [sm[k] for k in ("recursion", "compression", "l1Wrap") if sm.get(k) is not None]
        out = {"v": 1, "chainMs": self.chain_ms(job.f, job.t), "uploadMs": ab.get("uploadMs"), "batchMs": ab.get("batchMs"),
               "joinMs": sm.get("aggregation"), "wrapMs": sum(wrap) if wrap else None}
        return {k: v for k, v in out.items() if v is not None}

    def airbender_ready(self, job):
        """The Airbender leg's done record, or None after it queued, waited or failed the range."""
        ab = self.ab.get(job.f, job.t)
        if ab is None:
            self.ab.want(job.f, job.t)
            self.pending = job
            return None
        if ab["state"] == "failed":
            self.ab.forget(job.f, job.t)
            self.fail_job(job, "settle", error="airbender leg: %s" % ab.get("error"))
            return None
        if ab["state"] != "done":
            if ab.get("readyAt") and time.time() - ab["readyAt"] > self.a.airbender_timeout_s:
                self.ab.forget(job.f, job.t)
                self.fail_job(job, "settle", error="airbender leg: no range proof %d s after the range's last witness" % (
                    self.a.airbender_timeout_s))
                return None
            if not job.ab_waiting:
                job.ab_waiting = time.time()
                self.emit("settle", "waiting", job, waitingFor="airbender", airbenderState=ab["state"], airbenderJob=ab.get("jobId"))
            self.pending = job
            return None
        return ab

    # ---- test mode on a public chain ----
    def queue_public(self, job, ab):
        tags = self.wrap_tags(job)
        if tags.get("real") is False or "fake" in str(tags.get("tool") or ""):
            return self.fail_job(job, "settle", error="refusing to settle a fake wrap (real=%s, tool=%s) on chain %d" % (
                tags.get("real"), tags.get("tool"), self.settle_chain_id()))
        try:
            cd = json.load(open(self.calldata_path(job)))
            pv = str(cd["publicValues"]).lower()
            if pv[2 + 2 * 92: 2 + 2 * 124] != self.blocks[job.t]["hash"][2:]:
                raise RuntimeError("calldata terminal hash differs from the proven block %d" % job.t)
            if pv != ab["publicValues"]:
                raise RuntimeError("the Airbender range proof's public values differ from the ZisK range proof's")
            f = settle_public.pv_fields(pv)
            if (f["anchorNumber"], f["anchorHash"]) != (job.f - 1, str(self.terminal_hash).lower()):
                raise RuntimeError("range anchor %d %s is not the local terminal %d %s" % (
                    f["anchorNumber"], f["anchorHash"], job.f - 1, self.terminal_hash))
            data = ethtx.submit_multi_calldata(ethtx.hexb(pv), [ethtx.hexb(settle_poster.proof_of(cd)), ethtx.hexb(ab["proof"])],
                                               1 if cd["isAggregate"] else 0)
        except Exception as ex:
            return self.fail_job(job, "settle", error=str(ex))
        legs = dict(airbenderJob=ab.get("jobId"), airbenderProveMs=ab.get("proveMs"), airbenderJobMs=ab.get("jobMs"),
                    airbenderGpu=ab.get("gpu"), airbenderWaitMs=int(((job.ab_waiting and time.time() - job.ab_waiting) or 0) * 1000))
        n = self.pub.post(self.epoch, {"name": job.name, "from": job.f, "to": job.t, "attempt": job.attempt, "pv": pv, "data": data,
                                       "tags": dict(self.settle_tags(job), **legs), "store": job.store,
                                       "ab": {"real": ab.get("real"), "readyToProofMs": ab.get("readyToProofMs"),
                                              "uploadMs": ab.get("uploadMs"), "jobMs": ab.get("jobMs")}})
        self.emit("settle", "queued", job, queued=n, **self.chain_fields())
        self.emit_ab("range", "done", job.f, job.t, prover="airbender", real=ab.get("real"), totalMs=ab.get("readyToProofMs"),
                     durations={"upload": ab.get("uploadMs"), "proof": ab.get("jobMs")},
                     work=self.ab_work(job, ab), blocks=job.t - job.f + 1)
        self.terminal, self.terminal_hash, self.terminal_root = job.t, self.blocks[job.t]["hash"], f["terminalStateRoot"]
        self.finish_range(job, None, None)

    def public_done(self, it, res):
        """Worker thread: a queued range was accepted on the public chain."""
        self.emit_ab("settle", "done", it["from"], it["to"], txHash=res["txHash"], settleGas=res.get("gasUsed"),
                     terminalHash=res.get("terminalHash"), prover="airbender", real=it["ab"].get("real"),
                     explorerUrl=res.get("explorerUrl"), chain=self.pub.name, chainId=self.pub.chain_id, threshold=2)
        e = {"event": "job", "kind": "settle", "result": "done", "chainId": self.a.chain_id, "from": it["from"], "to": it["to"],
             "backend": self.a.backend, "endedAt": iso(), "txHash": res["txHash"], "settleChainId": self.pub.chain_id}
        try:
            with open(Path(it["store"]) / "events.jsonl", "a") as f:
                f.write(json.dumps(e, separators=(",", ":")) + "\n")
        except OSError:
            pass

    def settle_two(self, job, cd, zisk_proof, ab):
        """submitRange(publicValues, [ZisK wrap, Airbender wrap], mask) on GnosisRangeVerifierMulti."""
        pv = str(cd["publicValues"]).lower()
        if pv != ab["publicValues"]:
            raise RuntimeError("the Airbender range proof's public values differ from the ZisK range proof's")
        data = ethtx.submit_multi_calldata(ethtx.hexb(pv), [ethtx.hexb(zisk_proof), ethtx.hexb(ab["proof"])],
                                           1 if cd["isAggregate"] else 0)
        t_send = time.time()
        rc = self.send_tx(self.rv, data, gas=15_000_000)
        (self.logs / ("%s.settle.attempt%d.json" % (job.name, job.attempt))).write_text(json.dumps(rc))
        if int(str(rc.get("status")), 16) != 1:
            raise RuntimeError("settle transaction reverted: %s" % rc.get("transactionHash"))
        topic = "0x60be8f266e0335c62521b62dec8d655fe4add5d6e6053f090d89043305897116"
        lg = next((x for x in rc.get("logs") or [] if x.get("topics", [None])[0] == topic), None)
        if lg is None:
            raise RuntimeError("settle transaction %s has no 2 of 2 RangeVerified log" % rc.get("transactionHash"))
        rc.update(submitMs=None, confirmMs=int((time.time() - t_send) * 1000), verifiedLegs=int(lg["data"][2 + 3 * 64: 2 + 4 * 64], 16))
        return rc

    def store_settle_event(self, job, t0, ms, rc):
        """Driver-schema settle line, read by `z6m_rollup stage-report`."""
        e = {"event": "job", "kind": "settle", "result": "done", "chainId": self.a.chain_id, "from": job.f, "to": job.t,
             "backend": self.a.backend, "startedAt": iso(t0), "endedAt": iso(), "durationMs": ms,
             "txHash": rc.get("transactionHash"), "settleChainId": self.settle_chain_id()}
        e.update({k: rc[k] for k in ("submitMs", "confirmMs") if isinstance(rc.get(k), int) and rc[k] >= 0})
        try:
            with open(Path(job.store) / "events.jsonl", "a") as f:
                f.write(json.dumps(e, separators=(",", ":")) + "\n")
        except OSError as ex:
            self.rate_warn("store_settle", "settle event not written to the store: %s" % ex, every=300)

    def breaker(self, job, ex):
        """Halts settlement after consecutive mined reverts or repeated stuck-tx fee bumps."""
        out = getattr(ex, "out", None) or {}
        reverted = getattr(ex, "error", "") in ("reverted", "revert") or str(ex).startswith("settle transaction reverted")
        self.revert_streak = self.revert_streak + 1 if reverted else 0
        self.settle_bumps += int(out.get("bumps") or 0)
        self.save_breaker()
        if self.revert_streak >= BREAKER_REVERTS:
            self.settle_halted(job, "%d consecutive on-chain reverts, last tx %s" % (self.revert_streak, out.get("txHash")))
        elif self.settle_bumps >= BREAKER_BUMPS:
            self.settle_halted(job, "%d stuck-tx fee bumps, last tx %s" % (self.settle_bumps, out.get("txHash")))

    def terminal_hash_confirmed(self, job):
        try:
            term = self.read_terminal()
        except Exception:
            return False
        return term == job.t and str(self.terminal_hash).lower() != str(job.hashes.get(job.t)).lower()

    def settle_halted(self, job, reason):
        self.loop_event("settle_halted", message=reason, reason=reason, range=job.name, **self.chain_fields())
        self.halt(reason)
        self.retry_at.pop(("range", job.f), None)

    def chain_fields(self):
        return {"chain": self.a.settle_chain, "chainId": self.settle_chain_id(),
                "contract": self.pub.contract if self.pub else self.rv}

    def settle_tags(self, job):
        tags = self.wrap_tags(job)
        tags.update({k: v for k, v in job.fwd.get("wrap", {}).items() if k in ("proofBytes", "proveMs")})
        return tags

    def low_balance(self, job, t0, ex):
        out = ex.out
        self.emit("settle", "failed", job, durationMs=int((time.time() - t0) * 1000), error=str(ex), **self.chain_fields())
        self.loop_event("low_balance", message="stopping: %s" % ex, poster=self.poster, balance=out.get("balance"),
                        minBalance=out.get("minBalance"), estimatedCost=out.get("estimatedCost"), multiple=out.get("multiple"),
                        **self.chain_fields())
        self.last_error = "low_balance: %s" % ex
        self.exit_code, self.stop = LOW_BALANCE_EXIT, True
        self.fail_job(job, "settle", error="low_balance: %s" % ex)

    def finish_range(self, job, tx, message, gas=0):
        if message:
            self.emit("settle", "done", job, durationMs=0, txHash=None, settleGas=0, settledTerminal=self.terminal,
                      terminalHash=self.terminal_hash, message=message, **self.wrap_tags(job))
        nums = list(range(job.f, job.t + 1))
        recs = [self.blocks.get(n) or {} for n in nums]
        if self.a.range_job and recs[-1].get("timestamp"):
            self.range_tail.append((len(nums), max(0.0, time.time() - recs[-1]["timestamp"]) * 1000.0, job.work.get("foldMs"),
                                    job.work.get("wrapMs"), self.chain_ms(job.f, job.t)))
        steps = [r.get("steps") for r in recs]
        started = min([r["startedAt"] for r in recs if "startedAt" in r] or [job.started])
        self.emit("range", "done", job, blocks=len(nums), txs=sum(r.get("txs", 0) for r in recs),
                  gasUsed=sum(r.get("gasUsed", 0) for r in recs),
                  stepsTotal=sum(steps) if all(s is not None for s in steps) else None,
                  durations=dict(job.durations), work=self.range_work(job),
                  totalMs=int((time.time() - started) * 1000), txHash=tx)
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
        if self.test:
            self.restart_skip()
            if not self.resume:
                self.retire_deployment()
        threading.Thread(target=self.head_poller, daemon=True).start()
        threading.Thread(target=self.heartbeat, daemon=True).start()
        deployed, retry_s = False, 3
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
                self.sleep(retry_s)
                retry_s = min(retry_s * 2, 60)
        if self.stop:
            return self.shutdown()
        self.state = "proving"
        self.last_error = None
        self.proven_head = self.terminal
        self.anchored_at = time.time()
        self.loop_event("started", message="%s at terminal %d on %s" % (
            "test mode (gaps allowed): %s" % ("resumed" if self.resumed else "anchored") if self.test else "resumed",
            self.terminal, self.rv or self.resumed))
        if self.test:
            self.record_skip()
        while not self.stop:
            now = time.time()
            if self.need_anchor:
                if not self.reanchor():
                    self.sleep(3)
                    continue
            if now - self.last_terminal_read > 15 and self.job is None and self.rv:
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
                if self.test:
                    self.check_lag(now)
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
        self.prune_broadcast()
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
        if self.pub:
            self.pub.stop()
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


def is_loopback_host(host):
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback and getattr(ip, "ipv4_mapped", None) is None


def as_hex_int(v):
    try:
        return int(str(v), 0)
    except (TypeError, ValueError):
        return None


def as_int(v):
    if isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def span_of(e):
    """First and last block a block-proof event covers; one block when the fields are absent."""
    block = as_int(e.get("block"))
    first, last = as_int(e.get("firstBlock")), as_int(e.get("lastBlock"))
    if block is None or first is None or last is None or not first <= block <= last:
        return block, block
    return first, last


def span_blocks(e):
    first, last = span_of(e)
    return 1 if first is None else last - first + 1


def share_of(v, k, i):
    """Block i of k gets an equal share of v; the last block takes the remainder."""
    return v // k + (v - (v // k) * k if i == k - 1 else 0)


def bytes32_str(s):
    try:
        return bytes.fromhex(s.strip().removeprefix("0x")).rstrip(b"\0").decode("ascii", "replace")
    except (ValueError, AttributeError):
        return ""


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
    p.add_argument("--guest-cmd", default=str(repo / "rollup/guest/z6m_zisk_guest.sh"))
    p.add_argument("--elf", default=str(repo / "prover/guest_zisk/build-rollup/z6m_guest.elf"))
    p.add_argument("--elf-sha256", default="", help="refuse to start unless the ELF has this sha256")
    p.add_argument("--ziskemu", default="ziskemu")
    p.add_argument("--beacon-api", default="", help="beacon API for canonical hashes; without it (and without a dump or dir) they are unconfirmed")
    p.add_argument("--node-url", help="default per chain (CHAINS)")
    p.add_argument("--witness-source", choices=("auto", "dump", "node", "dir"), default="auto",
                   help="auto: the node's witness dump when it exists, else node")
    p.add_argument("--dump-dir", default="", help="dump source: <dir>/<n>.mfbd and index.jsonl; default per chain (DUMP_DIRS)")
    p.add_argument("--dump-max-lag", type=int, default=16, help="auto: leave the dump when its head lags the node head by more than this, return at half")
    p.add_argument("--witness-dir", default="", help="dir source: <dir>/<n>/block.json and witness files")
    p.add_argument("--dir-from", type=int, default=0, help="dir source: anchor block, replay starts after it")
    p.add_argument("--dir-to", type=int, default=0, help="dir source: last block to replay")
    p.add_argument("--anvil-rpc", default="http://127.0.0.1:18595")
    p.add_argument("--range-size", type=int, default=10, help="blocks per settled range: one fold tree, one wrap, one submit")
    p.add_argument("--range-align", type=int, default=0,
                   help="0 = off; else settled terminals are multiples of it: anchors land on a multiple (must divide --range-size)")
    p.add_argument("--settle-depth", type=int, default=2)
    p.add_argument("--failure-keep", type=int, default=50, help="failed ranges whose witnesses and logs are kept under <run>/failures; 0 = off")
    p.add_argument("--settle-max-wait-s", type=int, default=60)
    p.add_argument("--parallel", type=int, default=1, help="one driver per store; only 1 is supported")
    p.add_argument("--backend", choices=("mock", "zisk"), default="mock")
    p.add_argument("--contracts-dir", default=str(repo / "contracts"))
    p.add_argument("--vectors", default=str(repo / "rollup/vectors/public_values_v1.json"))
    p.add_argument("--witness-generator", default="")
    p.add_argument("--program-vk")
    p.add_argument("--root-c")
    p.add_argument("--recurser-vk")
    p.add_argument("--keys-json", default="", help="keys.json from zisk_keys.sh; zisk needs it or the three key flags")
    p.add_argument("--verifier-address", default="")
    p.add_argument("--deploy-verifier", choices=("", "zisk"), default="",
                   help="zisk: deploy the real verifier stack with deploy_zisk_verifier.sh")
    p.add_argument("--deploy-script", default=str(repo / "rollup/scripts/deploy_zisk_verifier.sh"))
    p.add_argument("--zisk-cli", default="")
    p.add_argument("--zisk-dev-cli", default="")
    p.add_argument("--zisk-host", default="")
    p.add_argument("--guest-elf", default="")
    p.add_argument("--aggregation-toml", default="")
    p.add_argument("--proving-key", default="")
    p.add_argument("--proving-key-snark", default="")
    p.add_argument("--gpu", action="store_true")
    p.add_argument("--zisk-timeout-s", type=int, default=0, help="per zisk command; default the largest stage timeout")
    p.add_argument("--prover-url", default="", help="zisk: remote z6m_prove_server, e.g. http://127.0.0.1:8080 (the tunnel)")
    p.add_argument("--prover-url-allow-remote", action="store_true", help="accept a non-loopback --prover-url")
    p.add_argument("--remote-no-local-inspect", action="store_true",
                   help="skip the local inspect of fetched proofs (default: inspect with --zisk-host when given)")
    p.add_argument("--prover-poll-ms", type=int, default=2000)
    p.add_argument("--range-job", action="store_true",
                   help="stream each range to the server as one range job; with the dump source the next range is fed while the current one wraps")
    p.add_argument("--prover", choices=("zisk", "airbender"), default="zisk", help="the server's prover (needs --prover-url)")
    p.add_argument("--rpc-concurrency", type=int, default=2)
    p.add_argument("--block-timeout-s", type=int, default=0, help="default per backend (TIMEOUTS)")
    p.add_argument("--fold-timeout-s", type=int, default=0, help="default per backend (TIMEOUTS)")
    p.add_argument("--wrap-timeout-s", type=int, default=0, help="default per backend (TIMEOUTS)")
    p.add_argument("--watchdog-s", type=int, default=0, help="driver wall limit per job; default scales with the timeouts")
    p.add_argument("--chain-block-time-s", type=float, default=0.0, help="override the measured chain block time")
    p.add_argument("--settle-chain", default="anvil",
                   help="anvil (local, unlocked cast) or an entry of rollup/live/settlement_chains.json, e.g. sepolia")
    p.add_argument("--settle-rpc", default="", help="override of the chain entry's RPC")
    p.add_argument("--settle-contract", default="", help="GnosisRangeVerifier from deploy_settlement.sh")
    p.add_argument("--settle-reuse", default="",
                   help="test mode: JSON of the six reused 2 of 2 verifier contracts (default the chain entry's reuse2of2)")
    p.add_argument("--poster-key-file", default="", help="key file path; only settle_signer.py opens it")
    p.add_argument("--settle-max-fee-gwei", type=float, default=5.0, help="maxFeePerGas cap")
    p.add_argument("--settle-max-cost-eth", type=float, default=0.05, help="gas limit x max fee cap per tx")
    p.add_argument("--settle-min-balance-eth", type=float, default=2.0, help="stop with low_balance below this balance")
    p.add_argument("--settle-priority-gwei", type=float, default=None, help="default the RPC's suggestion")
    p.add_argument("--settle-min-balance-submits", type=int, default=50,
                   help="also stop with low_balance below this many estimated submits")
    p.add_argument("--settle-receipt-timeout-s", type=int, default=180, help="wait per tx before a fee bump")
    p.add_argument("--settle-max-bumps", type=int, default=3)
    p.add_argument("--mode", choices=("strict", "test"), default="strict",
                   help="test: start at the head, skip failures and jump to the head past --test-max-lag; on a --settle-chain "
                        "a GnosisRangeVerifierMulti is deployed per anchor")
    p.add_argument("--test-max-lag", type=int, default=30, help="test mode: proven lag in blocks that triggers a jump")
    p.add_argument("--test-resume", action="store_true",
                   help="test mode: on start keep the recorded contract when it fits this run and its terminal is within --test-max-lag")
    p.add_argument("--test-retry-reorg", type=int, default=0,
                   help="test mode, --range-job: rerun a range that failed with reorg_detected up to N times before a jump")
    p.add_argument("--legs", choices=("zisk", TWO_LEGS), default="zisk",
                   help="zisk: settle ZisK range proofs; %s: 2 of 2, an Airbender range proof of the same range too" % TWO_LEGS)
    p.add_argument("--airbender-program-vk", default="", help="2 of 2: the Airbender leg's program key (the L1 wrap's auxInput)")
    p.add_argument("--airbender-elf-sha256", default="", help="2 of 2: sha256 of the Airbender rollup guest program (.bin)")
    p.add_argument("--airbender-timeout-s", type=int, default=600, help="2 of 2: wait for the Airbender proof after the last witness")
    p.add_argument("--airbender-max-blocks", type=int, default=20, help="2 of 2: most blocks in one Airbender range proof")
    p.add_argument("--airbender-batch-blocks", type=int, default=0,
                   help="2 of 2: prove the range's first N blocks as an Airbender batch while the rest arrive, then aggregate (0: one range proof)")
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
    cid, node_url = CHAINS[a.chain]
    if a.chain_id != cid:
        p.error("--chain-id %d does not match --chain %s (%d)" % (a.chain_id, a.chain, cid))
    a.node_url = a.node_url or node_url
    if os.environ.get("Z6M_WITNESS_DUMP_DIR"):
        p.error("Z6M_WITNESS_DUMP_DIR names no chain and is not read; set Z6M_WITNESS_DUMP_DIR_%s or --dump-dir" % a.chain.upper())
    a.dump_dir = a.dump_dir or os.environ.get("Z6M_WITNESS_DUMP_DIR_" + a.chain.upper()) or DUMP_DIRS.get(a.chain, "")
    a.dump_auto = False
    if a.witness_source == "auto":
        a.dump_auto = bool(a.dump_dir) and os.path.isfile(os.path.join(a.dump_dir, "index.jsonl"))
        a.witness_source = "dump" if a.dump_auto else "node"
    if a.witness_source not in ("dump", "node", "dir"):
        p.error("--witness-source must be auto, dump, node or dir, got %r" % a.witness_source)
    if a.witness_source == "dump" and not a.dump_dir:
        p.error("--witness-source dump needs --dump-dir")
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
    block_t, fold_t, wrap_t = TIMEOUTS[a.backend]
    a.block_timeout_s = a.block_timeout_s or block_t
    a.fold_timeout_s = a.fold_timeout_s or fold_t
    a.wrap_timeout_s = a.wrap_timeout_s or wrap_t
    if a.backend == "zisk":
        a.zisk_timeout_s = a.zisk_timeout_s or max(a.block_timeout_s, a.fold_timeout_s, a.wrap_timeout_s)
        if not (a.keys_json or (a.program_vk and a.root_c and a.recurser_vk)):
            p.error("--backend zisk needs --keys-json or --program-vk --root-c --recurser-vk (no fallback to the example vector keys)")
        if a.deploy_verifier and not a.keys_json:
            p.error("--deploy-verifier zisk needs --keys-json")
        if a.verifier_address and a.deploy_verifier:
            p.error("--verifier-address and --deploy-verifier are exclusive")
        if not (a.verifier_address or a.deploy_verifier or a.settle_chain != "anvil"):
            p.error("--backend zisk needs --verifier-address or --deploy-verifier zisk (the mock verifier is refused)")
        if a.deploy_verifier and not os.access(a.deploy_script, os.X_OK):
            p.error("--deploy-script %s is not an executable file" % a.deploy_script)
        missing = [] if a.prover_url else ["--" + k.replace("_", "-") for k in ZISK_TOOL_FLAGS if not getattr(a, k)]
        if missing:
            p.error("--backend zisk needs %s (flag or config)" % ", ".join(missing))
        if not a.guest_elf:
            a.guest_elf = a.elf
        elif os.path.isfile(a.elf):
            if not os.path.isfile(a.guest_elf):
                p.error("--guest-elf %s not found" % a.guest_elf)
            if sha256_file(a.guest_elf) != sha256_file(a.elf):
                p.error("--guest-elf %s differs from --elf %s (sha256)" % (a.guest_elf, a.elf))
    elif a.deploy_verifier:
        p.error("--deploy-verifier zisk needs --backend zisk")
    if a.prover_url:
        if a.backend != "zisk":
            p.error("--prover-url needs --backend zisk")
        m = re.match(r"^http://(\[[^\]]+\]|[^/:@?#\[\]]+)(:\d+)?/?$", a.prover_url)
        if not m:
            p.error("--prover-url must be http://HOST[:PORT]")
        host = m.group(1).strip("[]")
        if not a.prover_url_allow_remote and not is_loopback_host(host):
            p.error("--prover-url host %s is not loopback; use rollup/scripts/prover_tunnel.sh or --prover-url-allow-remote" % host)
        if not 1 <= a.prover_poll_ms <= 600000:
            p.error("--prover-poll-ms must be 1..600000")
    elif a.prover != "zisk":
        p.error("--prover %s needs --prover-url" % a.prover)
    elif a.prover_url_allow_remote or a.remote_no_local_inspect:
        p.error("--prover-url-allow-remote and --remote-no-local-inspect each needs --prover-url")
    if a.range_size < 1:
        p.error("--range-size must be at least 1")
    if a.range_align < 0 or (a.range_align and a.range_size % a.range_align):
        p.error("--range-align %d must be 0 or divide --range-size %d" % (a.range_align, a.range_size))
    if a.range_job and not a.prover_url:
        p.error("--range-job needs --backend zisk and --prover-url")
    public_test = a.mode == "test" and a.settle_chain != "anvil"
    if a.legs == TWO_LEGS:
        if not (a.range_job and a.witness_source == "dump"):
            p.error("--legs %s needs --range-job and the dump witness source" % TWO_LEGS)
        if not public_test and not (a.settle_chain == "anvil" and a.deploy_verifier == "zisk"):
            p.error("--legs %s needs --deploy-verifier zisk and the local anvil, or --mode test with a --settle-chain" % TWO_LEGS)
        if not BYTES32.match(a.airbender_program_vk or ""):
            p.error("--legs %s needs --airbender-program-vk 0x<64 hex>" % TWO_LEGS)
        if not re.match(r"^(0x)?[0-9a-fA-F]{64}$", a.airbender_elf_sha256 or ""):
            p.error("--legs %s needs --airbender-elf-sha256 (the Airbender rollup guest program's .bin)" % TWO_LEGS)
        if not 1 <= a.range_size <= a.airbender_max_blocks:
            p.error("--range-size %d is over --airbender-max-blocks %d" % (a.range_size, a.airbender_max_blocks))
        if a.airbender_batch_blocks < 0 or (a.airbender_batch_blocks and a.airbender_batch_blocks >= a.range_size):
            p.error("--airbender-batch-blocks %d must be 0 or below --range-size %d" % (a.airbender_batch_blocks, a.range_size))
        if a.airbender_timeout_s < 1:
            p.error("--airbender-timeout-s must be positive")
    if a.mode == "test":
        if a.settle_chain != "anvil" and a.legs != TWO_LEGS:
            p.error("--mode test with --settle-chain %s needs --legs %s (a 2 of 2 Multi per anchor)" % (a.settle_chain, TWO_LEGS))
        if a.settle_chain == "anvil" and not is_loopback_host(urlparse(a.anvil_rpc).hostname or ""):
            p.error("--mode test needs a loopback --anvil-rpc, got %s" % a.anvil_rpc)
        if a.test_max_lag < 1:
            p.error("--test-max-lag must be at least 1")
    if a.test_retry_reorg < 0:
        p.error("--test-retry-reorg must be 0 or more")
    a.settle_chain_cfg = a.settle_reuse_map = None
    if a.settle_chain != "anvil":
        try:
            a.settle_chain_cfg = settle_signer.load_chain(a.settle_chain)
        except (OSError, ValueError) as ex:
            p.error("--settle-chain: %s" % ex)
        c = a.settle_chain
        if a.backend != "zisk":
            p.error("--settle-chain %s needs --backend zisk (the real verifier rejects mock proofs)" % c)
        if a.deploy_verifier or a.verifier_address:
            p.error("--settle-chain %s takes --settle-contract, not --deploy-verifier or --verifier-address" % c)
        rpc = a.settle_rpc or a.settle_chain_cfg.get("rpc") or ""
        if not re.match(r"^https?://", rpc):
            p.error("--settle-chain %s needs an http(s) RPC (--settle-rpc or the chain entry)" % c)
        if a.settle_chain_cfg["loopbackOnly"] and not is_loopback_host(urlparse(rpc).hostname or ""):
            p.error("--settle-chain %s is local only; %s is not loopback" % (c, rpc))
        if public_test:
            if a.settle_contract:
                p.error("--mode test deploys a GnosisRangeVerifierMulti per anchor; drop --settle-contract")
            try:
                a.settle_reuse_map = settle_public.load_reuse(a.settle_reuse, a.settle_chain_cfg)
            except (OSError, ValueError) as ex:
                p.error("--settle-reuse: %s" % ex)
        elif not ADDRESS.match(a.settle_contract or ""):
            p.error("--settle-chain %s needs --settle-contract 0x<40 hex>" % c)
        if not (a.poster_key_file and os.path.isfile(a.poster_key_file)):
            p.error("--settle-chain %s needs --poster-key-file naming an existing file" % c)
        if a.settle_max_fee_gwei <= 0 or a.settle_max_cost_eth <= 0 or a.settle_min_balance_submits < 1 \
                or a.settle_min_balance_eth < 0:
            p.error("--settle-max-fee-gwei, --settle-max-cost-eth and --settle-min-balance-submits must be positive")
    elif a.settle_rpc or a.settle_contract or a.poster_key_file or a.settle_reuse:
        p.error("--settle-rpc, --settle-contract, --settle-reuse and --poster-key-file need a --settle-chain other than anvil")
    return a


def main():
    a = parse_args(sys.argv[1:])
    return Loop(a).run()


if __name__ == "__main__":
    sys.exit(main())
