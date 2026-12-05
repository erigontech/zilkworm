#!/usr/bin/env python3
"""Read-only dashboard for the proving loop (events, heartbeat, node tip, settlement). See README.md."""
import argparse, collections, ipaddress, json, math, os, re, socket, sys, threading, time, urllib.request
from calendar import timegm
from concurrent.futures import ThreadPoolExecutor
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

STAGES = ("witness", "leaf", "fold", "wrap", "calldata", "settle")
TAIL_BYTES = 6 << 20
CACHE_S = 2.0
STALE_S = 30
RATE_SPAN = 100
GRACE_S = 15  # grace before marking interrupted
RPC_TIMEOUT_S = 1.5
TOTAL_S = 4.0  # cap on remote calls per refresh
SEL_NUMBER, SEL_HASH = "0x642eab5d", "0x43b1f01f"  # cast sig terminalNumber(), terminalHash()
HERE = os.path.dirname(os.path.abspath(__file__))
CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
PATH = re.compile(r"(?<![\w:/.])(?:/(?:[\w.@+~-]+/)+[\w.@+~-]*|\.{1,2}/(?:[\w.@+~-]+/)*[\w.@+~-]*|[\w.@+~-]+(?:/[\w.@+~-]+){2,})")
HEXADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
HEX32 = re.compile(r"^0x[0-9a-fA-F]{64}$")
LOOPBACK = re.compile(r"^https?://(127\.0\.0\.1|localhost|\[::1\])(:\d+)?(/.*)?$")
CSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


def num(v):
    try:
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else None
    except OverflowError:
        return None


def size(v):
    """Non-negative count below 2**53, else None."""
    v = num(v)
    return v if v is not None and 0 <= v < 2 ** 53 else None


def scrub(t, n=600):
    t = CTRL.sub("?", str(t))
    t = re.sub(r"(?i)\S*jwt\S*", "<redacted>", t)
    return PATH.sub("<path>", t)[:n]


def clean(t, n=80):
    return CTRL.sub("?", t)[:n] if isinstance(t, str) and t.strip() else None


def stage_kind(backend, tool, real=None):
    """real, fake or mock from a stage's backend, tool and real fields; None when unknown or contradictory."""
    t, b = (clean(tool) or "").strip().lower(), (clean(backend) or "").strip().lower()
    if real is True:
        return "real" if b != "mock" and t not in ("fake", "mock") else None
    if t == "fake":
        return "fake"
    if t == "mock" or (not t and b == "mock"):
        return "mock"
    named_real = t.startswith("cargo-zisk") or t.startswith("ziskemu")
    if real is False:
        return None if named_real else ("fake" if t == "fake" else None)
    return "real" if named_real and b != "mock" else None


PROOF_STAGES = ("leaf", "fold", "wrap", "calldata", "settle")  # witness makes no proof


def global_kind(rows, fallback):
    """MOCK, REAL, FAKE or MIXED over the proof stages of the given rows."""
    kinds = {sd.get("kind") for r in rows for n, sd in r["stages"].items() if n in PROOF_STAGES} - {None}
    if not kinds:
        kinds = {stage_kind(fallback, None)} - {None}
    return None if not kinds else "MIXED" if len(kinds) > 1 else kinds.pop().upper()


def median(xs):
    xs = sorted(xs)
    if not xs:
        return None
    m = len(xs) // 2
    return xs[m] if len(xs) % 2 else (xs[m - 1] + xs[m]) / 2


def p90(xs):
    xs = sorted(xs)
    return xs[max(0, math.ceil(0.9 * len(xs)) - 1)] if xs else None  # nearest rank


def proof_stats(rows):
    """Per backend kind: leaf time median and p90, proof sizes, calldata bytes, settle gas (medians)."""
    acc = {}

    def add(sd, key, v):
        if sd.get("kind") and num(v) is not None:
            acc.setdefault(sd["kind"], collections.defaultdict(list))[key].append(v)
    for r in rows:
        for n in ("leaf", "fold", "wrap"):
            sd = r["stages"].get(n)
            if sd and sd.get("status") == "done":
                add(sd, n + "Ms", sd["proveMs"] if num(sd.get("proveMs")) is not None else sd.get("durationMs"))
                add(sd, n + "Bytes", sd.get("proofBytes"))
                if sd.get("kind") and sd.get("tool"):
                    acc.setdefault(sd["kind"], collections.defaultdict(list))["tools"].append(sd["tool"])
        for n, key, v in (("calldata", "calldataBytes", r.get("calldataBytes")), ("settle", "settleGas", r.get("settleGas"))):
            sd = r["stages"].get(n)
            if sd and sd.get("status") == "done":
                add(sd, key, v)
    out = []
    for kind in ("real", "fake", "mock"):
        a = acc.get(kind)
        if not a:
            continue
        rnd = lambda v: round(v) if v is not None else None
        out.append(dict(backend=kind, tools=sorted(set(a["tools"]))[:4], leafProofs=len(a["leafMs"]),
                        leafMsMedian=rnd(median(a["leafMs"])), leafMsP90=rnd(p90(a["leafMs"])),
                        leafBytesMedian=rnd(median(a["leafBytes"])), foldMsMedian=rnd(median(a["foldMs"])),
                        foldBytesMedian=rnd(median(a["foldBytes"])), wrapMsMedian=rnd(median(a["wrapMs"])),
                        wrapBytesMedian=rnd(median(a["wrapBytes"])), calldataBytesMedian=rnd(median(a["calldataBytes"])),
                        settleGasMedian=rnd(median(a["settleGas"]))))
    return out


def hardware_info(status, ids):
    """Header line from status.json hardware, else the events' hardwareId values."""
    hw = (status or {}).get("hardware")
    if isinstance(hw, dict):
        parts = [clean(hw.get("hostname"), 40)]
        cpu = clean(hw.get("cpuModel"), 60)
        if cpu:
            parts.append(cpu + (f" x{int(hw['cpuCores'])} cores" if num(hw.get("cpuCores")) is not None else ""))
        if num(hw.get("memGiB")) is not None:
            parts.append(f"{round(hw['memGiB'])} GiB RAM")
        gpus = collections.Counter()
        for g in hw["gpus"] if isinstance(hw.get("gpus"), list) else []:
            if isinstance(g, dict) and clean(g.get("model")):
                gpus[clean(g["model"], 60) + (f" ({int(g['memMiB'])} MiB)" if num(g.get("memMiB")) is not None else "")] += 1
        parts = [p for p in parts if p] + [f"{m} x{c}" for m, c in gpus.items()]
        if parts and not gpus and isinstance(hw.get("gpus"), list):
            parts.append("no GPU")
        parts += [("CUDA " + clean(hw["cuda"], 20)) if clean(hw.get("cuda")) else None, ("ZisK " + clean(hw["zisk"], 40)) if clean(hw.get("zisk")) else None]
        parts = [p for p in parts if p]
        url = clean((status or {}).get("proverUrl") or hw.get("proverUrl"), 60)
        if parts and url:
            parts.append("remote prover via " + url)
        if parts:
            return dict(source="status.json", line=" · ".join(parts), ids=ids[:4], remote=url)
    if ids:
        return dict(source="events", line=" · ".join(ids[:3]), ids=ids[:4])
    return dict(source=None, line="unknown", ids=[])


def parse_ts(s):
    try:
        m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?", s)
        return timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + (float(m.group(2)) if m.group(2) else 0.0)
    except (ValueError, TypeError, AttributeError):
        return None


def rpc(url, method, params, timeout=RPC_TIMEOUT_S):
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.loads(r.read(1 << 20))
    return d.get("result") if isinstance(d, dict) else None


def http_json(url, timeout=RPC_TIMEOUT_S):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read(1 << 20))


def read_json(path):
    try:
        with open(path, "rb") as f:
            d = json.loads(f.read(1 << 20))
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def read_tail(path, span):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - span))
            data = f.read()
    except OSError:
        return None
    lines = data.split(b"\n")
    if size > span:
        lines = lines[1:]
    if lines and not data.endswith(b"\n"):
        lines = lines[:-1]  # a line still being written
    return lines


class Events:
    """Per-range rows from the events tail."""

    def __init__(self, path):
        self.path, self.sig, self.val = path, None, None

    def get(self):
        try:
            st = os.stat(self.path)
        except OSError:
            self.sig = self.val = None
            return None
        sig = (st.st_ino, st.st_size, st.st_mtime_ns)
        if sig != self.sig:
            lines = read_tail(self.path, TAIL_BYTES)
            self.val = None if lines is None else self.build(lines)
            self.sig = sig
        return self.val

    @staticmethod
    def build(lines):
        rows, order, fails, loops, first_ts = {}, [], [], [], None
        tips, reorgs, hw = {}, 0, {}
        for raw in lines:
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(e, dict) or e.get("v") != 1:
                continue
            stage, status, ts = e.get("stage"), e.get("status"), parse_ts(e.get("ts") or "")
            if ts is None or not isinstance(stage, str) or not isinstance(status, str):
                continue
            first_ts = ts if first_ts is None else first_ts
            if clean(e.get("hardwareId")):
                hw.pop(clean(e["hardwareId"]), None)
                hw[clean(e["hardwareId"])] = ts
            if stage == "loop":
                loops.append(dict(ts=ts, status=scrub(status, 40), message=scrub(e.get("message", ""), 300)))
                continue
            if stage == "block":
                reorgs += Events.tip_event(tips, e, status, ts)
                if status == "failed" and num(e.get("block")) is not None:
                    fails.append(dict(ts=ts, range=str(int(e["block"])), stage="block", attempt=1, error=scrub(e.get("error", ""))))
                continue
            rng, att = e.get("range"), num(e.get("attempt")) or 1
            frm, to = num(e.get("from")), num(e.get("to"))
            if not isinstance(rng, str) or frm is None or to is None or (stage not in STAGES and stage != "range"):
                continue
            key = (rng, int(att))
            r = rows.get(key)
            if r is None:
                r = rows[key] = dict(range=scrub(rng, 40), frm=int(frm), to=int(to), attempt=int(att), stages={}, status="running",
                                     blocks=None, txs=None, gas=None, stepsTotal=None, stepsPerBlock=None, settleGas=None,
                                     txHash=None, totalMs=None, failedStage=None, error=None, ts=ts, startTs=ts, backend=clean(e.get("backend"), 20),
                                     calldataBytes=None, lagBlocks=None, lagSeconds=None)
                order.append(key)
            r["ts"] = max(r["ts"], ts)
            if num(e.get("lagBlocks")) is not None:
                r["lagBlocks"], r["lagSeconds"] = e["lagBlocks"], num(e.get("lagSeconds"))
            r["startTs"] = min(r["startTs"], ts)
            if stage == "range":
                if status == "done":
                    r["status"] = "done"
                    r["totalMs"] = num(e.get("totalMs"))
                    r["txHash"] = e.get("txHash") if isinstance(e.get("txHash"), str) else r["txHash"]
                    for k, f in (("blocks", "blocks"), ("txs", "txs"), ("gas", "gasUsed"), ("stepsTotal", "stepsTotal")):
                        if num(e.get(f)) is not None:
                            r[k] = e[f]
                    d = e.get("durations")
                    if isinstance(d, dict):
                        for s_, ms in d.items():
                            if s_ in STAGES and size(ms) is not None:
                                r["stages"].setdefault(s_, {}).update(status="done", durationMs=ms)
                elif status == "failed":
                    r["status"] = "failed"
                    r["failedStage"] = scrub(e.get("failedStage", ""), 20) or None
                    r["error"] = scrub(e.get("error", ""))
                continue
            sd = r["stages"].setdefault(stage, {})
            for k in ("backend", "tool", "hardwareId", "remoteJob", "prover"):
                if clean(e.get(k)):
                    sd[k] = clean(e[k])
            if isinstance(e.get("real"), bool):
                sd["real"] = e["real"]
            if num(e.get("gpu")) is not None:
                sd["gpu"] = int(e["gpu"])
            if isinstance(e.get("remoteStageMs"), dict):
                rs = {clean(k, 20): v for k, v in e["remoteStageMs"].items() if clean(k) and size(v) is not None}
                if rs:
                    sd["remoteStageMs"] = rs
            if status == "running":
                sd.update(status="running", startTs=ts)
                for k in ("durationMs", "proveMs", "proofBytes"):
                    sd.pop(k, None)
            elif status in ("done", "failed"):
                sd.update(status=status, endTs=ts)
                for k in ("durationMs", "proveMs", "proofBytes"):
                    if size(e.get(k)) is not None:
                        sd[k] = e[k]
                if status == "failed":
                    r["status"] = "failed"
                    r["failedStage"] = stage
                    r["error"] = scrub(e.get("error", ""))
                    fails.append(dict(ts=ts, range=r["range"], stage=stage, attempt=r["attempt"], error=r["error"]))
                else:
                    if stage == "witness":
                        for k, f in (("blocks", "blocks"), ("txs", "txs"), ("gas", "gasUsed")):
                            if num(e.get(f)) is not None:
                                r[k] = e[f]
                    elif stage == "leaf":
                        if num(e.get("stepsTotal")) is not None:
                            r["stepsTotal"] = e["stepsTotal"]
                        if r["blocks"] is None and num(e.get("blocks")) is not None:
                            r["blocks"] = e["blocks"]
                    elif stage == "calldata":
                        r["calldataBytes"] = size(e.get("calldataBytes"))
                    elif stage == "settle":
                        r["settleGas"] = num(e.get("settleGas"))
                        if isinstance(e.get("txHash"), str):
                            r["txHash"] = e["txHash"]
                        r["settledTs"] = ts
        return dict(rows=[rows[k] for k in order], fails=fails, loops=loops, first_ts=first_ts, tips=list(tips.values()), reorgs=reorgs,
                    hardwareIds=sorted(hw, key=lambda k: -hw[k]))

    @staticmethod
    def tip_event(tips, e, status, ts):
        """Folds a block event; returns 1 on reorg."""
        blk = num(e.get("block"))
        h = e.get("hash") if isinstance(e.get("hash"), str) and HEX32.match(e["hash"]) else None
        if blk is None or status not in ("running", "proven", "failed", "reorged"):
            return 0
        key = (int(blk), h if status != "reorged" else (e.get("oldHash") if isinstance(e.get("oldHash"), str) else h))
        t = tips.get(key)
        if t is None and key[1] is not None and status != "reorged" and (key[0], None) in tips:
            t = tips[key] = tips.pop((key[0], None))  # running line had no hash
            t["hash"] = key[1]
        if t is None:
            t = tips[key] = dict(block=int(blk), hash=key[1], txs=None, gas=None, steps=None, ms=None, status=status, ts=ts, error=None, newHash=None,
                                 proveMs=None, proofBlocks=None, proofFirst=None, proofLast=None, proofProveMs=None)
        t["ts"] = max(t["ts"], ts)
        t["status"] = status
        for k, f in (("txs", "txs"), ("gas", "gasUsed"), ("steps", "steps"), ("ms", "durationMs"), ("proveMs", "proveMs"),
                     ("proofBlocks", "proofBlocks"), ("proofFirst", "proofFirst"), ("proofLast", "proofLast"), ("proofProveMs", "proofProveMs")):
            if num(e.get(f)) is not None:
                t[k] = e[f]
        if status == "failed":
            t["error"] = scrub(e.get("error", ""), 300)
        if status == "reorged":
            t["newHash"] = h
            return 1
        return 0


def fin_row(r, inflight_keys, status_ts):
    blocks = r["blocks"] if r["blocks"] is not None else r["to"] - r["frm"] + 1
    spb = round(r["stepsTotal"] / blocks) if r["stepsTotal"] is not None and blocks else None
    status = r["status"]
    if (status == "running" and inflight_keys is not None and status_ts is not None
            and (r["range"], r["attempt"]) not in inflight_keys and status_ts - r["ts"] > GRACE_S):
        status = "interrupted"
    stages = {}
    for s_, d in r["stages"].items():
        sd = stages[s_] = {k: v for k, v in d.items() if k in ("status", "durationMs", "startTs", "proveMs", "proofBytes", "tool", "hardwareId", "prover",
                                                                      "remoteJob", "gpu", "remoteStageMs")}
        sd["kind"] = stage_kind(d.get("backend") or r["backend"], d.get("tool"), d.get("real"))
    if "witness" in stages:
        stages["witness"]["kind"] = stages.get("leaf", {}).get("kind")  # witness has no tool of its own
    tx = r["txHash"] if isinstance(r["txHash"], str) and HEX32.match(r["txHash"]) else None
    return dict(range=r["range"], from_=r["frm"], to=r["to"], blocks=blocks, txs=r["txs"], gas=r["gas"], stepsPerBlock=spb,
                stages=stages, totalMs=r["totalMs"], status=status, attempt=r["attempt"], txHash=tx, settleGas=r["settleGas"],
                failedStage=r["failedStage"], error=r["error"], ts=r["ts"], backend=r["backend"], calldataBytes=r["calldataBytes"],
                lagBlocks=r.get("lagBlocks"), lagSeconds=r.get("lagSeconds"))


class Collector:
    def __init__(self, cfg):
        self.cfg = cfg
        self.events = Events(os.path.join(cfg["live_dir"], "events.jsonl"))
        self.lock = threading.Lock()
        self.t, self.v = 0.0, dict(buildError=["starting"])
        self.all_rows = []
        self.blk = collections.OrderedDict()  # block to timestamp cache
        self.lags = collections.deque()  # (time, settled lag)
        self.obs = collections.deque()  # (time, node head)
        self.changed = time.time()
        self.last_chain = None
        self.pool = ThreadPoolExecutor(max_workers=6)

    def start(self):
        self.refresh()
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            time.sleep(CACHE_S)
            self.refresh()

    def refresh(self):
        try:
            v, rows = self.build()
        except Exception as e:  # last resort
            print("build:", scrub(e), file=sys.stderr, flush=True)
            v, rows = dict(self.v, buildError=["build: " + scrub(e, 120)]), self.all_rows
        with self.lock:
            self.v, self.all_rows, self.t = v, rows, time.time()

    def get(self):
        with self.lock:
            return dict(self.v, snapshotAgeS=round(time.time() - self.t, 1) if self.t else None)

    def rows(self, limit):
        with self.lock:
            return self.all_rows[:limit]

    def block_ts(self, n):
        if n in self.blk:
            return self.blk[n]
        b = rpc(self.cfg["erigon_rpc"], "eth_getBlockByNumber", [hex(n), False])
        ts = int(b["timestamp"], 16) if isinstance(b, dict) and "timestamp" in b else None
        if ts is not None:
            self.blk[n] = ts
            while len(self.blk) > 64:
                self.blk.popitem(last=False)
        return ts

    def lag_growing(self, now, lag):
        if lag is None:
            return False
        self.lags.append((now, lag))
        while self.lags and now - self.lags[0][0] > 600:
            self.lags.popleft()
        if now - self.lags[0][0] < 480:
            return False
        mid = now - 300
        old = [l for t, l in self.lags if t < mid]
        new = [l for t, l in self.lags if t >= mid]
        return bool(old and new) and min(new) - min(old) >= 2

    def chain(self):
        """Node tip; Erigon only with --erigon-rpc."""
        out = dict(available=False)
        try:
            cp = http_json(self.cfg["node_url"].rstrip("/") + "/checkpoint")
            head = int(num(cp["head"]))
            now = time.time()
            if not self.obs or self.obs[-1][1] != head:
                self.changed = now
            self.obs.append((now, head))
            while now - self.obs[0][0] > 600:
                self.obs.popleft()
            out.update(available=True, tip=head, tipSince=round(now - self.changed, 1),
                       tipHash=cp.get("block_hash") if isinstance(cp.get("block_hash"), str) and HEX32.match(cp["block_hash"]) else None,
                       stateRoot=cp.get("state_root") if isinstance(cp.get("state_root"), str) and HEX32.match(cp["state_root"]) else None,
                       retentionFrom=int(num(cp["retention_from"])) if num(cp.get("retention_from")) is not None else None)
        except Exception:
            if self.last_chain and time.time() - self.last_chain[0] < 12:  # ride over one slow call
                return dict(self.last_chain[1], tipSince=round(time.time() - self.changed, 1))
            return out
        (t0, h0), (t1, h1) = self.obs[0], self.obs[-1]
        if h1 - h0 >= 5 and t1 - t0 >= 60:
            out.update(blockTimeS=round((t1 - t0) / (h1 - h0), 2), ratePerMin=round(60 * (h1 - h0) / (t1 - t0), 2), rateSource="node")
        if self.cfg["erigon_rpc"]:
            try:
                tip_ts = self.block_ts(h1)
                old = self.block_ts(h1 - RATE_SPAN)
                if tip_ts is not None and old is not None and tip_ts > old:
                    out.update(blockTimeS=round((tip_ts - old) / RATE_SPAN, 2), ratePerMin=round(RATE_SPAN * 60 / (tip_ts - old), 2), rateSource="erigon")
            except Exception:
                pass
        self.last_chain = (time.time(), out)
        return out

    def settlement(self, status, dep):
        out = dict(available=False)
        sc = (status or {}).get("settleChain")
        if isinstance(sc, str) and sc not in ("", "anvil"):  # remote RPC: the loop's own contract read
            n = num(status.get("settledTerminal"))
            h = status.get("settledTerminalHash")
            return dict(available=n is not None, number=int(n) if n is not None else None, chain=clean(sc, 20),
                        hash=h if isinstance(h, str) and HEX32.match(h) else None)
        addr = (status or {}).get("rangeVerifier") or (dep or {}).get("rangeVerifier")
        url = (status or {}).get("anvilRpc") or (dep or {}).get("rpc")
        if not (isinstance(addr, str) and HEXADDR.match(addr) and isinstance(url, str) and LOOPBACK.match(url)):
            return out
        try:
            n = rpc(url, "eth_call", [{"to": addr, "data": SEL_NUMBER}, "latest"])
            h = rpc(url, "eth_call", [{"to": addr, "data": SEL_HASH}, "latest"])
            out.update(available=True, number=int(n, 16), hash=h if isinstance(h, str) and HEX32.match(h) else None)
        except Exception:
            out["unreachable"] = True
        return out

    def build(self):
        now = time.time()
        cfg, errs = self.cfg, []

        def sect(name, fn, default):
            try:
                return fn()
            except Exception as e:
                errs.append(f"{name}: {scrub(e, 120)}")
                return default

        live = cfg["live_dir"]
        status = sect("status.json", lambda: read_json(os.path.join(live, "status.json")), None)
        dep = sect("deployment.json", lambda: read_json(os.path.join(live, "deployment.json")), None)
        ev = sect("events.jsonl", self.events.get, None)
        deadline = time.time() + TOTAL_S
        futs = dict(settle=self.pool.submit(self.settlement, status, dep), chain=self.pool.submit(self.chain))
        got = {}
        for k, f in futs.items():
            try:
                got[k] = f.result(timeout=max(0.05, deadline - time.time()))
            except Exception:
                got[k] = dict(available=False)
                errs.append(f"{k}: timed out")
        settle, chain = got["settle"], got["chain"]
        if not chain["available"]:
            errs.append("node /checkpoint unreachable")
        if settle.get("unreachable"):
            errs.append("anvil unreachable")
        sn = settle.get("number") if settle["available"] else None
        sts = None
        if sn is not None and chain["available"] and cfg["erigon_rpc"]:
            sts = sect("settled block time (Erigon)", lambda: self.block_ts(sn), None)

        status_ts = parse_ts((status or {}).get("updatedAt") or "")
        inflight_keys = None
        if status is not None and isinstance(status.get("inFlight"), list):
            inflight_keys = {(f["range"], int(num(f.get("attempt")) or 1)) for f in status["inFlight"] if isinstance(f, dict) and isinstance(f.get("range"), str)}

        def mk_rows():
            return sorted((fin_row(r, inflight_keys, status_ts) for r in ev["rows"]), key=lambda r: -r["ts"])[:500] if ev else []
        rows = sect("ranges", mk_rows, [])
        by_key = {(r["range"], r["attempt"]): r for r in rows}

        def mk_infl():
            infl = []
            for f in (status or {}).get("inFlight") or []:
                if not isinstance(f, dict) or not isinstance(f.get("range"), str):
                    continue
                key = (f["range"], int(num(f.get("attempt")) or 1))
                r = by_key.get(key)
                since = parse_ts(f.get("since") or "")
                frm, _, to = f["range"].partition("-")
                infl.append(dict(range=scrub(f["range"], 40), stage=scrub(f.get("stage", ""), 20), attempt=key[1],
                                 elapsedS=round(now - since, 1) if since else None, stages=r["stages"] if r else {},
                                 from_=int(frm) if frm.isdigit() else None, to=int(to) if to.isdigit() else None,
                                 blocks=r["blocks"] if r else None))
            return infl
        infl = sect("in flight", mk_infl, [])

        def mk_thr():
            done = sorted((r for r in rows if r["status"] == "done"), key=lambda r: r["ts"])
            windows = {}
            t0 = ev["first_ts"] if ev and ev["first_ts"] else now
            for w in (10, 60):
                cut = now - w * 60
                blocks = sum(r["blocks"] for r in done if r["ts"] >= cut)
                span = max(60.0, min(w * 60, now - t0))  # young logs count from first event
                windows[f"settled{w}"] = round(blocks / (span / 60), 2) if ev else None
            last50 = done[-50:]
            tot = [r["totalMs"] for r in last50 if r["totalMs"] is not None]
            steps = sum(r["stepsPerBlock"] * r["blocks"] for r in last50 if r["stepsPerBlock"] is not None)
            sblocks = sum(r["blocks"] for r in last50 if r["stepsPerBlock"] is not None)
            return dict(windows, chainRate=chain.get("ratePerMin"), avgRangeS=round(sum(tot) / len(tot) / 1000, 1) if tot else None,
                        avgStepsPerBlock=round(steps / sblocks) if sblocks else None)
        thr = sect("throughput", mk_thr, {})

        def mk_tip():
            if not ev:
                return dict(blocks=[], reorgs=0, provenMax=None)
            ts_ = sorted(ev["tips"], key=lambda t: (-t["ts"], -t["block"]))
            proven_max = max((t["block"] for t in ev["tips"] if t["status"] == "proven"), default=None)
            latest = {}
            for t in sorted((t for t in ev["tips"] if t["status"] == "proven"), key=lambda t: t["ts"]):
                latest[t["block"]] = t
            trend = [[t["block"], t["steps"], t["ms"]] for _, t in sorted(latest.items())[-200:]]
            st_ = [x[1] for x in trend if x[1] is not None]
            ms_ = [x[2] for x in trend if x[2] is not None]
            return dict(blocks=ts_[:30], reorgs=ev["reorgs"], provenMax=proven_max, trend=trend,
                        avgSteps=round(sum(st_) / len(st_)) if st_ else None, avgMs=round(sum(ms_) / len(ms_)) if ms_ else None)
        loop_proven = num((status or {}).get("provenHead"))
        tip = sect("tip proving", mk_tip, dict(blocks=[], reorgs=0, provenMax=None))
        proven = sect("proven", lambda: (loop_proven if loop_proven is not None else tip["provenMax"]) if (loop_proven is not None or tip["provenMax"] is not None) else max((r["to"] for r in rows if r["status"] == "done" or r["stages"].get("calldata", {}).get("status") == "done"), default=None), None)
        lag = dict(blocks=chain["tip"] - sn if sn is not None and chain["available"] else None,
                   seconds=round(now - sts) if sts is not None else None,
                   provenBlocks=chain["tip"] - proven if proven is not None and chain["available"] else None)
        if lag["seconds"] is None and lag["blocks"] is not None and chain.get("blockTimeS"):
            lag.update(seconds=round(lag["blocks"] * chain["blockTimeS"]), estimated=True)
        own_behind = sect("lag check", lambda: self.lag_growing(now, lag["blocks"]), False)

        def mk_loop():
            if status is None:
                return dict(available=False)
            stat_age = round(now - status_ts, 1) if status_ts else None
            return dict(available=True, ageS=stat_age, stale=stat_age is None or stat_age > STALE_S, state=scrub(status.get("state", ""), 30),
                        lastError=scrub(status["lastError"]) if status.get("lastError") else None,
                        witnessSource=scrub(status.get("witnessSource", ""), 20), rangeSize=num(status.get("rangeSize")),
                        depth=num(status.get("depth")), parallel=num(status.get("parallel")), nextFrom=num(status.get("nextFrom")),
                        chain=scrub(status.get("chain", ""), 40) or None, chainId=num(status.get("chainId")),
                        elfSha256=scrub(status.get("elfSha256", ""), 64) or None, witnessUrl=scrub(status.get("witnessUrl", ""), 80) or None,
                        perBlockMs=num(status.get("perBlockMs")), loopBlockTimeS=num(status.get("chainBlockTimeS")),
                        provenHead=num(status.get("provenHead")), settleDepth=num(status.get("settleDepth")), reorgs=num(status.get("reorgs")),
                        provenLag=num(status.get("provenLag")), settledLag=num(status.get("settledLag")),
                        settleHalted=status.get("settleHalted") is True,
                        settleHaltReason=scrub(status["settleHaltReason"], 300) if status.get("settleHaltReason") else None,
                        sources={scrub(k, 24): scrub(v, 24) for k, v in list(status["sources"].items())[:12]} if isinstance(status.get("sources"), dict) else None,
                        behind=status.get("behind") is True, behindReason=scrub(status["behindReason"], 300) if status.get("behindReason") else None,
                        rangeVerifier=status.get("rangeVerifier") if isinstance(status.get("rangeVerifier"), str) and HEXADDR.match(status["rangeVerifier"]) else None)
        loop = sect("loop status", mk_loop, dict(available=False))
        backend = (status or {}).get("backend") or (dep or {}).get("backend") or (rows[0]["backend"] if rows else None)
        backend = scrub(backend, 20) if isinstance(backend, str) and backend else None
        kind = sect("backend kind", lambda: global_kind(rows[:50], backend), None)
        stats = sect("proof stats", lambda: proof_stats(rows), [])
        hardware = sect("hardware", lambda: hardware_info(status, ev["hardwareIds"] if ev else []), dict(source=None, line="unknown", ids=[]))
        fails = sect("failures", lambda: sorted(ev["fails"], key=lambda f: -f["ts"])[:20] if ev else [], [])
        loops = sect("loop events", lambda: sorted(ev["loops"], key=lambda f: -f["ts"])[:10] if ev else [], [])
        v = dict(now=now, network=cfg["network"], backend=backend, backendKind=kind, ownBehind=own_behind, mock=kind == "MOCK",
                 proofStats=stats, hardware=hardware,
                 nodeDashboardPort=cfg["node_dashboard_port"], erigon=bool(cfg["erigon_rpc"]), chain=chain, settled=dict(settle, ts=sts),
                 proven=proven, tip=tip, lag=lag, throughput=thr, loop=loop, inFlight=infl, ranges=rows[:50], failures=fails,
                 loopEvents=loops, stages=list(STAGES), events=dict(available=ev is not None, count=len(rows)),
                 buildError=errs)
        return v, rows


def host_of(h):
    h = (h or "").strip().lower()
    if h.startswith("["):
        return h[:h.find("]") + 1]
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def make_handler(cfg, col):
    class Handler(BaseHTTPRequestHandler):
        server_version = "dashboard"
        sys_version = ""
        timeout = 30

        def deny(self, code, allow=None):
            self.send_response(code)
            if allow:
                self.send_header("Allow", allow)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            if host_of(self.headers.get("Host")) not in cfg["allowed_hosts"]:
                return self.deny(403)
            u = urlparse(self.path)
            qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path in ("/api", "/api/"):
                body, ctype = json.dumps(col.get()).encode(), "application/json"
            elif u.path == "/api/events":
                try:
                    lim = min(500, max(1, int(qs.get("limit", 50))))
                except ValueError:
                    lim = 50
                body, ctype = json.dumps(col.rows(lim)).encode(), "application/json"
            elif u.path in ("/", "/index.html"):
                try:
                    with open(os.path.join(HERE, "proving.html"), "rb") as f:  # read per request
                        body, ctype = f.read(), "text/html; charset=utf-8"
                except OSError:
                    return self.deny(404)
            else:
                return self.deny(404)
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def other(self):
            self.deny(405, "GET")

        def __getattr__(self, name):  # 405 for every method but GET
            if name.startswith("do_"):
                return self.other
            raise AttributeError(name)

        def log_message(self, *a):
            pass

    return Handler


def refuse_unspecified(b):
    try:
        infos = socket.getaddrinfo(b, None, type=socket.SOCK_STREAM) if b else []
    except socket.gaierror as e:
        sys.exit(f"cannot resolve bind address {b!r}: {e}")
    if not infos or any(ipaddress.ip_address(i[4][0].split("%")[0]).is_unspecified for i in infos):
        sys.exit(f"refusing wildcard bind address {b!r}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--live-dir", required=True, help="the loop's live directory (events.jsonl, status.json, deployment.json)")
    ap.add_argument("--erigon-rpc", default="", help="optional Erigon RPC for block timestamps; items from it are labelled (Erigon)")
    ap.add_argument("--node-url", default="http://127.0.0.1:18572")
    ap.add_argument("--bind", action="append", default=[], help="address to listen on (repeatable; never a wildcard)")
    ap.add_argument("--port", type=int, default=8591)
    ap.add_argument("--allowed-host", action="append", default=[])
    ap.add_argument("--network", default="", help="label used until status.json names the chain")
    ap.add_argument("--node-dashboard-port", type=int, default=8590, help="port of the node dashboard linked in the header")
    a = ap.parse_args()
    binds = a.bind or ["127.0.0.1"]
    binds = [b[1:-1] if b.startswith("[") and b.endswith("]") else b for b in binds]
    for b in binds:
        refuse_unspecified(b)
    cfg = dict(live_dir=a.live_dir, erigon_rpc=a.erigon_rpc, node_url=a.node_url, port=a.port, network=a.network,
               node_dashboard_port=a.node_dashboard_port,
               allowed_hosts={host_of(h) for h in ["127.0.0.1", "localhost", "[::1]"] + binds + a.allowed_host})
    col = Collector(cfg)
    col.start()
    servers = []
    for b in dict.fromkeys(binds):
        try:
            servers.append(ThreadingHTTPServer((b, a.port), make_handler(cfg, col)))
        except OSError as e:
            sys.exit(f"cannot bind {b}:{a.port}: {e.strerror}")
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("proving_dashboard: " + " ".join(f"http://{b}:{a.port}/" for b in dict.fromkeys(binds)), flush=True)
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
