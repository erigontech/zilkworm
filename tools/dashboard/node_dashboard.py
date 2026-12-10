#!/usr/bin/env python3
"""Read-only dashboard for a zilkworm-node: terminal view or a local web page. See README.md."""
import argparse, calendar, collections, datetime, importlib.util, json, math, os, re, shutil, subprocess, sys, threading, time, urllib.request
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

BAD = re.compile(rb'"newPayload":"INVALID"|root mismatch|Segmentation|terminate called|Assertion')
FOLLOW_MS = 12000  # a block that arrived later than one slot is catch-up, not head-following
KEEP = 600
STALL_MIN = 3  # this many late blocks in a row = a stall (node down, restart, catch-up)
WARM_N = 50  # head-following blocks after a stall run on cold caches; kept out of the averages
BAD_TTL_S = 1800  # error lines older than this stop counting
SKIP_PHASES = {"payload", "pipeline", "parts", "untimed", "note_post_us"}
POOL_KV = re.compile(r"(\w+)=(\d+)")
CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
NAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]*$")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import prom_metrics  # noqa: E402
import public_mode  # noqa: E402


def num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def clean(t):
    return CTRL.sub("?", str(t))


def q(xs, p):
    """Nearest rank: value number ceil(p/100 * n) of the sorted values."""
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, max(0, math.ceil(p / 100 * len(s)) - 1))]


class Feed:
    """Incremental reader of the node log: keeps the last KEEP VALID blocks and the bad lines."""

    def __init__(self, log, seed=32 << 20):
        self.log, self.seed = log, seed
        self.rows = collections.OrderedDict()
        self.bad = collections.deque(maxlen=20)  # (wall time, hh:mm:ssZ, line), live lines only
        self.status = collections.Counter()
        self.pool = None  # last "txpool pending=..." status line: {key: int, "t": wall time}
        self.version = None  # the node's startup {"zilkworm": "<version>"} line
        self.off = self.ino = None
        self.lock = threading.Lock()

    def poll(self):
        try:
            stt = os.stat(self.log)
        except OSError:
            return
        seeding = self.off is None or stt.st_ino != self.ino or stt.st_size < self.off
        if seeding:
            self.ino, self.off = stt.st_ino, max(0, stt.st_size - self.seed)
        if stt.st_size <= self.off:
            return
        try:
            with open(self.log, "rb") as f:
                f.seek(self.off)
                if seeding and self.off > 0:
                    f.readline()  # drop the partial first line
                start = f.tell()
                data = f.read(stt.st_size - start)
        except OSError:
            return
        cut = data.rfind(b"\n")
        if cut < 0:
            return
        self.off = start + cut + 1
        with self.lock:
            for raw in data[:cut].split(b"\n"):
                self._line(raw, live=not seeding)

    def _line(self, raw, live):
        if live and BAD.search(raw):
            self.bad.append((time.time(), time.strftime("%H:%M:%SZ", time.gmtime()), raw.decode(errors="replace").strip()[:240]))
        i = raw.find(b'{"zilkworm":')
        if i >= 0:
            try:
                d = json.loads(raw[i:])
            except ValueError:
                d = None
            if isinstance(d, dict) and isinstance(d.get("zilkworm"), str):
                self.version = d["zilkworm"]
            return
        i = raw.find(b'{"newPayload":')
        if i < 0:
            j = raw.find(b"txpool pending=")
            if j >= 0:
                kv = dict(m.groups() for m in POOL_KV.finditer(raw[j + 7:].split(b"  prewarm")[0].decode(errors="replace")))
                self.pool = dict({k: int(v) for k, v in kv.items()}, t=time.time())
            return
        try:
            d = json.loads(raw[i:])
        except ValueError:
            return
        if not isinstance(d, dict):
            return
        st_ = d.get("newPayload")
        if not isinstance(st_, str):
            return
        self.status[st_] += 1
        us = d.get("us")
        if st_ != "VALID" or not isinstance(us, dict):
            return
        vals = [num(d.get("block")), num(d.get("arrival_lag_ms", 0)), num(d.get("gas", 0)), num(d.get("txs", 0)), num(us.get("payload"))]
        if None in vals:
            return
        block, lag, gas, txs, pay = vals
        mf, io = d.get("majflt"), d.get("io")  # majflt.total: page-cache faults in the block; io.rbytes: disk bytes read
        r = dict(block=block, lag=lag, gas=gas, txs=txs, pay=pay / 1000,
                 flt=num(mf.get("total")) if isinstance(mf, dict) else None,
                 rd=num(io.get("rbytes")) if isinstance(io, dict) else None,
                 hits=num(d.get("pool_hits")), warmed=num(d.get("pool_warmed")),
                 ph={k: v / 1000 for k, v in us.items() if num(v) is not None and k not in SKIP_PHASES})
        self.rows[r["block"]] = r
        self.rows.move_to_end(r["block"])
        while len(self.rows) > KEEP:
            self.rows.popitem(last=False)


def win(rs):
    if not rs:
        return None
    pay = [r["pay"] for r in rs]
    gas = sum(r["gas"] for r in rs)
    tot = sum(pay)
    return dict(n=len(rs), first=rs[0]["block"], last=rs[-1]["block"],
                mgas_s=round(gas / 1e6 / (tot / 1000), 1) if tot else None,  # sum(gas) / sum(payload time)
                mean=round(tot / len(pay), 1), p50=round(q(pay, 50), 1), p90=round(q(pay, 90), 1), p95=round(q(pay, 95), 1),
                p99=round(q(pay, 99), 1), mgas_blk=round(gas / 1e6 / len(rs), 1))


def split(allr):
    """(steady, warm, stalls, warm_left): following blocks outside / inside a post-stall warm-up, stalls as [first, blocks, s]."""
    steady, warm, stalls, run, left, prev = [], [], [], [], 0, None
    for r in sorted(allr, key=lambda r: r["block"]):
        gap = r["block"] - prev - 1 if prev is not None and r["block"] > prev + 1 else 0
        prev = r["block"]
        if gap:
            stalls.append([r["block"] - gap, gap, gap * 12])
            left, run = WARM_N, []
        if r["lag"] >= FOLLOW_MS:
            run.append(r)
            continue
        if len(run) >= STALL_MIN:
            stalls.append([run[0]["block"], len(run), round(max(x["lag"] for x in run) / 1000)])
            left = WARM_N
        run = []
        if left:
            warm.append(r)
            left -= 1
        else:
            steady.append(r)
    if len(run) >= STALL_MIN:
        stalls.append([run[0]["block"], len(run), round(max(x["lag"] for x in run) / 1000)])
    return steady, warm, stalls, left


def proc_age(cid):
    """Seconds since the container's youngest process started (z6m_node under the runner shell); None if unknown."""
    try:
        with open(f"/sys/fs/cgroup/system.slice/docker-{cid}.scope/cgroup.procs") as f:
            pids = f.read().split()
        hz, up = os.sysconf("SC_CLK_TCK"), float(open("/proc/uptime").read().split()[0])
        start = max(int(open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[19]) for p in pids)
        return int(up - start / hz)
    except (OSError, ValueError, IndexError):
        return None


def sh(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def _kv(text):
    return {p[0]: int(p[1]) for p in (l.split() for l in text.splitlines()) if len(p) == 2 and p[1].isdigit()}


class Usage:
    """Node container (cgroup v2) and host CPU/memory: sampled every SAMPLE_S, averaged over AVG_S."""

    SAMPLE_S, AVG_S, SERIES_S = 2.0, 60.0, 300.0  # 60 s = five slots

    def __init__(self, container, pid_file=None):
        self.container, self.cg, self.cg_t = container, None, 0
        self.pid_file, self.tck = pid_file, os.sysconf("SC_CLK_TCK")
        self.lock = threading.Lock()
        self.s = collections.deque(maxlen=int(self.AVG_S / self.SAMPLE_S) + 1)  # n+1 samples = n intervals
        self.cpu = collections.deque(maxlen=int(self.SERIES_S / self.SAMPLE_S))  # node CPU % per 2 s interval
        m = re.search(r"^model name\s*:\s*(.+)$", _read("/proc/cpuinfo"), re.M)
        self.model = m and re.sub(r"\((R|TM)\)|\bCPU\b|\s+@.*", "", m.group(1)).split()
        self.model = " ".join(self.model) if self.model else None
        threading.Thread(target=self._run, daemon=True).start()

    def _cgroup(self):
        if not self.container:
            return None
        if time.time() - self.cg_t > 30 or not self.cg or not os.path.isdir(self.cg):  # recreate = new id
            self.cg_t, cid = time.time(), sh("docker", "inspect", "-f", "{{.Id}}", self.container)
            self.cg = next((p for p in (f"/sys/fs/cgroup/system.slice/docker-{cid}.scope", f"/sys/fs/cgroup/docker/{cid}")
                            if cid and os.path.isdir(p)), None)
        return self.cg

    def _sample(self):
        cpu = [int(x) for x in _read("/proc/stat").split("\n", 1)[0].split()[1:9]] or [0]
        mi = {l.split(":")[0]: int(l.split()[1]) << 10 for l in _read("/proc/meminfo").splitlines() if l.split()[1:2]}
        out = dict(t=time.monotonic(), h_busy=sum(cpu) - sum(cpu[3:5]), h_all=sum(cpu),  # idle+iowait = not busy
                   h_used=mi.get("MemTotal", 0) - mi.get("MemAvailable", 0), h_total=mi.get("MemTotal", 0), cg=None)
        cg = self._cgroup()
        if cg:
            st, mx = _kv(_read(cg + "/memory.stat")), _read(cg + "/memory.max").strip()
            out.update(cg=cg, n_usec=_kv(_read(cg + "/cpu.stat")).get("usage_usec"), n_mem=int(_read(cg + "/memory.current") or 0),
                       n_anon=st.get("anon", 0), n_file=st.get("file", 0), n_max=int(mx) if mx.isdigit() else None)
        elif self.pid_file:  # node as a plain process
            pid = _read(self.pid_file).strip()
            st = _read(f"/proc/{pid}/stat").rsplit(")", 1)[-1].split() if pid.isdigit() else []
            vm = {l.split(":")[0]: int(l.split()[1]) << 10 for l in _read(f"/proc/{pid}/status").splitlines()
                  if l.startswith(("VmRSS", "RssAnon", "RssFile", "RssShmem"))} if st else {}
            if len(st) > 13 and vm:
                out.update(cg="pid:" + pid, n_usec=(int(st[11]) + int(st[12])) * 1000000 // self.tck, n_mem=vm.get("VmRSS", 0),
                           n_anon=vm.get("RssAnon", 0), n_file=vm.get("RssFile", 0) + vm.get("RssShmem", 0), n_max=None)
        return out

    def _run(self):
        while True:
            try:
                x = self._sample()
                with self.lock:
                    if self.s and (self.s[-1]["cg"] != x["cg"] or (x["cg"] and (x["n_usec"] or 0) < (self.s[-1]["n_usec"] or 0))):
                        self.s.clear()  # node container replaced: counters restart
                        self.cpu.clear()
                    p = self.s[-1] if self.s else None
                    if p and x["cg"] and x["n_usec"] is not None and p["n_usec"] is not None and x["t"] > p["t"]:
                        self.cpu.append(round(100 * (x["n_usec"] - p["n_usec"]) / 1e6 / (x["t"] - p["t"]), 1))
                    self.s.append(x)
            except Exception as e:
                print("usage:", e, file=sys.stderr)
            time.sleep(self.SAMPLE_S)

    def get(self):
        with self.lock:
            s, series = list(self.s), list(self.cpu)
        if len(s) < 2:
            return None
        a, b, g = s[0], s[-1], 1 << 30
        dt, mean = b["t"] - a["t"], lambda k: sum(x[k] for x in s) / len(s)
        ncpu, hd = os.cpu_count() or 1, b["h_all"] - a["h_all"]
        out = dict(window_s=round(dt), samples=len(s), cores=ncpu, cpu_model=self.model, sample_s=self.SAMPLE_S,
                   host=dict(cpu_pct=round(100 * (b["h_busy"] - a["h_busy"]) / hd, 1) if hd > 0 else None,
                             mem_gib=round(mean("h_used") / g, 1), mem_total_gib=round(b["h_total"] / g, 1)))
        if b["cg"] and b["n_usec"] is not None and a["n_usec"] is not None and dt > 0:
            cores = (b["n_usec"] - a["n_usec"]) / 1e6 / dt
            out["node"] = dict(cpu_pct=round(100 * cores, 1),  # 100% = one core busy
                               mem_gib=round(mean("n_mem") / g, 2), anon_gib=round(mean("n_anon") / g, 2),
                               file_gib=round(mean("n_file") / g, 2), max_gib=round(b["n_max"] / g, 1) if b["n_max"] else None,
                               cpu_series=series)  # last SERIES_S of 2 s samples, oldest first
        return out


def _feed_line(l):
    m = re.match(r"^(\S+Z) (.*)$", l)
    if not m or "received=" not in m.group(2):
        return None
    try:
        t = calendar.timegm(time.strptime(m.group(1)[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None
    return t, {k: int(v) for k, v in POOL_KV.findall(m.group(2))}


class PathSize:
    """Allocated bytes under each disk path (a mount point counts as its filesystem's used space); walked on a thread every WALK_S."""

    WALK_S = 120

    def __init__(self, paths):
        self.paths, self.v, self.lock = dict(paths), {}, threading.Lock()
        threading.Thread(target=self._run, daemon=True).start()

    @staticmethod
    def _walk(top):
        dev, n, stack = os.stat(top).st_dev, 0, [top]
        while stack:
            try:
                with os.scandir(stack.pop()) as it:
                    for e in it:
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if st.st_dev != dev:
                            continue  # stay on this filesystem
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            n += st.st_blocks * 512
            except OSError:
                pass
        return n

    def _run(self):
        while True:
            for name, path in self.paths.items():
                try:
                    b = shutil.disk_usage(path).used if os.path.ismount(path) else self._walk(path)
                    with self.lock:
                        self.v[name] = (b, os.path.ismount(path))
                except OSError:
                    pass
            time.sleep(self.WALK_S)

    def get(self, name):
        with self.lock:
            return self.v.get(name)


def box_disk(health):
    """Disk numbers of a prove server's /v1/health, in GiB."""
    d = (health or {}).get("disk") or {}
    g = lambda n: None if n is None else round(n / (1 << 30), 1)
    out = dict(job_store_gib=g(d.get("jobStoreBytes")))
    for key, fs in (("jobs", d.get("jobsFs")), ("root", d.get("usageFs"))):
        if fs:
            out[key] = dict(used_gib=g(fs["usedBytes"]), free_gib=g(fs["freeBytes"]), total_gib=g(fs["totalBytes"]),
                            pct=round(100 * fs["usedBytes"] / max(1, fs["totalBytes"])))
    out["root_path"] = d.get("usagePath")
    return out if len(out) > 2 else None


def fetch_box(url):
    try:
        req = urllib.request.Request(url)
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=3) as r:
            return box_disk(json.loads(r.read()))
    except (OSError, ValueError):
        return None


class Status:
    """Container, unit and disk state, refreshed at most every 10 s; resource use from Usage."""

    def __init__(self, cfg, usage=True):
        self.cfg = cfg
        self.t, self.v = 0, {}
        self.usage = Usage(cfg["node_container"], cfg.get("node_pid_file")) if usage else None
        self.sizes = PathSize(cfg["disks"])

    def _txfeed(self):
        """Last txfeed counter line, with per-second rates against the line before it."""
        path = self.cfg["logs"].get("txfeed")
        if not path:
            return None
        try:
            with open(path, "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 8192))
                lines = f.read().decode(errors="replace").splitlines()
        except OSError:
            return None
        got = [x for x in map(_feed_line, lines[-12:]) if x][-2:]
        if not got:
            return None
        (t1, b), out = got[-1], dict(age_s=int(time.time() - got[-1][0]))
        out.update({k: b.get(k) for k in ("received", "posted", "accepted", "dropped", "buffered", "outages")})
        if len(got) == 2 and t1 > got[0][0]:
            t0, a = got[0]
            out.update({k + "_s": round((b.get(k, 0) - a.get(k, 0)) / (t1 - t0), 1) for k in ("received", "accepted")})
        return out

    def get(self):
        if time.time() - self.t < 10:
            return dict(self.v, usage=self.usage and self.usage.get())
        cont, units, disk = {}, {}, {}
        if self.cfg["containers"]:
            out = sh("docker", "inspect", "-f",
                     "{{.Name}}|{{.State.Status}}|{{.Config.Image}}|{{.State.StartedAt}}|{{.RestartCount}}|{{.Id}}",
                     *self.cfg["containers"])
            for line in out.splitlines():
                n, s, img, started, rc, cid = (line.split("|") + [""] * 6)[:6]
                try:
                    up = int(time.time() - calendar.timegm(time.strptime(started[:19], "%Y-%m-%dT%H:%M:%S")))
                except ValueError:
                    up = None
                cont[n.lstrip("/")] = dict(status=s, image=img, up_s=up if s == "running" else None, restarts=rc,
                                           proc_up_s=proc_age(cid) if s == "running" else None)
        for u in self.cfg["units"]:
            out = sh("systemctl", "--user", "show", "-p", "LoadState", "-p", "ActiveState", u)
            kv = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
            if kv.get("LoadState") not in (None, "not-found"):
                units[u] = kv.get("ActiveState", "?")
        for name, path in self.cfg["disks"].items():
            try:
                du = shutil.disk_usage(path)
                disk[name] = dict(pct=round(100 * du.used / (du.used + du.free)), free_g=du.free >> 30,
                                  dev=os.stat(path).st_dev, used_gib=round(du.used / (1 << 30), 1), total_gib=round((du.used + du.free) / (1 << 30), 1))
                sz = self.sizes.get(name)
                if sz:
                    disk[name].update(size_gib=round(sz[0] / (1 << 30), 1), mount=sz[1])  # size of the path's contents
            except OSError:
                pass
        box = fetch_box(self.cfg["box_health_url"]) if self.cfg.get("box_health_url") else None
        self.v = dict(containers=cont, units=units, disk=disk, txfeed=self._txfeed(), box=box)
        self.t = time.time()
        return dict(self.v, usage=self.usage and self.usage.get())


LOG_NAMES = {
    "node": ("Node", "The node's own log: blocks received, executed and reported valid or invalid by the Gnosis execution node."),
    "lighthouse": ("Lighthouse", "Events of the Gnosis consensus client that feeds the node new blocks."),
    "txfeed": ("Txfeed", "Events of the feed that passes pending transactions to the node."),
    "proving": ("Proving", "Events of the range prover: ranges cut, proofs requested and returned by ZisK and Airbender, settlement transactions on Sepolia."),
}
LOG_ALIASES = {"loop": "proving"}  # old log source key


def sources(cfg):
    ids = ["node"] + [k for k, p in cfg["logs"].items() if os.path.exists(p)]
    return [dict(id=k, label=LOG_NAMES.get(k, (k[:1].upper() + k[1:], ""))[0], note=LOG_NAMES.get(k, ("", ""))[1]) for k in ids]


def snapshot(cfg, feed, status, n=300, phase_n=None):
    """n: the window (blocks) the series and stats cover; phase_n overrides the stages' window."""
    with feed.lock:
        rows = dict(feed.rows)
        bad = [(h, l) for t, h, l in feed.bad if time.time() - t < BAD_TTL_S]
        stat = dict(feed.status)
        pool = feed.pool and dict(feed.pool, age_s=int(time.time() - feed.pool["t"]))
        version = feed.version
    allr = list(rows.values())
    fol, warm, stalls, warm_left = split(allr)
    last = allr[-1] if allr else None
    recent = fol[-(phase_n or n):]
    phases = {}
    for r in recent:
        for k, v in r["ph"].items():
            phases[k] = phases.get(k, 0) + v / len(recent)
    phases = sorted(((k, round(v, 2)) for k, v in phases.items() if v >= 0.05), key=lambda kv: -kv[1])[:10]
    view, warm_b = allr[-max(n, 300):], {r["block"] for r in warm}
    series = [[r["block"], round(r["pay"], 1), r["lag"], round(r["gas"] / 1e6, 2), r["txs"], int(r["block"] in warm_b), r.get("flt"),
               None if r.get("rd") is None else round(r["rd"] / 2**20, 2)] for r in view]
    stalls = [x for x in stalls if view and x[0] + x[1] > view[0]["block"]]
    try:
        log_age = int(time.time() - os.path.getmtime(cfg["node_log"]))
    except OSError:
        log_age = None
    build = None  # the running build: tag file written at each swap; mtime = swap time
    if cfg.get("build_tag_file"):
        try:
            with open(cfg["build_tag_file"]) as f:
                tag = CTRL.sub("", f.read().strip())[:40]
            build = dict(tag=tag, since_s=int(time.time() - os.path.getmtime(cfg["build_tag_file"]))) if tag else None
        except OSError:
            pass
    return dict(now=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), network=cfg["network"],
                node_container=cfg["node_container"], sources=sources(cfg),
                last=last and {k: v for k, v in last.items() if k != "ph"},
                log_age_s=log_age, build=build, version=version, nav=cfg["nav_now"]() if "nav_now" in cfg else cfg.get("nav", []),
                n=n, wn=win(fol[-n:]), w50=win(fol[-50:]), w300=win(fol[-300:]),
                following=bool(last and last["lag"] < FOLLOW_MS), stalls=stalls, warm_left=warm_left,
                statuses=stat, bad=bad, phases=phases, series=series, status=status.get(),
                pool=pool, incl=incl(fol[-n:]), incl_last=incl([last] if last else []))


def incl(rs):
    """Pool inclusion over blocks: share of block txs the pool held, and that it had pre-executed."""
    rs = [r for r in rs if r.get("hits") is not None and r.get("warmed") is not None]
    txs = sum(r["txs"] for r in rs)
    if not txs:
        return None
    hits, warmed = sum(r["hits"] for r in rs), sum(r["warmed"] for r in rs)
    return dict(n=len(rs), txs=txs, hits_pct=round(100 * hits / txs, 1), warmed_pct=round(100 * warmed / txs, 1),
                warmed_of_hits_pct=round(100 * warmed / hits, 1) if hits else None)


# ---------------------------------------------------------------- terminal
C = dict(g="\x1b[32m", y="\x1b[33m", r="\x1b[31m", b="\x1b[1m", d="\x1b[2m", c="\x1b[36m", x="\x1b[0m")
SPARK = " ▁▂▃▄▅▆▇█"


def spark(vals, cap):
    if not vals or not cap:
        return ""
    return "".join(SPARK[min(8, int(v / cap * 8))] if v < cap else "█" for v in vals)


def dur(s):
    if s is None:
        return "-"
    d, s = divmod(int(s), 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return (f"{d}d" if d else "") + (f"{h}h" if d or h else "") + f"{m:02d}m" + ("" if d else f"{s:02d}s")


def render(S, width):
    L = []
    st_ = S["status"]
    node = st_.get("containers", {}).get(S["node_container"], {}) if S["node_container"] else {}
    head = f"{C['b']}zilkworm-node · {clean(S['network'])}{C['x']}  {S['now']}"
    if node:
        ok = node.get("status") == "running"
        head += (f"   {C['g'] if ok else C['r']}{clean(S['node_container'])} {clean(node.get('status', '?'))}{C['x']}"
                 f"  {clean(node.get('image', '?'))}  up {dur(node.get('up_s'))}  restarts {node.get('restarts', '?')}")
    L.append(head)
    last = S["last"]
    if last:
        L.append(f"head {C['b']}{last['block']}{C['x']}  delay {last['lag'] / 1000:.1f}s  "
                 f"{C['g'] + 'FOLLOWING' if S['following'] else C['y'] + 'CATCHING UP'}{C['x']}  "
                 f"last block {last['pay']:.1f} ms, {last['gas'] / 1e6:.1f} Mgas, {last['txs']} txs   "
                 f"log written {S['log_age_s']}s ago")
    else:
        L.append("no VALID blocks in the log yet")
    bad = S["bad"]
    L.append((C["r"] + f"BAD LINES: {len(bad)}  last: {bad[-1][0]} {clean(bad[-1][1][:width - 40])}" if bad
              else C["g"] + "no INVALID / root mismatch / crash lines") + C["x"] + f"   statuses {clean(S['statuses'])}")
    L.append("")
    for name, w in (("last 50 ", S["w50"]), ("last 300", S["w300"])):
        if w:
            L.append(f"{name}  {C['c']}{C['b']}{w['mgas_s']:>7} Mgas/s{C['x']}   ms mean {w['mean']:>5}  p50 {w['p50']:>5}"
                     f"  p95 {w['p95']:>5}  p99 {w['p99']:>6}   {w['mgas_blk']} Mgas/blk  ({w['first']}..{w['last']})")
    if S["stalls"]:
        L.append(C["y"] + "stalls in view: " + ", ".join(f"{b} +{k} blocks ({dur(t)})" for b, k, t in S["stalls"][-4:]) + C["x"])
    if S["warm_left"]:
        L.append(C["y"] + f"warming up after a stall: {S['warm_left']} blocks left, kept out of the averages" + C["x"])
    ser = S["series"]
    n = max(10, width - 14)
    pays = [p[1] for p in ser[-n:]]
    if pays:
        cap = max(1.0, (q(pays, 95) or 1) * 1.2)
        L.append(f"block time ms {C['d']}(cap {cap:.0f}){C['x']}")
        L.append("  " + spark(pays, cap))
        L.append(f"block delay s {C['d']}(cap 12){C['x']}")
        L.append("  " + spark([p[2] / 1000 for p in ser[-n:]], 12))
    L.append("")
    L.append(f"{C['b']}stages{C['x']} mean ms over the last 50 (they overlap)")
    ph = S["phases"]
    if ph:
        top = ph[0][1] or 1
        for k, v in ph[:8]:
            L.append(f"  {clean(k):<10}{v:>7.2f}  " + "█" * max(1, int(v / top * 30)))
    L.append("")
    sv = " ".join(f"{(C['g'] if c['status'] == 'running' else C['r'])}{clean(k)}{C['x']}" for k, c in st_.get("containers", {}).items())
    un = " ".join(f"{(C['g'] if v == 'active' else C['y'])}{clean(k)}{C['x']}" for k, v in st_.get("units", {}).items())
    dk = "  ".join(f"{clean(k)} {v['pct']}% ({v['free_g']}G free)" for k, v in st_.get("disk", {}).items())
    us, ru = st_.get("usage"), ""
    if us:
        nd, hs = us.get("node"), us["host"]
        ru = ((f"node cpu {nd['cpu_pct']}% (100% = 1 core)  mem {nd['mem_gib']}"
               + (f"/{nd['max_gib']}" if nd["max_gib"] else "") + f" GiB (anon {nd['anon_gib']}, page cache {nd['file_gib']})   " if nd else "")
              + f"host cpu {hs['cpu_pct']}% of {us['cores']}  mem {hs['mem_gib']}/{hs['mem_total_gib']} GiB"
              + f"  {C['d']}({us['window_s']} s avg){C['x']}")
    tf, pl, ic = st_.get("txfeed"), S.get("pool"), S.get("incl")
    tx = " ".join(x for x in (
        pl and f"pool {pl.get('pending', '?')} pending, {pl.get('blobs', '?')} blobs",
        ic and f"pre-executed {ic['warmed_pct']}% of block txs (pool held {ic['hits_pct']}%) over {ic['n']} blocks",
        tf and tf.get("received_s") is not None and f"feed {tf['received_s']} tx/s in, {tf['accepted_s']} accepted/s") if x)
    for label, val in (("resources", ru), ("txfeed", tx), ("units", un), ("disk", dk)):
        if val:
            L.append(f"{label} {val}")
    L.append(f"{C['d']}Ctrl-C to quit; web view: node_dashboard.py --web{C['x']}")
    return L


def terminal(cfg, feed, status, every):
    out = sys.stdout
    out.write("\x1b[?1049h\x1b[?25l")
    try:
        while True:
            feed.poll()
            w, h = shutil.get_terminal_size((120, 40))
            lines = render(snapshot(cfg, feed, status, 300, 50), w)[:h - 1]
            out.write("\x1b[H" + "\n".join(l + "\x1b[K" for l in lines) + "\x1b[J")
            out.flush()
            time.sleep(every)
    except KeyboardInterrupt:
        pass
    finally:
        out.write("\x1b[?25h\x1b[?1049l")
        out.flush()


# ---------------------------------------------------------------- logs (tab)
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
LVL = {"CRIT": "error", "ERRO": "error", "ERROR": "error", "EROR": "error", "WARN": "warn", "WARNING": "warn",
       "INFO": "info", "DEBG": "debug", "DEBUG": "debug", "TRCE": "debug"}
ERRWORD = re.compile(r"\bINVALID\b(?![=:])|root mismatch|\bpanic|\bfatal\b|terminate called|Segmentation fault|Assertion|\bERROR\b|\b[Ee]rror:|\bfailed\b(?![=:]\s*0)")
NODE_DEBUG = {"flat_cache", "stub_fault", "diff_saver", "ancestor_cache", "coalesce", "reuse_fallback"}


def _node_line(l):
    body = l[8:] if l.startswith("stdout: ") or l.startswith("stderr: ") else l
    if body.startswith("New Root:"):
        return "debug", "State root " + body[10:].strip()
    if body.startswith("{"):
        try:
            d = json.loads(body)
        except ValueError:
            d = None
        if isinstance(d, dict) and d:
            k = next(iter(d))
            if k == "newPayload":
                st_ = d.get("newPayload")
                us = d.get("us", {}) if isinstance(d.get("us"), dict) else {}
                msg = f"Block {d.get('block')} {st_}"
                if "gas" in d:
                    msg += f" · {(num(us.get('payload')) or 0) / 1000:.1f} ms · {(num(d.get('gas')) or 0) / 1e6:.1f} Mgas · {num(d.get('txs')) or 0} txs"
                if num(d.get("arrival_lag_ms")) is not None:
                    msg += f" · arrived {d['arrival_lag_ms'] / 1000:.1f} s after slot start"
                return ("error" if st_ == "INVALID" else "info"), msg
            if k == "forkchoiceUpdated":
                rest = {a: b for a, b in d.items() if a != k and not isinstance(b, (dict, list))}
                return "info", f"Fork choice {d[k]}" + "".join(f" · {a} {b}" for a, b in list(rest.items())[:4])
            if k in NODE_DEBUG:
                return "debug", f"{k.replace('_', ' ')}: " + body[len(k) + 4:]
    return ("error" if ERRWORD.search(body) else "info"), body


def _utc(mon, day, hms, now=None):
    """Local wall time of a log line as UTC HH:MM:SS; the year is the latest one not in the future."""
    now = now or time.time()
    y = time.localtime(now).tm_year
    for yy in (y, y - 1):
        try:
            t = time.mktime((yy, mon, day, int(hms[0:2]), int(hms[3:5]), int(hms[6:8]), 0, 0, -1))
        except (ValueError, OverflowError):
            return hms
        if t <= now + 86400:
            return time.strftime("%H:%M:%S", time.gmtime(t))
    return hms


_MON = {m: i + 1 for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


ISO_LEAD = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z?)\s*")
TS_FIELD = re.compile(r'"ts"\s*:\s*"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?)"')
STAGE_LABEL = {"block": "block proof", "airbender": "Airbender", "settle": "settlement"}
EV_ERROR = {"failed", "error"}
EV_WARN = {"retry", "skipped", "skip", "stopped", "timeout"}


def _iso_hms(s):
    """ISO 8601 stamp as UTC HH:MM:SS; no offset means UTC."""
    try:
        d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if d.tzinfo:
        d = d.astimezone(datetime.timezone.utc)
    return d.strftime("%H:%M:%S")


def _event(d):
    stage, st = str(d.get("stage") or "event"), str(d.get("status") or "")
    f = []
    if d.get("from") is not None and d.get("to") is not None:
        f.append(f"{d['from']}–{d['to']}")
    elif isinstance(d.get("range"), str):
        f.append(d["range"].replace("-", "–"))
    elif d.get("block") is not None:
        f.append(f"block {d['block']}")
    if num(d.get("blocks")) is not None:
        f.append(f"{d['blocks']} blocks")
    if num(d.get("txs")) is not None:
        f.append(f"{d['txs']} txs")
    if num(d.get("gasUsed")) is not None and num(d.get("settleGas")) is None:
        f.append(f"{d['gasUsed'] / 1e6:.1f} Mgas")
    steps = num(d.get("steps")) if num(d.get("steps")) is not None else num(d.get("stepsTotal"))
    if steps is not None:
        f.append(f"{steps / 1e6:.1f}M steps")
    ms = num(d.get("durationMs")) if num(d.get("durationMs")) is not None else num(d.get("proveMs"))
    if ms is not None:
        f.append(f"{ms / 1000:.1f} s")
    if d.get("prover") and str(d["prover"]).lower() != stage.lower():
        f.append(f"prover {d['prover']}")
    if d.get("gpu") is not None and not isinstance(d.get("gpu"), (dict, list)):
        f.append(f"GPU {d['gpu']}")
    if num(d.get("settleGas")) is not None:
        f.append(f"settle gas {d['settleGas']:,}")
    legs = d.get("legs")
    k = len(legs) if isinstance(legs, list) else num(legs)
    if k is not None:
        f.append(f"legs {k} of {d['threshold']}" if d.get("threshold") is not None else f"legs {k}")
    if d.get("chain"):
        f.append(str(d["chain"]))
    h = d.get("txHash")
    if isinstance(h, str) and h:
        f.append(h[:6] + "…" + h[-4:] if len(h) > 12 else h)
    for key in ("reason", "error"):
        if d.get(key):
            f.append(str(d[key]))
    lv = "error" if st.lower() in EV_ERROR else "warn" if st.lower() in EV_WARN else "info"
    return lv, " · ".join([f"{STAGE_LABEL.get(stage, stage)} {st}".strip()] + f)


def _other_line(l):
    """(t, lvl, msg, full) of a non-node log line; full is None unless msg is shortened."""
    m = re.match(r"^\[(\w+)\]\s*\[(\d+)-(\d+)\|([\d:.]+)\]\s*(.*)$", l)  # [INFO] [11-30|20:14:14.728] msg
    if m:
        return _utc(int(m.group(2)), int(m.group(3)), m.group(4)[:8]), LVL.get(m.group(1).upper(), "info"), m.group(5), None
    m = re.match(r"^(\w{3}) +(\d+) ([\d:]{8})\.\d+\s+(\w+)\s+(.*)$", l)  # Nov 30 20:20:41.000 INFO  msg
    if m and m.group(1) in _MON:
        return _utc(_MON[m.group(1)], int(m.group(2)), m.group(3)), LVL.get(m.group(4).upper(), "info"), m.group(5), None
    if l.startswith("{"):
        try:
            d = json.loads(l)
        except ValueError:
            d = None
        if isinstance(d, dict) and isinstance(d.get("ts"), str) and _iso_hms(d["ts"]):
            lv, msg = _event(d)
            return _iso_hms(d["ts"]), lv, msg, l[:4000]
    m = ISO_LEAD.match(l)
    if m and _iso_hms(m.group(1)):
        body = l[m.end():]
        return _iso_hms(m.group(1)), ("error" if ERRWORD.search(body) else "info"), body, None
    return "", ("error" if ERRWORD.search(l) else "info"), l, None


def _other_time(l):
    """Cheap time of a non-node line, same rules as _other_line."""
    if l.startswith("{"):
        m = TS_FIELD.search(l)
        return _iso_hms(m.group(1)) if m else ""
    m = ISO_LEAD.match(l)
    if m:
        return _iso_hms(m.group(1))
    if l[:1] == "[" or l[:3] in _MON:
        return _other_line(l)[0]
    return ""


BLOCK_REF = re.compile(r'"block"\s*:\s*(\d+)|\bhead (\d+)|cl-catchup: at (\d+)|\bBlock (\d+)')
BT_SPAN = 1 << 20
BT_KEEP = 12000
_bt = {"key": None, "off": 0, "map": {}}
_bt_lock = threading.Lock()


def block_times(path):
    """Block number to UTC HH:MM:SS from a {"block", "unix_ms"} JSONL file; {} when unreadable."""
    if not path:
        return {}
    try:
        st = os.stat(path)
    except OSError:
        return {}
    with _bt_lock:
        key = _bt["key"]
        if key and key[:2] == (path, st.st_ino) and key[2] == st.st_size:
            return _bt["map"]
        grow = bool(key) and key[:2] == (path, st.st_ino) and st.st_size > key[2]
        start = _bt["off"] if grow else max(0, st.st_size - BT_SPAN)
        try:
            with open(path, "rb") as f:
                f.seek(start)
                data = f.read(st.st_size - start)
        except OSError:
            return {}
        cut = data.rfind(b"\n") + 1
        lines = data[:cut].split(b"\n")
        if start and not grow:
            lines = lines[1:]
        mp = dict(_bt["map"]) if grow else {}
        for b in lines:
            mb, mt = re.search(rb'"block"\s*:\s*(\d+)', b), re.search(rb'"unix_ms"\s*:\s*(\d+)', b)
            if mb and mt:
                mp[int(mb.group(1))] = time.strftime("%H:%M:%S", time.gmtime(int(mt.group(1)) / 1000))
        if len(mp) > BT_KEEP:
            mp = dict(sorted(mp.items())[-BT_KEEP:])
        _bt.update(key=(path, st.st_ino, start + cut), off=start + cut, map=mp)
        return mp


def _node_time(l, bt):
    m = BLOCK_REF.search(l, 0, 300)
    return bt.get(int(next(g for g in m.groups() if g)), "") if m else ""


def log_sources(cfg):
    out = {"node": (cfg["node_log"], 4 << 20)}
    out.update({k: (p, 1 << 20) for k, p in cfg["logs"].items()})
    return out


def log_tail(cfg, src, n=300, level="info", text=""):
    src = LOG_ALIASES.get(src, src)
    path, span = log_sources(cfg).get(src, (None, 0))
    if not path or (src != "node" and not os.path.exists(path)):
        return []
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - span))
            data = f.read()
    except OSError as e:
        return [dict(t="", lvl="error", msg=f"cannot read {os.path.basename(path)}: {e.strerror}")]
    raw = data.split(b"\n")
    if size > span:
        raw = raw[1:]
    keep = {"all": {"debug", "info", "warn", "error"}, "info": {"info", "warn", "error"}, "warn": {"warn", "error"}}.get(level, {"info", "warn", "error"})
    ql = text.lower()
    lines = [l for l in (ANSI.sub("", b.decode(errors="replace")).rstrip() for b in raw) if l.strip()]
    if src == "node":
        bt = block_times(cfg.get("block_times"))
        ts = [_node_time(l, bt) for l in lines]
    else:
        ts = [_other_time(l) for l in lines]
    # untimed lines inherit a neighbour's time
    last = ""
    for i, t in enumerate(ts):
        if t:
            last = t
        else:
            ts[i] = last
    first = next((t for t in ts if t), "")
    for i, t in enumerate(ts):
        if t:
            break
        ts[i] = first
    out = []
    for i in range(len(lines) - 1, -1, -1):
        l = lines[i]
        if src == "node":
            (lv, msg), full = _node_line(l), None
        else:
            _, lv, msg, full = _other_line(l)
        msg = re.sub(r"\s{2,}", "  ", msg)
        if lv not in keep or (ql and ql not in msg.lower()):
            continue
        out.append(dict(t=ts[i], lvl=lv, msg=msg[:400], full=full or (msg[:4000] if len(msg) > 400 else None)))
        if len(out) >= n:
            break
    out.reverse()
    return out


# ---------------------------------------------------------------- web
STATIC = {"/zilkworm-logo.svg": ("zilkworm-logo.svg", "image/svg+xml"), "/zilkworm-logo-white.svg": ("zilkworm-logo-white.svg", "image/svg+xml"),
          "/ui.css": ("ui.css", "text/css; charset=utf-8"), "/ui.js": ("ui.js", "text/javascript; charset=utf-8")}  # exact paths only
PUBLIC_HEADERS = [("X-Robots-Tag", "noindex, nofollow"), ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY")]
FAST = "/api/inflight"  # polled every 1 to 3 s; cacheable for 1 s
PUBLIC_MAX = 4 << 20
CSP = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"


FONT_RE = re.compile(r"^/fonts/([a-z0-9-]{1,40})\.woff2$")
DESIGN_PAGE_RE = re.compile(r"^/design/([abc])/([a-z]{1,12})$")
DESIGN_ASSET_RE = re.compile(r"^/design/([abc]|shared)/([a-z0-9-]{1,24})\.(css|js)$")
ASSET_TYPES = {"css": "text/css; charset=utf-8", "js": "text/javascript; charset=utf-8"}
DESIGN_PAGES = ("overview", "proofs", "eez", "logs")


def read_inside(base, rel):
    """Bytes of base/rel, or None when missing or outside base."""
    base = os.path.realpath(base)
    p = os.path.realpath(os.path.join(base, rel))
    if os.path.dirname(p) != base and not p.startswith(base + os.sep) or not os.path.isfile(p):
        return None
    with open(p, "rb") as f:
        return f.read()


def design_index():
    root = os.path.join(HERE, "design")
    rows = []
    for d in ("a", "b", "c"):
        links = [f'<a href="/design/{d}/{pg}">{pg}</a>' for pg in DESIGN_PAGES if os.path.isfile(os.path.join(root, d, pg + ".html"))]
        if d == "b":
            links = [f'<a href="{u}">{pg}</a>' for pg, u in (("node", "/"), ("logs", "/#logs"), ("proofs", "/proofs"), ("eez", "/eez"))]
            rows.append("<li>B Ledger: live pages " + " ".join(links) + "</li>")
        elif links:
            rows.append(f"<li>Direction {d.upper()}: " + " ".join(links) + "</li>")
    return ("<!DOCTYPE html><meta charset=utf-8><title>Design previews</title><h1>Design previews</h1><ul>" + "".join(rows) + "</ul>").encode()


def static_asset(path):
    """(body, ctype, cache) for fonts and design previews, else None."""
    m = FONT_RE.match(path)
    if m:
        b = read_inside(os.path.join(HERE, "fonts"), m.group(1) + ".woff2")
        return b and (b, "font/woff2", "public, max-age=86400")
    if path in ("/design", "/design/"):
        return design_index(), "text/html; charset=utf-8", "no-store"
    m = DESIGN_PAGE_RE.match(path)
    if m:
        b = read_inside(os.path.join(HERE, "design", m.group(1)), m.group(2) + ".html")
        return b and (b, "text/html; charset=utf-8", "no-store")
    m = DESIGN_ASSET_RE.match(path)
    if m:
        b = read_inside(os.path.join(HERE, "design", m.group(1)), m.group(2) + "." + m.group(3))
        return b and (b, ASSET_TYPES[m.group(3)], "no-store")
    return None


def intarg(v, default, lo, hi):
    try:
        return min(hi, max(lo, int(v)))
    except (TypeError, ValueError):
        return default


def host_of(h):
    h = (h or "").strip().lower()
    if h.startswith("["):
        return h[:h.find("]") + 1]
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def load_views(cfg, feed, status):
    """Extra pages: each --view module's view(cfg, feed, status) gives nav entries and get(path, qs) -> (body, ctype) or (302, location)."""
    out = []
    for i, path in enumerate(cfg["views"]):
        spec = importlib.util.spec_from_file_location(f"dash_view_{i}", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        out.append(mod.view(cfg, feed, status))
    cfg["nav"] = [n for v in out for n in v.nav]
    cfg["nav_now"] = lambda: [n for v in out for n in (v.nav_now() if hasattr(v, "nav_now") else v.nav)]
    return out


def web(cfg, feed, status, every):
    views = load_views(cfg, feed, status)
    eezv = next((v for v in views if hasattr(v, "off")), None)
    eez_off = lambda: bool(eezv and eezv.off())  # noqa: E731

    def loop():
        while True:
            try:
                feed.poll()
            except Exception as e:
                print("poll:", e, file=sys.stderr)
            time.sleep(every)

    threading.Thread(target=loop, daemon=True).start()

    pub = bool(cfg.get("public"))
    if pub:
        scrub, shared, red = public_mode.scrubber(), public_mode.Cache(), public_mode.Redactor()
        fast = public_mode.Cache(ttl=1)
        limiter = public_mode.Limiter(cfg.get("public_rate") or 240, cfg.get("public_burst") or 120)
        gate = threading.BoundedSemaphore(32)

    def answer(path, qs):
        """(200, body, ctype, cache), (302, location, None, None) or (404, None, None, None)."""
        cache = "public, max-age=1" if path == FAST else "no-store"
        if path in ("/api", "/api/"):
            body, ctype = json.dumps(snapshot(cfg, feed, status, intarg(qs.get("n"), 300, 20, KEEP))).encode(), "application/json"
        elif path == "/metrics":
            body = prom_metrics.collect(cfg, snapshot(cfg, feed, status), views)
            ctype = prom_metrics.CONTENT_TYPE
        elif path == "/api/logs":
            body = json.dumps(log_tail(cfg, qs.get("src", "node"), intarg(qs.get("n"), 300, 10, 1000),
                                       qs.get("level", "info"), qs.get("q", "")[:200])).encode()
            ctype = "application/json"
        elif path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:  # read per request: edits show on reload
                body, ctype = f.read(), "text/html; charset=utf-8"
        elif path in STATIC:
            name, ctype = STATIC[path]
            with open(os.path.join(HERE, name), "rb") as f:
                body = f.read()
        elif path.startswith(("/fonts/", "/design")):
            got = static_asset(path)
            if not got:
                return 404, None, None, None
            body, ctype, cache = got
        elif path.rstrip("/") in ("/overview", "/node"):
            return 302, "/", None, None
        else:
            got = next((r for r in (v.get(path, qs) for v in views) if r), None)
            if not got:
                return 404, None, None, None
            if isinstance(got[0], int):  # (status, location): a moved page
                return got[0], got[1], None, None
            body, ctype = got
        if ctype.startswith("text/html") and eez_off():
            body = body.replace(b"<head>", b'<head>\n<meta name="eez" content="off">', 1)
        return 200, body, ctype, cache

    def public_answer(u, qs):
        if u.path == "/robots.txt":
            return 200, public_mode.ROBOTS, "text/plain; charset=utf-8", "public, max-age=3600"
        api = u.path.startswith("/api")
        key = u.path + "?" + u.query
        box = fast if u.path == FAST else shared
        got = box.get(key) if api else None
        if got:
            return got
        if u.path == "/api/logs":  # filter after redaction, so the filter cannot probe hidden text
            before = red.dropped
            items = red.lines(log_tail(cfg, qs.get("src", "node"), intarg(qs.get("n"), 300, 10, public_mode.LOG_N), qs.get("level", "info"), ""))
            ql = qs.get("q", "")[:200].lower()
            got = (200, json.dumps([i for i in items if not ql or ql in (i.get("msg") or "").lower()]).encode(), "application/json", "no-store")
            if red.dropped > before:
                print("public: %d log lines dropped after redaction, %d in all" % (red.dropped - before, red.dropped), file=sys.stderr, flush=True)
        else:
            got = answer(u.path, qs)
        if got[0] == 200:
            body = public_mode.filter_body(u.path, got[1], got[2], scrub, red)
            if len(body) > PUBLIC_MAX:
                return 503, None, None, None
            got = (200, body, got[2], ("public, max-age=1" if u.path == FAST else "public, max-age=3") if api else got[3])
            if api:
                box.put(key, got)
        return got

    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "dashboard", ""
        timeout = 20 if pub else None

        def do_GET(self):
            self.serve(False)

        def do_HEAD(self):
            self.serve(True)

        def refuse(self):
            self.plain(405, [("Allow", "GET, HEAD")])
        do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = refuse

        def plain(self, code, extra=()):
            self.send_response(code)
            for k, v in extra:
                self.send_header(k, v)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def serve(self, head):
            u = urlparse(self.path)
            qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            if pub:
                if not limiter.ok(public_mode.client(self.client_address[0], self.headers)):
                    return self.plain(429, [("Retry-After", "10")])
                if not public_mode.allowed(u.path, STATIC):
                    return self.plain(404)
                if not gate.acquire(blocking=False):
                    return self.plain(503, [("Retry-After", "5")])
                try:
                    code, body, ctype, cache = public_answer(u, qs)
                finally:
                    gate.release()
            elif host_of(self.headers.get("Host")) not in cfg["allowed_hosts"]:
                return self.send_error(403)
            else:
                code, body, ctype, cache = answer(u.path, qs)
            if code in (301, 302):
                return self.plain(code, [("Location", body)])
            if code != 200:
                return self.plain(code) if pub else self.send_error(code)
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            if pub:
                for k, v in PUBLIC_HEADERS:
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def log_message(self, *a):
            pass

    print(f"node_dashboard: http://{cfg['bind']}:{cfg['port']}/", flush=True)
    ThreadingHTTPServer((cfg["bind"], cfg["port"]), Handler).serve_forever()


# ---------------------------------------------------------------- config
def pairs(items, what):
    out = {}
    for it in items:
        name, sep, path = it.partition("=")
        if not sep or not name or not path:
            sys.exit(f"{what}: expected NAME=PATH, got {it!r}")
        out[name] = path
    return out


def names(xs):
    return [x for x in xs if isinstance(x, str) and NAME_OK.match(x)]


def load_config(a):
    c = {}
    if a.config:
        try:
            with open(a.config) as f:
                c = json.load(f)
        except (OSError, ValueError) as e:
            sys.exit(f"cannot read config {a.config}: {e}")
        if not isinstance(c, dict):
            sys.exit("config must be a JSON object")
    cfg = dict(
        network=str(a.network or c.get("network") or "mainnet"),
        bind=a.bind or c.get("bind") or "127.0.0.1",
        port=a.port or int(c.get("port") or 8590),
        node_log=a.node_log or c.get("node_log"),
        node_container=None,
        logs={**(c.get("logs") or {}), **pairs(a.log, "--log")},
        containers=names((c.get("containers") or []) + a.container),
        units=names((c.get("units") or []) + a.unit),
        allowed_hosts=[],
        disks={**(c.get("disks") or {"System": "/"}), **pairs(a.disk, "--disk")},
        build_tag_file=c.get("build_tag_file"),
        box_health_url=c.get("box_health_url"),
        prover_url=a.prover_url or c.get("prover_url"),
        loop_status_file=a.loop_status_file or c.get("loop_status_file"),
        views=[os.path.expanduser(v) for v in (c.get("views") or []) + a.view],
        view_opts={**(c.get("view_opts") or {}), **pairs(a.view_opt, "--view-opt")},
        node_pid_file=a.node_pid_file or c.get("node_pid_file"),
        block_times=a.block_times or c.get("block_times"),
        public=bool(a.public or c.get("public")),
        public_rate=c.get("public_rate"), public_burst=c.get("public_burst"),
    )
    cfg["allowed_hosts"] = {host_of(h) for h in ["127.0.0.1", "localhost", "[::1]", cfg["bind"]] + list(c.get("allowed_hosts") or []) + a.allowed_host}
    nc = a.node_container or c.get("node_container")
    if nc and NAME_OK.match(nc):
        cfg["node_container"] = nc
        if nc not in cfg["containers"]:
            cfg["containers"].insert(0, nc)
    if not cfg["node_log"]:
        sys.exit("no node log: pass --node-log PATH or set node_log in the config")
    ex = os.path.expanduser
    cfg["node_log"] = ex(cfg["node_log"])
    cfg["logs"] = {LOG_ALIASES.get(str(k), str(k)): ex(str(v)) for k, v in cfg["logs"].items() if k != "node"}
    cfg["disks"] = {str(k): ex(str(v)) for k, v in cfg["disks"].items()}
    for k in ("loop_status_file", "block_times"):
        if cfg[k]:
            cfg[k] = ex(cfg[k])
    return cfg


def parser():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", help="JSON config file (see config.example.json)")
    ap.add_argument("--node-log", help="zilkworm-node log file")
    ap.add_argument("--log", action="append", default=[], metavar="NAME=PATH", help="extra log source for the Logs tab")
    ap.add_argument("--block-times", metavar="PATH", help="JSONL of {block, unix_ms} per block (the witness index); times the node log lines")
    ap.add_argument("--node-container", help="docker container running the node")
    ap.add_argument("--node-pid-file", help="pid file of a node run as a plain process (CPU and memory when there is no container)")
    ap.add_argument("--container", action="append", default=[], help="docker container to list as a service")
    ap.add_argument("--unit", action="append", default=[], help="systemd user unit to list")
    ap.add_argument("--disk", action="append", default=[], metavar="NAME=PATH", help="path whose disk usage to show")
    ap.add_argument("--allowed-host", action="append", default=[], help="extra Host header value to accept (web)")
    ap.add_argument("--prover-url", help="prove server base URL; GPU series in /metrics and the Proofs page")
    ap.add_argument("--loop-status-file", help="the range prover status.json; its counters in /metrics")
    ap.add_argument("--network", help="label shown in the header (default mainnet)")
    ap.add_argument("--bind", help="web bind address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, help="web port (default 8590)")
    ap.add_argument("--view", action="append", default=[], metavar="PATH", help="Python file adding pages to the web view")
    ap.add_argument("--view-opt", action="append", default=[], metavar="NAME=VALUE", help="option for the --view pages")
    ap.add_argument("--public", action="store_true", help="public mode: Node, Proofs and EEZ only, read only, no machine or network details")
    ap.add_argument("--web", action="store_true", help="serve the web page instead of the terminal view")
    ap.add_argument("--once", action="store_true", help="print one JSON snapshot and exit")
    ap.add_argument("--every", type=float, default=2.0, help="refresh interval in seconds")
    return ap


def main():
    a = parser().parse_args()
    cfg = load_config(a)
    feed, status = Feed(cfg["node_log"]), Status(cfg, usage=not a.once)
    feed.poll()
    if a.once:
        s = snapshot(cfg, feed, status)
        s["series"] = s["series"][-3:]
        print(json.dumps(s, indent=1))
    elif a.web:
        web(cfg, feed, status, a.every)
    else:
        terminal(cfg, feed, status, a.every)


if __name__ == "__main__":
    main()
