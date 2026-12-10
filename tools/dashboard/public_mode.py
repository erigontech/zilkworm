"""Public mode for node_dashboard.py (--public): read only, log lines redacted, nothing about the machine or its network."""
import ipaddress
import json
import re
import socket
import threading
import time

ROBOTS = b"User-agent: *\nDisallow: /\n"
PAGES = {"/", "/index.html", "/proofs", "/proofs/", "/eez", "/eez/", "/overview", "/node", "/robots.txt"}
API = {"/api", "/api/", "/api/proofs", "/api/proofs/sources", "/api/proofs/contracts", "/api/eez", "/api/eez_gnosis", "/api/logs", "/api/inflight"}
LOG_N = 500  # lines per /api/logs answer
OPEN_RE = re.compile(r"^/(fonts/[a-z0-9-]{1,40}\.woff2|api/proofs/(range/\d{1,12}-\d{1,12}|block/\d{1,12})|proving(/proofs)?/?|blocks/?|settlement/?|proving/block/\d{1,12}/?)$")
HTML = [(b'<html lang="en">', b'<html lang="en" data-public>')]
PRIVATE = [
    r"\b(?:10|127)(?:\.\d{1,3}){3}\b", r"\b192\.168(?:\.\d{1,3}){2}\b", r"\b172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}\b",
    r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}\b", r"\b169\.254(?:\.\d{1,3}){2}\b", r"\b0\.0\.0\.0\b",
    r"\bfe[89ab][0-9a-f]:[0-9a-f:]*", r"\bf[cd][0-9a-f]{2}:[0-9a-f:]+", r"\[::1?\]", r"(?<![0-9A-Za-z:])::1\b",
    r"(?<![\w.-])/(?:home|root|mnt|Users|tmp)/[^\s\"'<>]*", r"enode://[^\s\"'<>]+", r"\benr:[A-Za-z0-9_-]+",
    r"[A-Za-z0-9.-]*\.ts\.net\b", r"\blocalhost(?::\d+)?\b", r"\bhost:[A-Za-z0-9_][\w.-]*",
]
# prover hardware ids read host:<name>/gpu:...; the gpu part stays
HOST_RE = re.compile(r"\bhost:[A-Za-z0-9_][\w.-]*/?", re.I)
MODE_RE = re.compile(r',?\s*"mode"\s*:\s*"[^"\\]*"')


def local_names():
    """This machine's host names and DNS search domains, read at run time."""
    out = set()
    for n in (socket.gethostname(), socket.getfqdn()):
        out |= {n, n.split(".")[0]}
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                if line.startswith(("search", "domain")):
                    out |= set(line.split()[1:])
    except OSError:
        pass
    return {n.lower() for n in out if len(n) >= 3 and n.lower() not in ("localhost", "local", "lan", "home")}


def scrubber(names=None):
    names = local_names() if names is None else names
    pats = PRIVATE + [r"(?<![A-Za-z0-9-])" + re.escape(n) + r"(?![A-Za-z0-9-])" for n in sorted(names, key=len, reverse=True)]
    rx = re.compile("|".join("(?:%s)" % p for p in pats), re.I)

    def scrub(v):
        if isinstance(v, str):
            return rx.sub("…", HOST_RE.sub("", v))
        if isinstance(v, list):
            return [scrub(x) for x in v]
        if isinstance(v, dict):
            return {scrub(k): scrub(x) for k, x in v.items() if k not in DROP}
        return v
    scrub.rx = rx
    return scrub


DROP = {"mode", "pid", "pids", "listen", "dev", "mount", "host_name", "hostname", "node_container", "enode", "enr", "peers", "path", "file"}

RED = "[redacted]"
LINK_OK = ("sepolia.etherscan.io", "etherscan.io", "gnosisscan.io", "github.com")
URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s\"'<>)\]]+", re.I)
LOG_PATS = [
    r"(?<![\w:])::ffff:(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?", r"\[[0-9a-f:.%]*:[0-9a-f:.%]*\](?::\d+)?", r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b",
    r"(?<![\w:])(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}(?![\w:])", r"(?<![\w:])(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6}::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?|::[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})(?![\w:])",
    r"/(?:ip4|ip6|dns|dns4|dns6|tcp|udp|quic|quic-v1|p2p)/\S+", r"\b(?:16Uiu2HA|12D3KooW)[0-9A-Za-z]{20,}", r"\bQm[1-9A-HJ-NP-Za-km-z]{44}\b",
    r"enode://\S+", r"\benr:-?[A-Za-z0-9_-]{8,}", r"~/[^\s\"']*", r"(?<![\w.~-])\.{0,2}(?:/[\w.@%+=,-]+){2,}/?",
    r"\b[\w.-]+\.(?:ts\.net|trycloudflare\.com|local|lan|internal)\b", r"\blocalhost(?::\d+)?\b",
    r"\b[a-z0-9][\w.-]*\.[a-z]{2,}:\d{2,5}\b", r"\bpid[=: ]+\d+",
]


class Redactor:
    """Log lines with addresses, paths, peers and names replaced; a line still private after that is dropped."""

    def __init__(self, names=None, scrub=None):
        names = local_names() if names is None else names
        named = [r"(?<![A-Za-z0-9-])" + re.escape(n) + r"(?![A-Za-z0-9-])" for n in sorted(names, key=len, reverse=True)]
        self.rx = re.compile("|".join("(?:%s)" % p for p in LOG_PATS + named), re.I)
        self.check = re.compile("|".join("(?:%s)" % p for p in PRIVATE + named + [r"\b(?:\d{1,3}\.){3}\d{1,3}\b", r"/home/|/root/|/mnt/|enr:|::1\b"]), re.I)
        self.dropped, self.lock = 0, threading.Lock()

    def text(self, s):
        if not isinstance(s, str):
            return s
        s, out, pos = HOST_RE.sub("", s), [], 0
        for m in URL_RE.finditer(s):
            u = m.group(0)
            host = re.split(r"[:/?#@]", u.split("://", 1)[1], 1)[0].lower()
            ok = any(host == d or host.endswith("." + d) for d in LINK_OK) and not self.check.search(u)
            out += [self.rx.sub(RED, s[pos:m.start()]), u if ok else RED]
            pos = m.end()
        return "".join(out) + self.rx.sub(RED, s[pos:])

    def lines(self, items):
        """Log items with msg and full redacted; items that still leak are left out and counted."""
        out = []
        for i in items:
            j = {k: self.text(event(v) if k == "full" else v) if k in ("msg", "full") else v for k, v in i.items()}
            if any(isinstance(v, str) and self.check.search(v) for v in j.values()):
                with self.lock:
                    self.dropped += 1
                continue
            out.append(j)
        return out


def event(s):
    """A proving event's JSON without fields no public page reads."""
    if not isinstance(s, str) or not s.startswith("{"):
        return s
    try:
        d = json.loads(s)
    except ValueError:
        return MODE_RE.sub("", s)
    if not isinstance(d, dict):
        return s
    d.pop("mode", None)
    return json.dumps(d, separators=(",", ":"), ensure_ascii=False)


def snapshot(d, red):
    """The /api answer with redacted bad lines, without services or devices."""
    d = dict(d)
    bad = [x for x in (red.lines([{"t": b[0], "msg": b[1]}]) for b in d.pop("bad", None) or []) if x]
    d.update(bad=[[x[0]["t"], x[0]["msg"]] for x in bad], bad_n=len(bad), public=True)
    st = dict(d.get("status") or {})
    st.update(containers={}, units={}, box=None)
    st["disk"] = {k: {a: b for a, b in v.items() if a not in ("dev", "mount")} for k, v in (st.get("disk") or {}).items()}
    d["status"] = st
    return d


def allowed(path, static):
    return path in PAGES or path in API or path in static or bool(OPEN_RE.match(path))


def client(peer, headers):
    """Cloudflare's client address when the peer is this machine, else the peer."""
    cf = (headers.get("CF-Connecting-IP") or "").strip()
    try:
        if cf and ipaddress.ip_address(peer).is_loopback:
            return str(ipaddress.ip_address(cf))
    except ValueError:
        pass
    return peer


class Limiter:
    """Token bucket per client: `rate` requests a minute, bursts of `burst`."""

    def __init__(self, rate=240, burst=120, keep=10000):
        self.rate, self.burst, self.keep, self.b, self.lock = rate / 60, burst, keep, {}, threading.Lock()

    def ok(self, key, now=None):
        now = time.monotonic() if now is None else now
        with self.lock:
            if len(self.b) > self.keep:
                self.b = {k: v for k, v in self.b.items() if now - v[1] < 120}
            tokens, t = self.b.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - t) * self.rate)
            if tokens < 1:
                self.b[key] = (tokens, now)
                return False
            self.b[key] = (tokens - 1, now)
            return True


class Cache:
    """API answers shared for `ttl` s so a crowd asks the tracker once."""

    def __init__(self, ttl=3, keep=256):
        self.ttl, self.keep, self.d, self.lock = ttl, keep, {}, threading.Lock()

    def get(self, key):
        with self.lock:
            v = self.d.get(key)
            return v[1] if v and time.monotonic() - v[0] < self.ttl else None

    def put(self, key, val):
        with self.lock:
            if len(self.d) >= self.keep:
                now = time.monotonic()
                self.d = {k: v for k, v in self.d.items() if now - v[0] < self.ttl}
                if len(self.d) >= self.keep:
                    self.d.clear()
            self.d[key] = (time.monotonic(), val)


def filter_body(path, body, ctype, scrub, red):
    """Public form of one 200 answer."""
    if ctype.startswith("application/json"):
        d = json.loads(body)
        if path in ("/api", "/api/") and isinstance(d, dict):
            d = snapshot(d, red)
        return json.dumps(scrub(d)).encode()
    if ctype.startswith("text/html"):
        for a, b in HTML:
            body = body.replace(a, b)
    return body
