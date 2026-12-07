#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Starts the configured z6m processes in order, restarts a crashed one with back-off without
touching the others, writes one log per process and a state file that `z6m health` reads.

Config: built-in defaults, then the JSON file (--config, default /config/z6m.json when present),
then environment overrides: Z6M_ROLE, and Z6M__<section>__<key>[__<key>]=<JSON or text>."""
import argparse
import copy
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.request

OPT = os.environ.get("Z6M_OPT", "/opt/z6m")
ZISK_VERSION = os.environ.get("ZISK_VERSION", "1.4.0-alpha")

DEFAULTS = {
    "role": "all",
    "data_dir": "/data",
    "log_dir": "/data/logs",
    "log_max_mb": 256,
    "log_keep": 3,
    "node": {
        "enabled": True,
        "db": "/data/node/state.mdbx",
        "extent_dir": "",
        "jwt": "/secrets/jwt.hex",
        "authrpc": "127.0.0.1:28561",
        "diff": "127.0.0.1:28572",
        "beacon": "127.0.0.1:25052",
        "workers": 4,
        "keep_witness": 256,
        "witness_dump_dir": "/data/witness_dump",
        "witness_dump_keep": 1024,
        "save_diff_dir": "/data/diffs",
        "save_diff_every": 1200,
        "retention": 1536,
        "stub_storage_leaves": True,
        "no_hash_nodes": False,
        "extra_args": [],
        "stop_timeout_s": 600,
        "head_max_age_s": 120,
    },
    "provers": {
        "lock_dir": "/data/run/gpu-locks",
        "keys_dir": "/keys",
        "zisk": {
            "enabled": True,
            "listen": "127.0.0.1:18931",
            "gpus": [0, 1],
            "max_blocks_per_proof": 10,
            "range_batching": "adaptive",
            "range_batch_min": 5,
            "resident_idle_s": 30,
            "extra_args": [],
            "stop_timeout_s": 60,
        },
        "airbender": {
            "enabled": True,
            "listen": "127.0.0.1:18932",
            "gpus": [1],
            "idle_s": 60,
            "extra_args": [],
            "stop_timeout_s": 60,
            "feed": True,
            "feed_max_inflight": 2,
        },
        "yield": {"enabled": True, "lag_blocks": 200, "resume_lag_blocks": 20, "resume_hold_s": 600},
    },
    "loop": {
        "enabled": False,
        "run_dir": "/data/run/live",
        "range_size": 10,
        "settle_depth": 2,
        "settle_chain": "sepolia",
        "settle_contract": "",
        "settle_rpc": "",
        "poster_key_file": "/secrets/poster.key",
        "extra": {},
        "stop_timeout_s": 60,
    },
    "txfeed": {"enabled": False, "args": [], "stop_timeout_s": 10},
}

ROLES = {
    "node": ["node"],
    "prover": ["prove-zisk", "prove-airbender", "airbender-feed"],
    "loop": ["live"],
    "txfeed": ["txfeed"],
}
ROLES["all"] = ROLES["node"] + ROLES["prover"] + ROLES["loop"] + ROLES["txfeed"]
ORDER = ["node", "prove-zisk", "prove-airbender", "airbender-feed", "live", "txfeed"]


def merge(base, over):
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            merge(base[k], v)
        else:
            base[k] = v
    return base


def load_config(path):
    cfg = copy.deepcopy(DEFAULTS)
    if path and os.path.isfile(path):
        with open(path) as f:
            merge(cfg, json.load(f))
    elif path and path != "/config/z6m.json":
        raise SystemExit("config file not found: %s" % path)
    for k, v in sorted(os.environ.items()):
        if not k.startswith("Z6M__"):
            continue
        keys = [p.lower() for p in k[5:].split("__") if p]
        try:
            val = json.loads(v)
        except ValueError:
            val = v
        d = cfg
        for p in keys[:-1]:
            d = d.setdefault(p, {})
        d[keys[-1]] = val
    if os.environ.get("Z6M_ROLE"):
        cfg["role"] = os.environ["Z6M_ROLE"]
    return cfg


def wanted(cfg):
    names = []
    for r in str(cfg["role"]).replace(" ", "").split(","):
        if r in ROLES:
            names += ROLES[r]
        elif r in ORDER:
            names.append(r)
        else:
            raise SystemExit("unknown role %r (node, prover, loop, txfeed, all, or a process name)" % r)
    on = {"node": cfg["node"]["enabled"], "prove-zisk": cfg["provers"]["zisk"]["enabled"],
          "prove-airbender": cfg["provers"]["airbender"]["enabled"],
          "airbender-feed": cfg["provers"]["airbender"]["enabled"] and cfg["provers"]["airbender"]["feed"],
          "live": cfg["loop"]["enabled"], "txfeed": cfg["txfeed"]["enabled"]}
    return [n for n in ORDER if n in names and on[n]]


def http_get(url, timeout=3):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode() or "null")


def gpu_count():
    try:
        out = subprocess.run(["nvidia-smi", "-L"], capture_output=True, text=True, timeout=20)
        return sum(1 for line in out.stdout.splitlines() if line.startswith("GPU ")) if out.returncode == 0 else 0
    except (OSError, subprocess.TimeoutExpired):
        return 0


def csv(v):
    return ",".join(str(x) for x in v)


class Proc:
    def __init__(self, name, argv, env=None, cwd=None, stop_timeout=30, precheck=None, deps=(), ready=None):
        self.name, self.argv, self.env, self.cwd = name, argv, env or {}, cwd
        self.stop_timeout, self.precheck, self.deps, self.ready = stop_timeout, precheck, deps, ready
        self.p = None
        self.state, self.reason = "waiting", ""
        self.restarts, self.failures, self.next_start, self.started_at = 0, 0, 0.0, 0.0
        self.last_exit = None
        self.yielded = False


class Supervisor:
    def __init__(self, cfg):
        self.cfg = cfg
        self.run_dir = os.path.join(cfg["data_dir"], "run")
        self.state_file = os.path.join(self.run_dir, "supervisor", "state.json")
        self.stopping = False
        self.lock = threading.Lock()
        self.node_head, self.node_head_ts = None, 0.0
        self.lag_low_since = None
        self.procs = {n: self.build(n) for n in wanted(cfg)}
        os.makedirs(cfg["log_dir"], exist_ok=True)
        os.makedirs(os.path.dirname(self.state_file), exist_ok=True)
        self.slog = open(os.path.join(cfg["log_dir"], "supervisor.log"), "a", buffering=1)

    def log(self, msg):
        line = "%s supervisor: %s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), msg)
        print(line, flush=True)
        self.slog.write(line + "\n")

    def zisk_env(self):
        keys = self.cfg["provers"]["keys_dir"]
        home = os.path.join(keys, "zisk-%s" % ZISK_VERSION, "home-blake3")
        return {"ZISK_HOME": home, "ZISK_VERSION": ZISK_VERSION, "CUDA_DEVICE_ORDER": "PCI_BUS_ID",
                "Z6M_KEYS_DIR": keys, "CARGO_TARGET_DIR": os.path.join(self.run_dir, "zisk-target"),
                "TMPDIR": os.path.join(self.run_dir, "tmp")}

    def build(self, name):
        c, run = self.cfg, self.run_dir
        n, pz, pa, lp = c["node"], c["provers"]["zisk"], c["provers"]["airbender"], c["loop"]
        locks = c["provers"]["lock_dir"]
        if name == "node":
            ah, ap = n["authrpc"].rsplit(":", 1)
            dh, dp = n["diff"].rsplit(":", 1)
            argv = ["z6m_node", "--db", n["db"], "--jwt-secret", n["jwt"], "--authrpc-addr", ah, "--authrpc-port", ap,
                    "--diff-addr", dh, "--diff-port", dp, "--workers", str(n["workers"]),
                    "--keep-witness", str(n["keep_witness"]), "--bal", "--catchup-cl", n["beacon"],
                    "--witness-dump-dir", n["witness_dump_dir"], "--witness-dump-keep", str(n["witness_dump_keep"]),
                    "--diff-workers", "8", "--diff-idle-ms", "2000"]
            if n["save_diff_dir"]:
                argv += ["--save-diff", n["save_diff_dir"], "--save-diff-every", str(n["save_diff_every"]),
                         "--retention", str(n["retention"])]
            if n["extent_dir"]:
                argv += ["--extent-dir", n["extent_dir"]]
            if n["stub_storage_leaves"]:
                argv.append("--stub-storage-leaves")
            if n["no_hash_nodes"]:
                argv.append("--no-hash-nodes")
            return Proc(name, argv + list(n["extra_args"]), cwd=os.path.dirname(n["db"]), stop_timeout=n["stop_timeout_s"],
                        precheck=self.check_node, ready=lambda: http_get("http://%s/health" % n["diff"]))
        if name == "prove-zisk":
            argv = ["z6m-prove-zisk", "--jobs-dir", os.path.join(run, "jobs-zisk"), "--listen", pz["listen"],
                    "--gpu-pool", locks, "--gpus", csv(pz["gpus"]),
                    "--max-blocks-per-proof", str(pz["max_blocks_per_proof"]), "--range-batching", pz["range_batching"],
                    "--range-batch-min", str(pz["range_batch_min"]), "--zisk-resident-idle-s", str(pz["resident_idle_s"])]
            return Proc(name, argv + list(pz["extra_args"]), env=self.zisk_env(), cwd=run, stop_timeout=pz["stop_timeout_s"],
                        precheck=self.check_zisk, ready=lambda: http_get("http://%s/v1/health" % pz["listen"]))
        if name == "prove-airbender":
            argv = ["z6m-prove-airbender", "--jobs-dir", os.path.join(run, "jobs-airbender"), "--listen", pa["listen"],
                    "--gpu-pool", locks, "--gpus", csv(pa["gpus"]), "--airbender-idle-s", str(pa["idle_s"])]
            env = dict(self.zisk_env(), Z6M_AIRBENDER_DIR=os.path.join(run, "airbender"))
            return Proc(name, argv + list(pa["extra_args"]), env=env, cwd=run, stop_timeout=pa["stop_timeout_s"],
                        precheck=self.check_gpu, ready=lambda: http_get("http://%s/v1/health" % pa["listen"]))
        if name == "airbender-feed":
            argv = ["z6m-airbender-feed", "--dump-dir", n["witness_dump_dir"], "--server", "http://%s" % pa["listen"],
                    "--out", os.path.join(run, "airbender"), "--max-inflight", str(pa["feed_max_inflight"]),
                    "--jobs-dir", os.path.join(run, "jobs-airbender")]
            return Proc(name, argv, cwd=run, stop_timeout=15, deps=("prove-airbender",))
        if name == "live":
            return Proc(name, ["python3", "-I", os.path.join(OPT, "src/rollup/live/z6m_live.py"), "--config",
                               self.write_live_config()], env=self.zisk_env(), cwd=run,
                        stop_timeout=lp["stop_timeout_s"], precheck=self.check_live, deps=("node", "prove-zisk"))
        if name == "txfeed":
            return Proc(name, ["z6m-txfeed"] + list(c["txfeed"]["args"]), cwd=run,
                        stop_timeout=c["txfeed"]["stop_timeout_s"], deps=("node",))
        raise SystemExit("unknown process %s" % name)

    def write_live_config(self):
        c, lp = self.cfg, self.cfg["loop"]
        elf = os.path.join(OPT, "guest/zisk/z6m_guest.elf")
        live = {"run_dir": lp["run_dir"], "chain": "gnosis", "chain_id": 100, "witness_source": "dump",
                "dump_dir": c["node"]["witness_dump_dir"], "node_url": "http://%s" % c["node"]["diff"],
                "driver": "/opt/z6m/bin/z6m_rollup", "guest_cmd": os.path.join(OPT, "src/rollup/guest/z6m_zisk_guest.sh"),
                "elf": elf, "elf_sha256": os.environ.get("Z6M_GUEST_SHA256", ""), "guest_elf": elf,
                "ziskemu": "ziskemu", "backend": "zisk", "keys_json": os.path.join(OPT, "guest/zisk/keys.json"),
                "zisk_host": "z6m_prover_zisk", "prover_url": "http://%s" % c["provers"]["zisk"]["listen"],
                "prover": "zisk", "range_job": True, "range_size": lp["range_size"], "settle_depth": lp["settle_depth"],
                "vectors": os.path.join(OPT, "src/rollup/vectors/public_values_v1_gnosis.json"),
                "contracts_dir": os.path.join(OPT, "src/contracts"), "settle_chain": lp["settle_chain"]}
        if lp["settle_chain"] != "anvil":
            live.update(settle_contract=lp["settle_contract"], poster_key_file=lp["poster_key_file"])
            if lp["settle_rpc"]:
                live["settle_rpc"] = lp["settle_rpc"]
        live.update(lp["extra"])
        path = os.path.join(self.run_dir, "live-config.json")
        os.makedirs(self.run_dir, exist_ok=True)
        with open(path + ".tmp", "w") as f:
            json.dump(live, f, indent=1)
        os.replace(path + ".tmp", path)
        return path

    def check_node(self):
        n = self.cfg["node"]
        db_dir = os.path.dirname(n["db"])
        if os.path.exists(os.path.join(db_dir, "SYNC_FAILED")):
            return "%s/SYNC_FAILED exists: inspect the node log, then remove it to start" % db_dir
        if not os.path.exists(n["db"]):
            return ("no state database at %s: restore it from the state release first "
                    "(docs/rollup/z6m-container.md, first start)" % n["db"])
        if not os.access(n["jwt"], os.R_OK):
            return "JWT secret %s missing or unreadable (mount it read-only, mode 0400)" % n["jwt"]
        return None

    def check_gpu(self):
        return None if gpu_count() > 0 else "no GPU visible: run the container with GPUs (--gpus)"

    def check_zisk(self):
        env = dict(os.environ, **self.zisk_env())
        r = subprocess.run(["bash", "-c", ". %s/bin/z6m-env.sh && z6m_zisk_keys_ok" % OPT], env=env)
        if r.returncode != 0:
            return "ZisK keys missing under %s: run 'z6m zisk-keys' once" % env["ZISK_HOME"]
        return self.check_gpu()

    def check_live(self):
        lp = self.cfg["loop"]
        if lp["settle_chain"] == "anvil":
            if not (lp["extra"].get("verifier_address") or lp["extra"].get("deploy_verifier")):
                return "loop settles on anvil: set loop.extra.verifier_address or loop.extra.deploy_verifier"
            return None
        if not lp["settle_contract"]:
            return "loop.settle_contract is empty (settlement_deployments.md names the deployed contract)"
        if not os.path.isfile(lp["poster_key_file"]):
            return "poster key %s missing (mount it read-only, mode 0400)" % lp["poster_key_file"]
        return None

    def logfile(self, name):
        return os.path.join(self.cfg["log_dir"], name + ".log")

    def pump(self, name, fd):
        path, cap, keep = self.logfile(name), int(self.cfg["log_max_mb"]) << 20, int(self.cfg["log_keep"])
        f = open(path, "ab")
        size = f.tell()
        while True:
            try:
                b = os.read(fd, 65536)
            except OSError:
                break
            if not b:
                break
            f.write(b)
            f.flush()
            size += len(b)
            if size > cap:
                f.close()
                for i in range(keep - 1, 0, -1):
                    if os.path.exists("%s.%d" % (path, i)):
                        os.replace("%s.%d" % (path, i), "%s.%d" % (path, i + 1))
                os.replace(path, path + ".1")
                f, size = open(path, "ab"), 0
        os.close(fd)
        f.close()

    def start(self, pr):
        r, w = os.pipe()
        env = dict(os.environ, **pr.env)
        os.makedirs(pr.cwd or self.run_dir, exist_ok=True)
        try:
            pr.p = subprocess.Popen(pr.argv, stdin=subprocess.DEVNULL, stdout=w, stderr=w, env=env, cwd=pr.cwd,
                                    start_new_session=True)
        except OSError as ex:
            os.close(r)
            os.close(w)
            self.failed(pr, "cannot start: %s" % ex)
            return
        os.close(w)
        threading.Thread(target=self.pump, args=(pr.name, r), daemon=True).start()
        pr.state, pr.reason, pr.started_at = "starting", "", time.time()
        self.log("%s started pid %d: %s" % (pr.name, pr.p.pid, " ".join(pr.argv)))

    def failed(self, pr, why):
        up = time.time() - pr.started_at if pr.started_at else 0
        pr.failures = 1 if up > 600 else pr.failures + 1
        delay = min(5 * 2 ** (pr.failures - 1), 300)
        pr.state, pr.reason, pr.next_start, pr.p = "backoff", why, time.time() + delay, None
        pr.restarts += 1
        self.log("%s %s; restart in %d s (log %s)" % (pr.name, why, delay, self.logfile(pr.name)))

    def stop(self, pr, why):
        if not pr.p:
            return
        self.log("%s stopping (%s), up to %d s" % (pr.name, why, pr.stop_timeout))
        try:
            os.killpg(pr.p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            pr.p.wait(pr.stop_timeout)
        except subprocess.TimeoutExpired:
            self.log("%s did not stop in %d s: SIGKILL" % (pr.name, pr.stop_timeout))
            try:
                os.killpg(pr.p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            pr.p.wait()
        self.log("%s stopped, exit %s" % (pr.name, pr.p.returncode))
        pr.last_exit, pr.p = pr.p.returncode, None

    def dep_ok(self, pr):
        for d in pr.deps:
            dp = self.procs.get(d)
            if dp is not None and dp.state != "running":
                return "waiting for %s (%s)" % (d, dp.state)
        return None

    def poll_node_head(self):
        n = self.procs.get("node")
        if not n or n.state != "running":
            return
        try:
            head = int(http_get("http://%s/checkpoint" % self.cfg["node"]["diff"], timeout=5)["head"])
        except Exception:
            return
        if head != self.node_head:
            self.node_head, self.node_head_ts = head, time.time()

    def arbitrate(self):
        y = self.cfg["provers"]["yield"]
        ab = [self.procs[k] for k in ("prove-airbender", "airbender-feed") if k in self.procs]
        if not (y["enabled"] and ab and "prove-zisk" in self.procs):
            return
        try:
            with open(os.path.join(self.cfg["loop"]["run_dir"], "live", "status.json")) as f:
                lag = json.load(f).get("provenLag")
        except (OSError, ValueError):
            return
        if lag is None:
            return
        now = time.time()
        if lag >= y["lag_blocks"] and not ab[0].yielded:
            self.log("ZisK proven lag %d >= %d: Airbender yields its card to ZisK" % (lag, y["lag_blocks"]))
            for pr in reversed(ab):
                pr.yielded = True
                self.stop(pr, "yield to ZisK")
                pr.state, pr.reason = "yielded", "ZisK proven lag %d" % lag
            self.lag_low_since = None
        elif ab[0].yielded:
            if lag > y["resume_lag_blocks"]:
                self.lag_low_since = None
            elif self.lag_low_since is None:
                self.lag_low_since = now
            elif now - self.lag_low_since >= y["resume_hold_s"]:
                self.log("ZisK proven lag %d for %d s: Airbender resumes" % (lag, y["resume_hold_s"]))
                for pr in ab:
                    pr.yielded, pr.state, pr.reason, pr.next_start = False, "waiting", "", 0.0

    def write_state(self):
        s = {"v": 1, "ts": time.time(), "pid": os.getpid(), "role": self.cfg["role"],
             "zisk_bundle": os.environ.get("ZISK_BUNDLE", ""), "revision": os.environ.get("ZILKWORM_REVISION", ""),
             "node": {"diff": self.cfg["node"]["diff"], "head": self.node_head, "headTs": self.node_head_ts,
                      "headMaxAgeS": self.cfg["node"]["head_max_age_s"]},
             "loopStatus": os.path.join(self.cfg["loop"]["run_dir"], "live", "status.json"),
             "procs": {n: {"state": pr.state, "reason": pr.reason, "pid": pr.p.pid if pr.p else None,
                           "restarts": pr.restarts, "startedAt": pr.started_at, "lastExit": pr.last_exit,
                           "log": self.logfile(n)} for n, pr in self.procs.items()}}
        if "prove-zisk" in self.procs:
            s["zisk"] = {"listen": self.cfg["provers"]["zisk"]["listen"]}
        if "prove-airbender" in self.procs:
            s["airbender"] = {"listen": self.cfg["provers"]["airbender"]["listen"]}
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump(s, f)
        os.replace(tmp, self.state_file)

    def step(self):
        now = time.time()
        for name in ORDER:
            pr = self.procs.get(name)
            if pr is None or pr.yielded:
                continue
            if pr.p is not None:
                rc = pr.p.poll()
                if rc is not None:
                    pr.last_exit = rc
                    self.failed(pr, "exited with %s" % (rc if rc >= 0 else "signal %d" % -rc))
                    continue
                if pr.state == "starting":
                    try:
                        if pr.ready:
                            pr.ready()
                        pr.state = "running"
                        self.log("%s ready" % name)
                    except Exception:
                        pass
                continue
            if now < pr.next_start:
                continue
            why = self.dep_ok(pr)
            if why:
                pr.state, pr.reason, pr.next_start = "waiting", why, now + 2
                continue
            why = pr.precheck() if pr.precheck else None
            if why:
                if why != pr.reason:
                    self.log("%s blocked: %s" % (name, why))
                pr.state, pr.reason, pr.next_start = "blocked", why, now + 30
                continue
            self.start(pr)

    def run(self):
        if not self.procs:
            raise SystemExit("role %r selects no enabled process" % self.cfg["role"])
        self.log("role %s: %s" % (self.cfg["role"], ", ".join(self.procs)))
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, self.on_signal)
        last_slow = 0.0
        while not self.stopping:
            self.step()
            if time.time() - last_slow >= 15:
                self.poll_node_head()
                self.arbitrate()
                last_slow = time.time()
            self.write_state()
            time.sleep(2)
        for name in reversed(ORDER):
            pr = self.procs.get(name)
            if pr and pr.p:
                self.stop(pr, "shutdown")
            if pr:
                pr.state = "stopped"
        self.write_state()
        self.log("all processes stopped")
        return 0

    def on_signal(self, signum, _frame):
        if not self.stopping:
            self.log("signal %d: stopping in reverse order (node last)" % signum)
        self.stopping = True


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", default=os.environ.get("Z6M_CONFIG", "/config/z6m.json"))
    ap.add_argument("--print-config", action="store_true", help="print the merged config and the processes, then exit")
    a = ap.parse_args()
    cfg = load_config(a.config)
    if a.print_config:
        print(json.dumps({"config": cfg, "processes": wanted(cfg)}, indent=1))
        return 0
    return Supervisor(cfg).run()


if __name__ == "__main__":
    sys.exit(main())
