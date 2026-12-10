#!/usr/bin/env python3
# usage: traffic.py setup | wave N [gap_s] | l2 N     (uses state in traffic.json)
import json, os, subprocess, sys, time, secrets, urllib.request
Z = os.environ["STATE"]; ST = Z + "/traffic.json"; ENC = os.environ["ENC"]
def sh(*a):
    r = subprocess.run(["cast", *a], capture_output=True, text=True)
    if r.returncode: raise SystemExit("cast %s: %s" % (" ".join(a[:3]), r.stderr))
    return r.stdout.strip()
def port(s, p):
    o = subprocess.run(["kurtosis", "port", "print", ENC, s, p], capture_output=True, text=True).stdout.strip()
    return o if o.startswith("http") else "http://" + o
L1 = port("el-1-reth-lighthouse", "rpc"); L2 = port("eez-node", "l2-rpc"); L1F = port("eez-node", "l1-xchain"); L2F = port("eez-node", "l2-xchain")
K2 = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
EEZL2 = "0x4200000000000000000000000000000000000007"
SETTER_INIT = "0x666004356000550060005260076019f3"
os.makedirs(Z + "/deployments", exist_ok=True)
subprocess.run(["kurtosis", "files", "download", ENC, "eez-deployments", Z + "/deployments"], capture_output=True)
dep = dict(l.strip().split("=", 1) for l in open(Z + "/deployments/deployments.env") if "=" in l and not l.startswith("#"))
EEZ = dep["EEZ_REGISTRY_ADDRESS"]; RID = dep["EEZ_ROLLUP_ID"]
def gp(rpc):
    b = json.load(urllib.request.urlopen(urllib.request.Request(rpc, json.dumps({"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["latest",False]}).encode(), {"content-type":"application/json"})))["result"]
    return str(2 * int(b.get("baseFeePerGas", "0x3b9aca00"), 16) + 1000000000)
def raw_send(url, raw):
    r = json.load(urllib.request.urlopen(urllib.request.Request(url, json.dumps({"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":[raw]}).encode(), {"content-type":"application/json"}), timeout=30))
    if "error" in r: raise SystemExit("send: %s" % r["error"])
    return r["result"]
def mk(rpc, key, nonce, to, sig=None, args=(), value=None, gas=600000):
    a = ["mktx", "--rpc-url", rpc, "--private-key", key, "--nonce", str(nonce), "--gas-limit", str(gas), "--gas-price", gp(rpc), "--priority-gas-price", "1"]
    if value is not None: a += ["--value", str(value)]
    a += [to] + ([sig] + list(args) if sig else [])
    return sh(*a)
def wait_receipt(rpc, h, t=600):
    end = time.time() + t
    while time.time() < end:
        r = subprocess.run(["cast", "receipt", "--rpc-url", rpc, h, "--json"], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip(): return json.loads(r.stdout)
        time.sleep(3)
    raise SystemExit("no receipt " + h)
def send_wait(rpc, key, *a, **kw):
    n = int(sh("nonce", "--rpc-url", rpc, sh("wallet", "address", "--private-key", key)))
    h = raw_send(rpc, mk(rpc, key, n, *a, **kw)); return wait_receipt(rpc, h)
def create(rpc, key, init):
    n = int(sh("nonce", "--rpc-url", rpc, sh("wallet", "address", "--private-key", key)))
    a = ["mktx", "--rpc-url", rpc, "--private-key", key, "--nonce", str(n), "--gas-limit", "300000", "--gas-price", gp(rpc), "--priority-gas-price", "1", "--create", init]
    return wait_receipt(rpc, raw_send(rpc, sh(*a)))["contractAddress"]
cmd = sys.argv[1]
if cmd == "setup":
    s = {"in_key": "0x" + secrets.token_hex(32), "out_key": "0x" + secrets.token_hex(32)}
    ia = sh("wallet", "address", "--private-key", s["in_key"]); oa = sh("wallet", "address", "--private-key", s["out_key"])
    send_wait(L1, K2, ia, value="10ether", gas=21000); send_wait(L2, K2, oa, value="10ether", gas=21000)
    s["l2_setter"] = create(L2, K2, SETTER_INIT); s["l1_setter"] = create(L1, K2, SETTER_INIT)
    s["l2_dep_recipient"] = "0x" + secrets.token_hex(20); s["l1_wd_recipient"] = "0x" + secrets.token_hex(20)
    def l1proxy(t):
        p = sh("call", "--rpc-url", L1, EEZ, "computeCrossChainProxyAddress(address,uint64)(address)", t, RID)
        send_wait(L1, K2, EEZ, "createCrossChainProxy(address,uint64)", [t, RID], gas=1500000); return p
    def l2proxy(t):
        p = sh("call", "--rpc-url", L2, EEZL2, "computeCrossChainProxyAddress(address,uint64)(address)", t, "0")
        send_wait(L2, K2, EEZL2, "createCrossChainProxy(address,uint64)", [t, "0"], gas=1500000); return p
    s["in_setter_proxy"] = l1proxy(s["l2_setter"]); s["in_dep_proxy"] = l1proxy(s["l2_dep_recipient"])
    s["out_setter_proxy"] = l2proxy(s["l1_setter"]); s["out_wd_proxy"] = l2proxy(s["l1_wd_recipient"])
    json.dump(s, open(ST, "w"), indent=1); print(json.dumps(s, indent=1))
elif cmd == "wave":
    s = json.load(open(ST)); n = int(sys.argv[2]); gap = float(sys.argv[3]) if len(sys.argv) > 3 else 20
    sides = sys.argv[4] if len(sys.argv) > 4 else "both"
    ia = sh("wallet", "address", "--private-key", s["in_key"]); oa = sh("wallet", "address", "--private-key", s["out_key"])
    inn = int(sh("nonce", "--rpc-url", L1, ia)); outn = int(sh("nonce", "--rpc-url", L2, oa)); base = int(time.time()) % 100000
    NS = Z + "/nonces.json"; saved = json.load(open(NS)) if os.path.exists(NS) else {}
    inn = max(inn, saved.get("in", 0)); outn = max(outn, saved.get("out", 0))
    for w in range(n):
        v = base * 10 + w
        for side, url, rpc, key, nonce, to, sig, args, val in (
            ("in", L1F, L1, s["in_key"], inn, s["in_setter_proxy"], "setValue(uint256)", [str(v)], None),
            ("in", L1F, L1, s["in_key"], inn + 1, s["in_dep_proxy"], None, [], 10**13 * (w + 1)),
            ("out", L2F, L2, s["out_key"], outn, s["out_setter_proxy"], "setValue(uint256)", [str(v)], None),
            ("out", L2F, L2, s["out_key"], outn + 1, s["out_wd_proxy"], None, [], 5 * 10**12 * (w + 1))):
            if sides != "both" and side != sides: continue
            h = raw_send(url, mk(rpc, key, nonce, to, sig, args, val)); print(side, "sent", h, flush=True)
        inn += 2 * (sides != "out"); outn += 2 * (sides != "in")
        json.dump({"in": inn, "out": outn}, open(NS, "w")); time.sleep(gap)
elif cmd == "fund":
    s = json.load(open(ST)); ia = sh("wallet", "address", "--private-key", s["in_key"]); inn = int(sh("nonce", "--rpc-url", L1, ia))
    print(raw_send(L1F, mk(L1, s["in_key"], inn, s["in_dep_proxy"], None, [], sys.argv[2] if len(sys.argv) > 2 else "1ether")))
elif cmd == "l2":
    for i in range(int(sys.argv[2])):
        send_wait(L2, K2, "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", value="0.01ether", gas=21000)
