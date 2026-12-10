#!/usr/bin/env python3
"""eth_sendBundle forwarder for the devnet: sends a bundle's txs in order to the L1 execution client's mempool.
The pinned rbuilder builds no blocks at 48 s slots; reth's own payload builder then includes the txs in order
(the postBatch tip is above the user txs' 1 wei). usage: bundle_shim.py LISTEN_IP PORT L1_URL_FILE LOG"""
import hashlib, json, sys, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

IP, PORT, URL_FILE, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]


def l1(method, params):
    url = open(URL_FILE).read().strip()
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=20))


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def reply(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if req.get("method") != "eth_sendBundle":
            return self.reply(l1(req["method"], req.get("params", [])) | {"id": req.get("id")})
        p = req["params"][0]
        rec = {"t": time.time(), "target": int(p["blockNumber"], 16), "min_ts": p.get("minTimestamp"), "n": len(p["txs"]),
               "head": int(l1("eth_blockNumber", [])["result"], 16), "sent": []}
        for raw in p["txs"]:
            r = l1("eth_sendRawTransaction", [raw])
            rec["sent"].append(r.get("result") or {"error": r.get("error")})
        open(LOG, "a").write(json.dumps(rec) + "\n")
        self.reply({"jsonrpc": "2.0", "id": req.get("id"),
                    "result": {"bundleHash": "0x" + hashlib.sha256("".join(p["txs"]).encode()).hexdigest()}})


ThreadingHTTPServer((IP, PORT), H).serve_forever()
