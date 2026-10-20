#!/usr/bin/env python3
"""Local TLS terminator + debug_getRawBlock translator.

z6m's http_client is deliberately TLS-free (see http_client.hpp), so a remote
EL provider goes behind this bridge. Public RPCs also disable debug_* methods,
so debug_getRawBlock is rebuilt here from eth_getBlockByNumber (+ eth_getRaw
TransactionByHash for the bodies) and canonical RLP re-encoding:

  header fields, withdrawals: taken from the block JSON
  transactions:               raw envelope bytes from eth_getRawTransactionByHash
  self-check:                 keccak(rlp(header)) must equal the JSON "hash" --
                              any field-order or encoding mistake is loud, and a
                              wrong body is caught by z6m's own root check.

Everything else is proxied verbatim.

Usage: rpc-bridge.py <listen-port> <upstream-host> [upstream-port] [--translate]
  --translate: rebuild debug_getRawBlock from eth_getBlockByNumber + raw txs
               (for public RPCs that disable debug_*); plain passthrough when
               the upstream serves debug methods itself (e.g. a local Erigon).
"""
import http.client
import http.server
import json
import ssl
import subprocess
import sys
import threading

ARGS = [a for a in sys.argv[1:] if a != "--translate"]
TRANSLATE = "--translate" in sys.argv
UPSTREAM_HOST = ARGS[1] if len(ARGS) > 1 else "ethereum-rpc.publicnode.com"
UPSTREAM_PORT = int(ARGS[2]) if len(ARGS) > 2 else 443
LISTEN_PORT = int(ARGS[0]) if ARGS else 8599
LOCAL_HTTP = UPSTREAM_HOST in ("127.0.0.1", "localhost")


def connect():
    if LOCAL_HTTP:
        return http.client.HTTPConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=30)
    return http.client.HTTPSConnection(UPSTREAM_HOST, UPSTREAM_PORT, timeout=30, context=_ssl_ctx)

HOP_HEADERS = {"connection", "keep-alive", "transfer-encoding", "te", "trailers", "upgrade", "proxy-authorization", "proxy-authenticate"}

_ssl_ctx = ssl.create_default_context()
_lock = threading.Lock()


def upstream(body_bytes):
    conn = connect()
    try:
        conn.request("POST", "/", body=body_bytes, headers={"content-type": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def rpc(method, params):
    st, data = upstream(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode())
    j = json.loads(data)
    if "error" in j:
        raise RuntimeError(f"{method}: {j['error']}")
    return j["result"]


def keccak256(b):
    out = subprocess.run(["openssl", "dgst", "-keccak-256"], input=b, capture_output=True)
    return bytes.fromhex(out.stdout.decode().split("= ")[1].strip())


# --- RLP ---
def rlp_scal(v: int) -> bytes:
    if v == 0:
        return b""
    return v.to_bytes((v.bit_length() + 7) // 8, "big")


def rlp_item(b: bytes) -> bytes:
    if len(b) == 1 and b[0] < 0x80:
        return b
    if len(b) < 56:
        return bytes([0x80 + len(b)]) + b
    n = len(b).to_bytes((len(b).bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(n)]) + n + b


def rlp_list(items: list) -> bytes:
    body = b"".join(items)
    if len(body) < 56:
        return bytes([0xC0 + len(body)]) + body
    n = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([0xF7 + len(n)]) + n + body


def as_bytes(v: str) -> bytes:
    return bytes.fromhex(v[2:] if v.startswith("0x") else v)


# Canonical mainnet header field order; fields absent from the JSON (older
# forks) are simply absent from the list -- the keccak self-check gates it.
HEADER_FIELDS = ["parentHash", "sha3Uncles", "miner", "stateRoot", "transactionsRoot",
                 "receiptsRoot", "logsBloom", "difficulty", "number", "gasLimit",
                 "gasUsed", "timestamp", "extraData", "mixHash", "nonce",
                 "baseFeePerGas", "withdrawalsRoot", "blobGasUsed", "excessBlobGas",
                 "parentBeaconBlockRoot", "requestsHash"]
QUANTITY_FIELDS = {"difficulty", "number", "gasLimit", "gasUsed", "timestamp",
                   "baseFeePerGas", "blobGasUsed", "excessBlobGas"}


def header_bytes(bj: dict) -> bytes:
    parts = []
    for f in HEADER_FIELDS:
        if f not in bj:
            continue
        if f in QUANTITY_FIELDS:
            parts.append(rlp_item(rlp_scal(int(bj[f], 16))))
        else:
            parts.append(rlp_item(as_bytes(bj[f])))
    return rlp_list(parts)


def encode_block(bj: dict, raw_txs: list) -> bytes:
    txs = []
    for raw in raw_txs:
        b = as_bytes(raw)
        txs.append(b if b[0] >= 0xC0 else rlp_item(b))  # legacy: already a list item
    wd = [[rlp_item(rlp_scal(int(w["index"], 16))), rlp_item(rlp_scal(int(w["validatorIndex"], 16))),
           rlp_item(as_bytes(w["address"])), rlp_item(rlp_scal(int(w["amount"], 16)))] for w in bj.get("withdrawals", [])]
    body_items = txs + [rlp_list(flatten(w)) for w in wd]
    return rlp_list([header_bytes(bj), rlp_list(body_items)])


def flatten(w):
    return [x for sub in w for x in sub]


_cache = {}


def raw_block_by_number(n: int) -> bytes:
    with _lock:
        if n in _cache:
            return _cache[n]
    bj = rpc("eth_getBlockByNumber", [hex(n), True])
    if bj is None:
        raise KeyError(n)
    hashes = [t["hash"] for t in bj["transactions"]]
    raw_txs = []
    for i in range(0, len(hashes), 50):  # batched: one round trip per 50 txs
        batch = [{"jsonrpc": "2.0", "id": j, "method": "eth_getRawTransactionByHash", "params": [h]}
                 for j, h in enumerate(hashes[i:i + 50])]
        st, data = upstream(json.dumps(batch).encode())
        for j, r in enumerate(json.loads(data)):
            if "error" in r or r.get("result") in (None, ""):
                raise RuntimeError(f"raw tx {j} missing")
            raw_txs.append(r["result"])
    block = encode_block(bj, raw_txs)
    h = keccak256(header_bytes(bj))
    if h != as_bytes(bj["hash"]):
        raise RuntimeError(f"header hash mismatch for {n}: computed {h.hex()} != {bj['hash']}")
    with _lock:
        _cache[n] = block
    return block


class Bridge(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send_json(self, j):
        data = json.dumps(j).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _forward(self):
        body = None
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n:
            body = self.rfile.read(n)
        try:
            with open("/home/somnath/Documents/code/ethnode/logs/rpc-bridge-requests.log", "a") as lf:
                lf.write(json.dumps({"method": self.command, "path": self.path,
                                     "body": (body[:160].decode("utf-8", "replace") if body else "")}) + "\n")
        except Exception:  # noqa: BLE001 - logging must never break the bridge
            pass
        if TRANSLATE and body and b"debug_getRawBlock" in body:
            try:
                req = json.loads(body)
                reqs = req if isinstance(req, list) else [req]
                out = [self._raw_block_entry(r) for r in reqs]
                self._send_json(out if isinstance(req, list) else out[0])
                return
            except Exception as e:  # noqa: BLE001 - answer, never crash
                self._send_json({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": str(e)}})
                return
        try:
            st, data = upstream(body)
            self.send_response(st)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as e:  # noqa: BLE001
            self.send_error(502, str(e))

    def _raw_block_entry(self, r):
        rid = r.get("id", 1)
        try:
            p = r["params"][0]
            if len(p) > 18:  # a 32-byte hash, not a quantity
                bj = rpc("eth_getBlockByHash", [p, False])
                p = bj["number"]
            blk = raw_block_by_number(int(p, 16))
            return {"jsonrpc": "2.0", "id": rid, "result": "0x" + blk.hex()}
        except Exception as e:  # noqa: BLE001
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(e)}}

    do_GET = do_POST = _forward

    def log_message(self, fmt, *args):  # quiet
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", LISTEN_PORT), Bridge).serve_forever()
