#!/usr/bin/env python3
"""Feeds an EL's txpool into a z6m node's z6m_pendingTransactions over JSON-RPC."""
import argparse, http.client, json, signal, sys, time, urllib.request


class RpcError(Exception):
    pass


ERRS = (RpcError, OSError, ValueError, KeyError, TypeError, AttributeError, http.client.HTTPException)


def log(o):
    o = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **o}
    print(json.dumps(o, separators=(",", ":")), flush=True)


def post(url, body, timeout):
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def call(url, method, params, timeout):
    resp = post(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout)
    if not isinstance(resp, dict):
        raise RpcError(f"{method}: reply {str(resp)[:200]}")
    if "error" in resp:
        raise RpcError(f"{method}: {resp['error']}")
    return resp["result"]


def raw_txs(url, hashes, timeout):
    """hash -> raw hex; None on an explicit null."""
    body = [{"jsonrpc": "2.0", "id": i, "method": "eth_getRawTransactionByHash", "params": [h]}
            for i, h in enumerate(hashes)]
    resp = post(url, body, timeout)
    if not isinstance(resp, list):
        raise RpcError(f"batch reply: {str(resp)[:200]}")
    out = {}
    for r in resp:
        if not isinstance(r, dict):
            raise RpcError(f"batch entry: {str(r)[:200]}")
        if "error" in r:
            raise RpcError(f"eth_getRawTransactionByHash: {str(r['error'])[:200]}")
        i = r.get("id")
        if not (isinstance(i, int) and 0 <= i < len(hashes)) or "result" not in r:
            continue  # unmatched: retried at the next poll
        res = r["result"]
        if res is None or res == "0x":
            out[hashes[i]] = None
        elif isinstance(res, str) and res.startswith("0x"):
            out[hashes[i]] = res
        else:
            raise RpcError(f"raw tx result: {str(res)[:200]}")
    return out


def pool_hashes(content, pending_only):
    out = []
    for section in ("pending",) if pending_only else ("pending", "queued"):
        for by_nonce in (content.get(section) or {}).values():
            for tx in by_nonce.values():
                h = tx.get("hash")
                if h:
                    out.append(h.lower())
    return out


def node_chain_id(a):
    with urllib.request.urlopen(a.node.rstrip("/") + "/checkpoint", timeout=a.timeout) as r:
        return json.loads(r.read()).get("chain_id")


def main():
    ap = argparse.ArgumentParser(description="EL txpool -> z6m_pendingTransactions")
    ap.add_argument("--node", required=True, help="node diff-port URL")
    ap.add_argument("--el", default="http://127.0.0.1:8545", help="EL JSON-RPC with the txpool namespace")
    ap.add_argument("--poll", type=float, default=1.0, help="seconds between polls (min 1)")
    ap.add_argument("--chunk", type=int, default=100,
                    help="txs per fetch and per post (Erigon --rpc.batch.limit default 100)")
    ap.add_argument("--status-every", type=float, default=30.0)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--pending-only", action="store_true", help="skip the EL's queued section")
    ap.add_argument("--repost-every", type=float, default=60.0, help="re-post all held txs (0: never)")
    a = ap.parse_args()
    if a.poll < 1.0 or a.chunk < 1:
        ap.error("--poll must be >= 1 and --chunk >= 1")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))

    chain_id = None
    held = {}  # raw bytes of txs the EL holds
    nulls = set()  # listed hashes the EL answered null
    done = set()  # posted since the last repost
    c = dict(polls=0, el_pool=0, gone=0, posted=0, accepted=0, reposts=0, node_pending=None,
             el_err=0, node_err=0)
    last_err = {"el": None, "node": None}

    def fail(path, msg, e):
        c[path + "_err"] += 1
        if str(e) != last_err[path]:
            log({"warn": msg, "err": str(e)[:200]})
            last_err[path] = str(e)

    def poll(t0, last_repost):
        nonlocal chain_id
        if chain_id is None:
            el_id = int(call(a.el, "eth_chainId", [], a.timeout), 16)
            try:
                node_id = node_chain_id(a)
            except ERRS as e:
                fail("node", "node chain id unreadable", e)
                return last_repost
            last_err["node"] = None
            if node_id is not None and int(node_id) != el_id:
                log({"fatal": "chain id mismatch", "el": el_id, "node": int(node_id)})
                sys.exit(64)
            chain_id = el_id
            log({"start": True, "chain_id": chain_id, "el": a.el, "node": a.node})
        cur = dict.fromkeys(pool_hashes(call(a.el, "txpool_content", [], a.timeout), a.pending_only))
        c["polls"] += 1
        c["el_pool"] = len(cur)
        for h in [h for h in held if h not in cur]:
            del held[h]
        nulls.intersection_update(cur.keys())
        done.intersection_update(cur.keys())
        fresh = [h for h in cur if h not in held and h not in nulls]
        for i in range(0, len(fresh), a.chunk):
            part = fresh[i:i + a.chunk]
            raws = raw_txs(a.el, part, a.timeout)
            for h in part:
                if h not in raws:
                    continue
                if raws[h]:
                    held[h] = raws[h]
                else:
                    c["gone"] += 1
                    nulls.add(h)
        last_err["el"] = None
        # Reposts refill a restarted node's pool.
        if a.repost_every > 0 and t0 - last_repost >= a.repost_every:
            if done:
                c["reposts"] += 1
            done.clear()
            last_repost = t0
        todo = [h for h in held if h not in done]
        for i in range(0, len(todo), a.chunk):
            part = todo[i:i + a.chunk]
            try:
                res = call(a.node, "z6m_pendingTransactions", [[{"rlp": held[h]} for h in part]], a.timeout)
                accepted, pending = int(res.get("accepted", 0)), res.get("pending")
            except ERRS as e:
                fail("node", "node post failed", e)
                break
            done.update(part)
            c["posted"] += len(part)
            c["accepted"] += accepted
            c["node_pending"] = pending
            last_err["node"] = None
        return last_repost

    last_status = last_repost = time.monotonic()
    last_status -= a.status_every
    while True:
        t0 = time.monotonic()
        try:
            last_repost = poll(t0, last_repost)
        except ERRS as e:
            fail("el", "el poll failed", e)
        now = time.monotonic()
        if now - last_status >= a.status_every:
            log({"status": c})
            last_status = now
        time.sleep(max(0.0, a.poll - (time.monotonic() - t0)))


if __name__ == "__main__":
    main()
