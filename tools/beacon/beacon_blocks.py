"""Execution block headers from a beacon node's HTTP API, with no execution client.

Blinded blocks carry the execution payload header (number, hash, parent hash, state
root, timestamp, gas used) for every slot the beacon node holds. The transaction count
needs the full block, which Lighthouse serves only while it still has the payload or
can rebuild it from its execution client; otherwise it is None.

CLI: beacon_blocks.py --beacon URL (--number N | --head) [--txs]  prints one JSON object.
"""
import argparse
import json
import sys
import urllib.error
import urllib.request


class BeaconError(RuntimeError):
    pass


class Beacon:
    def __init__(self, url, timeout=10, max_steps=64):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.max_steps = max_steps

    def _get(self, path):
        req = urllib.request.Request(self.url + path, headers={"accept": "application/json", "user-agent": "z6m-beacon"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise BeaconError(f"{path}: HTTP {e.code}") from e

    def block(self, block_id):
        """Blinded block by slot, root, 'head' or 'finalized'; None for an empty slot."""
        d = self._get(f"/eth/v1/beacon/blinded_blocks/{block_id}")
        if d is None:
            return None
        m = d["data"]["message"]
        h = m["body"].get("execution_payload_header")
        if h is None:
            return None
        return {"slot": int(m["slot"]), "parent_root": m["parent_root"], "number": int(h["block_number"]),
                "hash": h["block_hash"].lower(), "parentHash": h["parent_hash"].lower(),
                "stateRoot": h["state_root"].lower(), "timestamp": int(h["timestamp"]),
                "gasUsed": int(h["gas_used"]), "gasLimit": int(h["gas_limit"])}

    def tx_count(self, block_id):
        """Transactions in the full block, or None when the payload is no longer served."""
        try:
            d = self._get(f"/eth/v2/beacon/blocks/{block_id}")
        except BeaconError:
            return None
        if d is None:
            return None
        return len(d["data"]["message"]["body"]["execution_payload"].get("transactions") or [])

    def head(self):
        b = self.block("head")
        if b is None:
            raise BeaconError("no head block")
        return b

    def _at_or_before(self, slot):
        for k in range(self.max_steps):
            if slot - k < 0:
                break
            b = self.block(slot - k)
            if b is not None:
                return b
        raise BeaconError(f"no block in the {self.max_steps} slots up to {slot}")

    def at_number(self, n, head=None):
        """Canonical block with execution number n, or None above the head."""
        b = head or self.head()
        for _ in range(self.max_steps):
            if b["number"] == n:
                return b
            if b["number"] < n:
                return None
            # slot(n) <= slot(b) - (number(b) - n): each block takes a slot of its own
            b = self._at_or_before(b["slot"] - (b["number"] - n))
        raise BeaconError(f"block {n} not found in {self.max_steps} steps")

    def blocks(self, lo, hi, txs=False, head=None):
        """{n: block} for lo..hi (clamped to the head), walking parent roots down from hi."""
        head = head or self.head()
        hi = min(hi, head["number"])
        out = {}
        if hi < lo:
            return out
        b = self.at_number(hi, head)
        root = None
        while b is not None and b["number"] >= lo:
            if txs:
                b["txCount"] = self.tx_count(root if root else b["slot"])
            out[b["number"]] = b
            if b["number"] == lo:
                break
            root = b["parent_root"]
            b = self.block(root)
        return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--beacon", required=True, help="beacon API base URL, e.g. http://127.0.0.1:25052")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--number", type=int)
    g.add_argument("--head", action="store_true")
    ap.add_argument("--txs", action="store_true", help="also count transactions (needs the full payload)")
    a = ap.parse_args(argv)
    bc = Beacon(a.beacon)
    b = bc.head() if a.head else bc.at_number(a.number)
    if b is None:
        print(f"block {a.number} is above the beacon head", file=sys.stderr)
        return 1
    if a.txs:
        b["txCount"] = bc.tx_count(b["slot"])
    print(json.dumps(b))
    return 0


if __name__ == "__main__":
    sys.exit(main())
