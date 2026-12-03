#!/usr/bin/env python3
"""pool_warm_report: what --pool-warm-dump selected and what of it landed.

Reads a z6m node stdout log (streaming, only the tail from --since-block),
pairs each {"pool_warm_dump":...} line with its {"pool_warm_landed":...} line
and the next block's {"newPayload":"VALID",...,"gas":...} line, and reports:
overall landed fraction, landed by rank decile of the selection order, by
sender, entries-per-sender histogram, tip quantiles landed vs not, declared
gas selected vs the block's gas used. The log carries no per-transaction
block contents, so the dump-vs-block-txs match is reported as unavailable.
"landed" = the entry left the pool by the next head for any reason (block
inclusion, expiry, higher-tip replacement), so landed tips read low.

Stdlib only. Log is opened read-only.
"""
import argparse
import json
import re
import sys
from collections import defaultdict

DEFAULT_LOG = "/home/somnath/Documents/code/ethnode/logs/z6m-node-mainnet.log"
# the dump's e[] and the landed idx[] are capped at this many entries each
K_MAX_ENTRIES = 1024
MAX_BLOCK_BACK = 1 << 20  # --since-block: scan back at most this far from the found offset

DECILES = 10
AGE_BUCKETS = ((0, 0, "0"), (1, 4, "1-4"), (5, 16, "5-16"), (17, None, "17+"))
SENDER_BUCKETS = ((1, 1, "1"), (2, 4, "2-4"), (5, 16, "5-16"), (17, None, "17+"))
TIP_QUANTILES = (0.10, 0.25, 0.50, 0.75, 0.90)

_NUM_RE = re.compile(rb'"(?:block|head)":(\d+)')


def bucket_of(v, buckets):
    for lo, hi, name in buckets:
        if v >= lo and (hi is None or v <= hi):
            return name
    return None


def quantile(sorted_vals, q):
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = q * (len(sorted_vals) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = pos - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def extract_json(line):
    """The JSON object in a log line (lines carry a prefix like 'stdout: '), else None."""
    i = line.find("{")
    if i < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(line, i)
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def find_start_offset(f, since_block):
    """Offset to stream from so the window covers heads >= since_block-1 (log is chronological)."""
    f.seek(0, 2)
    size = f.tell()
    target = since_block - 1
    lo, hi = 0, size

    def probe_max(pos):
        f.seek(pos)
        f.readline()  # drop the partial line
        best = 0
        left = 1 << 20
        while left > 0:
            chunk = f.read(min(left, 1 << 20))
            if not chunk:
                break
            left -= len(chunk)
            for m in _NUM_RE.finditer(chunk):
                v = int(m.group(1))
                if v > best:
                    best = v
        return best

    while hi - lo > 4096:
        mid = (lo + hi) // 2
        if probe_max(mid) >= target:
            hi = mid
        else:
            lo = mid
    start = max(0, hi - MAX_BLOCK_BACK)
    f.seek(start)
    f.readline()  # drop the partial line
    return f.tell()


def collect(f, since_block):
    """Stream the log; return (pairs, dumps_pending, landed_unpaired, valid_gas).

    pairs: list of dicts with the dump, the landed idx set, and the next block's gas used.
    """
    if since_block:
        pos = find_start_offset(f, since_block)
        f.seek(pos)
    active = since_block == 0
    pending = {}  # dump head -> dump
    valid_gas = {}  # block -> gas used (first VALID wins)
    pairs = []
    landed_unpaired = 0
    duplicate_dumps = 0

    def pair(dump, landed):
        block = dump["head"] + 1
        idx = set(landed.get("idx", []))
        return {
            "head": dump["head"],
            "n": dump["n"],
            "tracked": landed.get("n", len(idx)),
            "gone": landed.get("gone", len(idx)),
            "idx": idx,
            "senders": dump.get("senders"),
            "dump_gas": dump.get("gas"),
            "e": dump.get("e", []),
            "landed_head": landed.get("head"),
            "block": block,
            "block_gas": valid_gas.get(block),
        }

    for line in f:  # bytes: the prefilter runs on the raw line, only candidates are decoded
        if not active:
            m = _NUM_RE.search(line)
            if m and int(m.group(1)) >= since_block - 1:
                active = True
            else:
                continue
        if b'"pool_warm' not in line and b'"newPayload":"VALID"' not in line:
            continue
        obj = extract_json(line.decode("utf-8", "replace"))
        if obj is None:
            continue
        if "pool_warm_dump" in obj:
            d = obj["pool_warm_dump"]
            h = d.get("head")
            if h in pending:
                duplicate_dumps += 1
            else:
                pending[h] = d
        elif "pool_warm_landed" in obj:
            l = obj["pool_warm_landed"]
            dh = l.get("dump_head")
            d = pending.pop(dh, None)
            if d is None:
                landed_unpaired += 1
            else:
                pairs.append(pair(d, l))
        elif "newPayload" in obj and obj.get("newPayload") == "VALID":
            b = obj.get("block")
            if b is not None and b not in valid_gas:
                valid_gas[b] = obj.get("gas")
            # bound the map: nothing earlier than the oldest pending dump matters
            if pending:
                floor = min(pending) + 1
                for k in [k for k in valid_gas if k < floor]:
                    del valid_gas[k]
    return pairs, list(pending), landed_unpaired, duplicate_dumps, valid_gas


def aggregate(pairs):
    """Fold the pairs into the report's numbers."""
    total = landed_total = 0
    decile_entries = [0] * DECILES
    decile_landed = [0] * DECILES
    age_entries = defaultdict(int)
    age_landed = defaultdict(int)
    sender_entries = defaultdict(int)
    sender_landed = defaultdict(int)
    sender_hist = defaultdict(lambda: [0, 0, 0])  # bucket -> [senders, entries, landed]
    tips_landed = []
    tips_not = []
    gas_ratios = []
    gas_pairs = 0
    sum_dump_gas = sum_block_gas = 0

    for p in pairs:
        n = min(p["n"], K_MAX_ENTRIES)  # e[] and idx[] cover the first K_MAX_ENTRIES only
        idx = p["idx"]
        total += p["tracked"]
        landed_total += p["gone"]
        for d in range(DECILES):
            lo = d * n // DECILES
            hi = (d + 1) * n // DECILES
            decile_entries[d] += hi - lo
            decile_landed[d] += sum(1 for i in idx if lo <= i < hi)
        per_sender = defaultdict(int)
        for i, e in enumerate(p["e"][:n]):
            sender, _nonce, tip, _gas, age = e[0], e[1], e[2], e[3], e[4]
            hit = i in idx
            per_sender[sender] += 1
            sender_entries[sender] += 1
            sender_landed[sender] += 1 if hit else 0
            (tips_landed if hit else tips_not).append(tip)
            ab = bucket_of(age, AGE_BUCKETS)
            age_entries[ab] += 1
            age_landed[ab] += 1 if hit else 0
        for sender, cnt in per_sender.items():
            b = bucket_of(cnt, SENDER_BUCKETS)
            row = sender_hist[b]
            row[0] += 1
            row[1] += cnt
            row[2] += sum(1 for i in idx if p["e"][i][0] == sender)
        if p["block_gas"] is not None and p["dump_gas"] is not None:
            gas_pairs += 1
            sum_dump_gas += p["dump_gas"]
            sum_block_gas += p["block_gas"]
            if p["block_gas"]:
                gas_ratios.append(p["dump_gas"] / p["block_gas"])  # empty block: no per-pair ratio

    tips_landed.sort()
    tips_not.sort()
    top_senders = sorted(sender_entries.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    return {
        "pairs": len(pairs),
        "total_entries": total,
        "total_landed": landed_total,
        "decile_entries": decile_entries,
        "decile_landed": decile_landed,
        "age_entries": dict(age_entries),
        "age_landed": dict(age_landed),
        "top_senders": top_senders,
        "sender_landed": sender_landed,
        "sender_hist": {k: tuple(v) for k, v in sender_hist.items()},
        "tips_landed": tips_landed,
        "tips_not": tips_not,
        "gas_pairs": gas_pairs,
        "sum_dump_gas": sum_dump_gas,
        "sum_block_gas": sum_block_gas,
        "gas_ratios": sorted(gas_ratios),
    }


def fmt_pct(num, den):
    return f"{100.0 * num / den:5.1f}%" if den else "   - "


def fmt_num(v, spec):
    return format(v, spec) if v is not None else "-"


def text_report(agg, meta):
    out = []
    add = out.append
    add(f"pool warm dump report: {meta['pairs']} pairs, "
        f"{agg['total_entries']} entries, landed {agg['total_landed']} "
        f"({fmt_pct(agg['total_landed'], agg['total_entries'])})")
    add("landed = left the pool by the next head for any reason (block, expiry, higher-tip replacement): landed tips read low")
    if meta.get("pending_dumps"):
        add(f"dumped without a landed line (log ends first): {meta['pending_dumps']}")
    if meta.get("landed_unpaired"):
        add(f"landed lines with no dump in the window: {meta['landed_unpaired']}")
    add("")
    add("landed by rank decile of the selection order (first 1024):")
    add("  decile  entries  landed     %")
    for d in range(DECILES):
        add(f"  {d:>5}  {agg['decile_entries'][d]:>7}  {agg['decile_landed'][d]:>6}  "
            f"{fmt_pct(agg['decile_landed'][d], agg['decile_entries'][d])}")
    add("")
    add("landed by age in heads at dump time:")
    add("  age   entries  landed     %")
    for _lo, _hi, name in AGE_BUCKETS:
        e = agg["age_entries"].get(name, 0)
        l = agg["age_landed"].get(name, 0)
        add(f"  {name:>5}  {e:>7}  {l:>6}  {fmt_pct(l, e)}")
    add("")
    add("top-10 senders by entries:")
    add("  sender        entries  landed     %")
    for s, cnt in agg["top_senders"]:
        l = agg["sender_landed"].get(s, 0)
        add(f"  {s}  {cnt:>7}  {l:>6}  {fmt_pct(l, cnt)}")
    add("")
    add("entries per sender (per head):")
    add("  entries  senders  txs  landed     %")
    for _lo, _hi, name in SENDER_BUCKETS:
        s, e, l = agg["sender_hist"].get(name, (0, 0, 0))
        add(f"  {name:>7}  {s:>7}  {e:>5}  {l:>6}  {fmt_pct(l, e)}")
    add("")
    add("tip (wei) quantiles, landed vs not:")
    add("  quantile      landed         not")
    for q in TIP_QUANTILES:
        lv = quantile(agg["tips_landed"], q)
        nv = quantile(agg["tips_not"], q)
        add(f"  p{int(q * 100):>2}  {lv:>12.0f}  {nv:>12.0f}")
    add("")
    if agg["gas_pairs"]:
        mean_ratio = sum(agg["gas_ratios"]) / len(agg["gas_ratios"]) if agg["gas_ratios"] else None
        med_ratio = quantile(agg["gas_ratios"], 0.5)
        ratio = f"{agg['sum_dump_gas'] / agg['sum_block_gas']:.2f}" if agg["sum_block_gas"] else "-"
        add(f"declared gas selected vs next block's gas used "
            f"({agg['gas_pairs']} pairs with a VALID line):")
        add(f"  sum selected {agg['sum_dump_gas']:>12}  sum block gas {agg['sum_block_gas']:>12}  ratio {ratio}")
        add(f"  per-pair ratio mean {fmt_num(mean_ratio, '.2f')}  median {fmt_num(med_ratio, '.2f')}")
    else:
        add("declared gas vs block gas: no pair had the next block's VALID line in the window")
    add("")
    add("block txs vs dump: not available - the log's VALID line has no transaction list")
    return "\n".join(out)


def json_report(agg, meta):
    tips_landed = agg["tips_landed"]
    tips_not = agg["tips_not"]
    return {
        "log": meta["log"],
        "since_block": meta["since_block"],
        "pairs": meta["pairs"],
        "pending_dumps": meta["pending_dumps"],
        "landed_unpaired": meta["landed_unpaired"],
        "duplicate_dumps": meta["duplicate_dumps"],
        "total_entries": agg["total_entries"],
        "total_landed": agg["total_landed"],
        "landed_fraction": (agg["total_landed"] / agg["total_entries"]
                            if agg["total_entries"] else None),
        "by_rank_decile": [
            {"decile": d, "entries": agg["decile_entries"][d], "landed": agg["decile_landed"][d]}
            for d in range(DECILES)],
        "by_age": [
            {"age": name, "entries": agg["age_entries"].get(name, 0),
             "landed": agg["age_landed"].get(name, 0)}
            for _lo, _hi, name in AGE_BUCKETS],
        "top_senders": [
            {"sender": s, "entries": cnt, "landed": agg["sender_landed"].get(s, 0)}
            for s, cnt in agg["top_senders"]],
        "sender_histogram": [
            {"entries_per_sender": name, "senders": v[0], "txs": v[1], "landed": v[2]}
            for _lo, _hi, name in SENDER_BUCKETS
            for v in [agg["sender_hist"].get(name, (0, 0, 0))]],
        "tip_quantiles": {
            "landed": {f"p{int(q * 100)}": quantile(tips_landed, q) for q in TIP_QUANTILES},
            "not": {f"p{int(q * 100)}": quantile(tips_not, q) for q in TIP_QUANTILES}},
        "gas": {
            "pairs": agg["gas_pairs"],
            "sum_dump_gas": agg["sum_dump_gas"],
            "sum_block_gas": agg["sum_block_gas"],
            "ratio_sum": (agg["sum_dump_gas"] / agg["sum_block_gas"]
                          if agg["sum_block_gas"] else None),
            "ratio_mean": (sum(agg["gas_ratios"]) / len(agg["gas_ratios"])
                           if agg["gas_ratios"] else None),
            "ratio_median": quantile(agg["gas_ratios"], 0.5)},
        "block_tx_match": "not available: the log's VALID line has no transaction list",
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log", nargs="?", default=DEFAULT_LOG, help="node stdout log (read-only)")
    ap.add_argument("--since-block", type=int, default=0,
                    help="read only the tail from this block (0 = the whole log)")
    ap.add_argument("--json", action="store_true", help="machine output")
    args = ap.parse_args(argv)

    with open(args.log, "rb") as f:
        pairs, pending, landed_unpaired, duplicate_dumps, _ = collect(f, args.since_block)
    meta = {
        "log": args.log,
        "since_block": args.since_block,
        "pairs": len(pairs),
        "pending_dumps": len(pending),
        "landed_unpaired": landed_unpaired,
        "duplicate_dumps": duplicate_dumps,
    }
    agg = aggregate(pairs)
    if args.json:
        print(json.dumps(json_report(agg, meta), indent=2))
    else:
        print(text_report(agg, meta))
    return 0


if __name__ == "__main__":
    sys.exit(main())