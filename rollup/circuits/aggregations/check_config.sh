#!/usr/bin/env bash
# usage: check_config.sh [toml [circuit]]; defaults: gnosis_chiado.toml beside this script, repo circuit
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
toml="${1:-$here/gnosis_chiado.toml}"
circuit="${2:-$here/../aggregate_publics.circom}"
strict=""; [ -n "${1:-}" ] || strict=strict
exec python3 -I - "$toml" "$circuit" "$strict" <<'PY'
import sys, os, tomllib
toml, circuit = sys.argv[1:3]
strict = len(sys.argv) > 3 and sys.argv[3] == "strict"
cfg = tomllib.load(open(toml, "rb"))
errs = []
allowed = {"programs", "aggregate-publics", "normalize-publics", "free-inputs", "n-publics-agg"}
for k in cfg:
    if k not in allowed:
        errs.append(f"unknown key: {k}")
def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)
progs = cfg.get("programs", [])
if not isinstance(progs, list) or not all(isinstance(x, str) for x in progs):
    errs.append("programs must be a list of strings")
elif len(progs) != 1:
    errs.append(f"programs must have exactly one entry (empty allows any leaf), got {len(progs)}")
elif "PLACEHOLDER" in progs[0]:
    errs.append(f"programs entry is still the placeholder: {progs[0]}")
else:
    ws = os.path.join(os.path.dirname(os.path.abspath(toml)), "..", "Cargo.toml")
    if os.path.exists(ws):
        bins = [b.get("name") for b in tomllib.load(open(ws, "rb")).get("bin", [])]
        if progs[0] not in bins:
            errs.append(f"programs entry {progs[0]} is not a bin target of {os.path.normpath(ws)}: {bins}")
    elif strict:
        errs.append(f"workspace manifest missing: {os.path.normpath(ws)}")
if not is_int(cfg.get("n-publics-agg")) or cfg.get("n-publics-agg") != 64:
    errs.append("n-publics-agg must be 64")
fi = cfg.get("free-inputs", 0)
if not is_int(fi) or fi != 0:
    errs.append("free-inputs must be 0")
if "normalize-publics" in cfg:
    errs.append("normalize-publics must be absent")
rel = cfg.get("aggregate-publics")
if not isinstance(rel, str):
    errs.append("aggregate-publics must be a string")
else:
    ap = os.path.join(os.path.abspath(os.path.dirname(toml)), rel)
    try:
        if open(ap, "rb").read() != open(circuit, "rb").read():
            errs.append(f"aggregate-publics file {ap} differs from {circuit}")
    except OSError as e:
        errs.append(f"cannot read circuit: {e}")
for e in errs:
    print("FAIL:", e)
print("config OK" if not errs else "config REJECTED")
sys.exit(1 if errs else 0)
PY
