#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Checks a prove server /v1/health answer against the pinned keys and guest programs.

Usage: check_health.py [--verbose] HEALTH_JSON|- KEYS_JSON ZISK_ELF_SHA256 AIRBENDER_GUEST_SHA256. Exit 1 on any mismatch."""
import json
import sys


def problems(h, k, sha, ab):
    bad = [x for x in ("programVK", "rootC", "recurserVK") if h["keys"][x].lower() != k[x].lower()]
    if h["guestElfSha256"].lower().removeprefix("0x") != sha.lower():
        bad.append("guestElfSha256")
    p = next((x for x in h.get("provers", []) if x.get("name") == "airbender"), {})
    if not p.get("rangeProofs") or str(p.get("rangeGuestSha256") or "").lower().removeprefix("0x") != ab.lower():
        bad.append("airbender range guest")
    if p.get("sharedResident"):
        bad.append("airbender shared resident")
    return bad


def main():
    args = sys.argv[1:]
    verbose = args[:1] == ["--verbose"]
    args = args[1:] if verbose else args
    h = json.load(sys.stdin) if args[0] == "-" else json.load(open(args[0]))
    with open(args[1]) as f:
        k = json.load(f)
    bad = problems(h, k, args[2], args[3])
    if verbose:
        print("zisk guest %s, %s, keysFingerprint %s, queue %s" % (
            h.get("guestElfSha256"), h.get("ziskVersionLine"), h.get("keysFingerprint"), h.get("queue")))
        for p in h.get("provers", []):
            print("prover %s gpus %s tool %s rangeGuestSha256 %s guestElfSha256 %s" % (
                p.get("name"), p.get("gpus"), p.get("tool"), p.get("rangeGuestSha256"), p.get("guestElfSha256")))
    print("health: workers %s, gpus %s, keys and guest programs %s" % (
        h.get("workers"), [g.get("index") for g in h.get("gpus", [])], "match" if not bad else "DIFFER %s" % bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
