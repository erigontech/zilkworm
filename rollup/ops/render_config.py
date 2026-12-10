#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Renders config.example.json with ${VAR} values from the environment (source env.sh first).

Usage: render_config.py [TEMPLATE] > config.json. Exit 2 when a variable is unset or empty."""
import json
import os
import re
import sys


def render(text, env):
    missing = sorted({m for m in re.findall(r"\$\{(\w+)\}", text) if not env.get(m)})
    if missing:
        raise SystemExit("unset: %s" % " ".join(missing))
    return re.sub(r"\$\{(\w+)\}", lambda m: env[m.group(1)], text)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.example.json")
    with open(path) as f:
        out = render(f.read(), os.environ)
    json.loads(out)
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
