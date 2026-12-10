#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""logrot.py FILE MAX_BYTES KEEP: copies stdin to FILE, rotating to FILE.1 .. FILE.KEEP."""
import logging.handlers
import sys


def main(argv):
    path, max_bytes, keep = argv[0], int(argv[1]), int(argv[2])
    h = logging.handlers.RotatingFileHandler(path, maxBytes=max_bytes, backupCount=keep)
    h.terminator = ""
    for line in sys.stdin:
        h.emit(logging.LogRecord("l", 20, "", 0, line, None, None))
    h.close()


if __name__ == "__main__":
    main(sys.argv[1:])
