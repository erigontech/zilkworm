#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""keygen.py PATH: new secp256k1 key in PATH (mode 600, never overwritten); prints only the address.
The key goes from os.urandom to the file; it is never printed, logged or passed on a command line."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ethlite  # noqa: E402


def make_key(path):
    if os.path.lexists(path):
        raise FileExistsError("refusing to overwrite %s" % path)
    while True:
        k = int.from_bytes(os.urandom(32), "big")
        if ethlite.valid_secret(k):
            break
    addr = ethlite.address_of_secret(k)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, ("0x%064x\n" % k).encode())
    finally:
        os.close(fd)
    return addr


def main(argv):
    if len(argv) != 1 or argv[0].startswith("-"):
        print("usage: keygen.py KEY_PATH", file=sys.stderr)
        return 2
    try:
        print(make_key(argv[0]))
    except (OSError, ValueError) as ex:
        print("keygen: %s" % ex.strerror if isinstance(ex, OSError) and ex.strerror else "keygen: %s" % ex, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
