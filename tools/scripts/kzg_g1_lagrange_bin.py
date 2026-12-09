#!/usr/bin/env python3
"""Writes the 4096 compressed G1 Lagrange points of a c-kzg trusted_setup.txt as 196,608 raw bytes.

Usage: kzg_g1_lagrange_bin.py trusted_setup.txt OUT.bin
The points keep the file's (natural) order; readers apply the bit-reversal permutation.
"""
import hashlib
import sys


def main():
    src, dst = sys.argv[1], sys.argv[2]
    lines = [l.strip() for l in open(src) if l.strip()]
    n1, n2 = int(lines[0]), int(lines[1])
    if n1 != 4096 or n2 != 65:
        sys.exit(f"unexpected setup sizes {n1} {n2}")
    out = b"".join(bytes.fromhex(l[2:] if l.startswith("0x") else l) for l in lines[2:2 + n1])
    if len(out) != 4096 * 48:
        sys.exit("bad G1 point length")
    open(dst, "wb").write(out)
    print("source sha256", hashlib.sha256(open(src, "rb").read()).hexdigest())
    print("g1_lagrange sha256", hashlib.sha256(out).hexdigest())


if __name__ == "__main__":
    main()
