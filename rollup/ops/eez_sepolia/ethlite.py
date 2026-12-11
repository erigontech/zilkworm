# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Small Ethereum helpers without dependencies: keccak256, secp256k1 address and ecrecover, RLP decode, JSON POST pool."""
import http.client
import threading
import urllib.error
import urllib.parse

_P = 2 ** 256 - 2 ** 32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
_M = (1 << 64) - 1
_RC = [0x1, 0x8082, 0x800000000000808A, 0x8000000080008000, 0x808B, 0x80000001, 0x8000000080008081, 0x8000000000008009,
       0x8A, 0x88, 0x80008009, 0x8000000A, 0x8000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
       0x8000000000008002, 0x8000000000000080, 0x800A, 0x800000008000000A, 0x8000000080008081, 0x8000000000008080,
       0x80000001, 0x8000000080008008]
_ROT = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]


def _rol(v, n):
    n %= 64
    return ((v << n) | (v >> (64 - n))) & _M if n else v


def _f1600(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data):
    rate = 136
    data = bytearray(data)
    data.append(0x01)
    data.extend(b"\0" * (-len(data) % rate))
    data[-1] |= 0x80
    st = [[0] * 5 for _ in range(5)]
    for off in range(0, len(data), rate):
        for i in range(rate // 8):
            st[i % 5][i // 5] ^= int.from_bytes(data[off + 8 * i: off + 8 * i + 8], "little")
        st = _f1600(st)
    return b"".join(st[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % _P == 0:
            return None
        m = 3 * p[0] * p[0] * pow(2 * p[1], -1, _P) % _P
    else:
        m = (q[1] - p[1]) * pow(q[0] - p[0], -1, _P) % _P
    x = (m * m - p[0] - q[0]) % _P
    return x, (m * (p[0] - x) - p[1]) % _P


def _mul(k, p):
    r = None
    while k:
        if k & 1:
            r = _add(r, p)
        p = _add(p, p)
        k >>= 1
    return r


def valid_secret(k):
    return 1 <= k < _N


def pub_to_address(pub):
    return "0x" + keccak256(pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))[12:].hex()


def address_of_secret(k):
    if not valid_secret(k):
        raise ValueError("secret out of range")
    return pub_to_address(_mul(k, _G))


def ecrecover(digest, r, s, rec_id):
    """Address of the signer of a 32-byte digest, or None."""
    if not (1 <= r < _N and 1 <= s < _N) or rec_id not in (0, 1):
        return None
    x = r
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if y * y % _P != y2:
        return None
    if y & 1 != rec_id:
        y = _P - y
    z = int.from_bytes(digest, "big")
    ri = pow(r, -1, _N)
    q = _add(_mul(s * ri % _N, (x, y)), _mul((-z * ri) % _N, _G))
    return None if q is None else pub_to_address(q)


def sign_digest(k, digest, nonce_k):
    """Test helper: ECDSA with the caller's nonce; returns (r, s, rec_id) with low s."""
    pt = _mul(nonce_k, _G)
    r = pt[0] % _N
    s = pow(nonce_k, -1, _N) * (int.from_bytes(digest, "big") + r * k) % _N
    rec = pt[1] & 1
    if s > _N // 2:
        s, rec = _N - s, rec ^ 1
    return r, s, rec


def rlp_encode(x):
    if isinstance(x, int):
        x = x.to_bytes((x.bit_length() + 7) // 8, "big")
    if isinstance(x, (bytes, bytearray)):
        if len(x) == 1 and x[0] < 0x80:
            return bytes(x)
        return _head(len(x), 0x80) + bytes(x)
    body = b"".join(rlp_encode(i) for i in x)
    return _head(len(body), 0xC0) + body


def _head(n, base):
    if n < 56:
        return bytes([base + n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(b)]) + b


def rlp_decode(data):
    """One RLP item spanning all of data: bytes or nested lists of bytes. Raises ValueError otherwise."""
    item, end = _dec(memoryview(data), 0)
    if end != len(data):
        raise ValueError("trailing bytes after rlp item")
    return item


def _dec(m, i):
    if i >= len(m):
        raise ValueError("rlp truncated")
    b = m[i]
    if b < 0x80:
        return bytes(m[i:i + 1]), i + 1
    if b < 0xC0:
        n, i = _len(m, i, b, 0x80)
        if i + n > len(m):
            raise ValueError("rlp truncated")
        return bytes(m[i:i + n]), i + n
    n, i = _len(m, i, b, 0xC0)
    end = i + n
    if end > len(m):
        raise ValueError("rlp truncated")
    out = []
    while i < end:
        item, i = _dec(m, i)
        out.append(item)
    if i != end:
        raise ValueError("rlp list overrun")
    return out, end


def _len(m, i, b, base):
    if b - base < 56:
        return b - base, i + 1
    ln = b - base - 55
    if i + 1 + ln > len(m):
        raise ValueError("rlp truncated")
    return int.from_bytes(m[i + 1:i + 1 + ln], "big"), i + 1 + ln


class HttpPool:
    """POSTs over reused keep-alive connections: a TLS handshake per RPC call costs more than the call."""

    def __init__(self, timeout=20, keep=8):
        self.timeout, self.keep, self.idle, self.lock = timeout, keep, {}, threading.Lock()

    def _take(self, key):
        with self.lock:
            return self.idle.get(key, []).pop() if self.idle.get(key) else None

    def _give(self, key, conn):
        with self.lock:
            free = self.idle.setdefault(key, [])
            if len(free) < self.keep:
                free.append(conn)
                return
        conn.close()

    def post(self, url, body, headers=None):
        u = urllib.parse.urlsplit(url)
        key, path = (u.scheme, u.netloc), (u.path or "/") + ("?" + u.query if u.query else "")
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        while True:
            conn = self._take(key)
            reused = conn is not None
            if not reused:
                cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
                conn = cls(u.netloc, timeout=self.timeout)
            try:
                conn.request("POST", path, body, hdrs)
                r = conn.getresponse()
                data = r.read()
            except ConnectionError:
                conn.close()
                if reused:
                    continue  # the server closed an idle connection
                raise
            except http.client.HTTPException as ex:
                conn.close()
                raise OSError("http: %r" % ex) from ex
            except BaseException:
                conn.close()
                raise
            if r.will_close:
                conn.close()
            else:
                self._give(key, conn)
            if r.status >= 400:
                raise urllib.error.HTTPError(url, r.status, r.reason, r.headers, None)
            return data
