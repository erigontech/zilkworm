#!/usr/bin/env python3
"""Answers every GET with a redirect to the same host on another port, so links to a retired page keep working."""
import argparse, ipaddress, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler


def host_of(h):
    h = (h or "").strip().lower()
    if h.startswith("["):
        return h[:h.find("]") + 1]
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def handler(allowed, port, path):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            host = host_of(self.headers.get("Host"))
            if host not in allowed:
                self.send_error(403)
                return
            self.send_response(302)
            self.send_header("Location", f"http://{host}:{port}{path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):
            pass

    return H


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", action="append", required=True, help="address to listen on (repeatable, no wildcard)")
    ap.add_argument("--port", type=int, required=True, help="port to listen on")
    ap.add_argument("--to-port", type=int, default=8590, help="port of the page to send visitors to")
    ap.add_argument("--to-path", default="/proving", help="path on that port")
    ap.add_argument("--allowed-host", action="append", default=[], help="extra Host header value to accept")
    a = ap.parse_args()
    if not a.to_path.startswith("/") or any(c in a.to_path for c in "\r\n"):
        ap.error("--to-path must be an absolute path")
    for b in a.bind:
        if ipaddress.ip_address(b).is_unspecified:
            ap.error("refusing a wildcard bind address")
    allowed = {host_of(h) for h in ["127.0.0.1", "localhost"] + a.bind + a.allowed_host}
    servers = [ThreadingHTTPServer((b, a.port), handler(allowed, a.to_port, a.to_path)) for b in a.bind]
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("redirect: " + " ".join(f"http://{b}:{a.port}/" for b in a.bind) + f" -> :{a.to_port}{a.to_path}", flush=True)
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
