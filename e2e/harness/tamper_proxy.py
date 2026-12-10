#!/usr/bin/env python3
"""H7 tamper proxy: forwards every request to the upstream and flips one byte of any
encrypted response body on the way back. Stdlib only; never touches xwing-hpke."""
import argparse
import http.client
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MEDIA = "application/vnd.xwing-hpke"
HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "host"}


def make_handler(upstream_port):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # request lines only, no bodies
            sys.stderr.write("proxy: " + fmt % args + "\n")

        def _forward(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else None
            conn = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=30)
            hdrs = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            conn.request(self.command, self.path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            if data and resp.getheader("Content-Type", "").startswith(MEDIA):
                b = bytearray(data)
                b[-1] ^= 0x01  # inside the AEAD ciphertext/tag
                data = bytes(b)
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in HOP:
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
            conn.close()

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = _forward

    return Handler


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--listen-port", type=int, required=True)
    p.add_argument("--upstream-port", type=int, required=True)
    a = p.parse_args()
    ThreadingHTTPServer(("127.0.0.1", a.listen_port), make_handler(a.upstream_port)).serve_forever()
