#!/usr/bin/env python3
"""Serve the MneLINK UI on loopback for development.

    python3 link-ui/serve.py

For the real daemon-backed UI, use http://127.0.0.1:9482/ after starting
link-daemon. This helper remains useful for the standalone mock shell.
"""
import http.server
import socketserver
from pathlib import Path

PORT = 8788
ROOT = Path(__file__).resolve().parent


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(ROOT), **kw)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, *a):
        pass

if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", PORT), Handler) as httpd:
        print("MneLINK UI (mock mode)\n")
        print(f"  mock shell     http://127.0.0.1:{PORT}/")
        print("  real daemon    http://127.0.0.1:9482/ (start link-daemon first)")
        print("\nctrl-c to stop")
        httpd.serve_forever()
