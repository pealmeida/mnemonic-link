#!/usr/bin/env python3
"""Serve the MneLINK UI on your LAN so you can test it on real devices.

    python3 link-ui/serve.py

Prints every address the UI is reachable at. Open one on your phone,
another in a desktop browser, and you get two independent mock nodes to
poke at side by side.
"""
import http.server
import socket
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


def lan_addresses():
    addrs = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        addrs.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addrs.add(info[4][0])
    except OSError:
        pass
    return sorted(a for a in addrs if not a.startswith("127."))


if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("0.0.0.0", PORT), Handler) as httpd:
        print("MneLINK UI (mock mode)\n")
        print(f"  this machine   http://localhost:{PORT}/")
        for a in lan_addresses():
            print(f"  on your LAN    http://{a}:{PORT}/")
        print("\nctrl-c to stop")
        httpd.serve_forever()
