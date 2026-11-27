#!/usr/bin/env python3
"""Talk SMTP to the mail segment from wherever this runs.

OPNsense's console is csh, so quoting a Python one-liner through it is not
practical. This script is pushed to the guest and run there.
"""
import socket
import sys
import time

host = sys.argv[1] if len(sys.argv) > 1 else "10.20.20.10"


def recv(s, budget=6.0):
    s.settimeout(budget)
    try:
        return s.recv(1024)
    except OSError as e:
        return f"<{type(e).__name__}>".encode()


s = socket.create_connection((host, 25), timeout=6)
t0 = time.time()
print("banner".ljust(8), recv(s), f"{time.time() - t0:.1f}s")
s.sendall(b"EHLO probe\r\n")
print("ehlo  ".ljust(8), recv(s), f"{time.time() - t0:.1f}s")
for user in ("admin", "nobody"):
    s.sendall(f"VRFY {user}\r\n".encode())
    print(f"vrfy {user}".ljust(8), recv(s), f"{time.time() - t0:.1f}s")
s.sendall(b"QUIT\r\n")
print("quit  ".ljust(8), recv(s))
