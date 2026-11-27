#!/usr/bin/env python3
"""Send keystrokes to a libvirt VNC console and read back a screenshot.

libvirt exposes a VNC socket that needs the RFB password from the domain XML.
This is the only way to drive a guest's console headlessly without a GUI.
"""
import re
import socket
import struct
import subprocess
import sys
import time


def domain_xml(dom):
    return subprocess.run(["sudo", "-n", "virsh", "dumpxml", dom],
                          capture_output=True, text=True).stdout


def vnc_endpoint(dom):
    out = subprocess.run(["sudo", "-n", "virsh", "vncdisplay", dom],
                         capture_output=True, text=True).stdout.strip()
    # "127.0.0.1:0" -> port 5900
    host, disp = out.rsplit(":", 1)
    return host, 5900 + int(disp)


def vnc_password(dom):
    m = re.search(r"<graphics type='vnc'[^>]*passwd='([^']*)'", domain_xml(dom))
    return m.group(1) if m else ""


KEYS = {
    "\n": 0xFF0D, " ": 0x0020, ".": 0x002E, "-": 0x002D, "/": 0x002F,
    ":": 0x003A, "_": 0x005F, "!": 0x0021, "@": 0x0040, "I": 0x0049,
}


def keysym(ch):
    if ch in KEYS:
        return KEYS[ch]
    if ch.isalpha():
        c = ch.upper()
        return 0x0041 + (ord(c) - ord("A"))
    if ch.isdigit():
        return ord(ch)
    raise ValueError(ch)


def des_encrypt_response(password, challenge):
    """RFB VNC auth uses DES; openssl does it without extra deps."""
    key = (password.encode() + b"\x00" * 8)[:8]
    p = subprocess.run(["openssl", "enc", "-des-ecb", "-nopad", "-K", key.hex()],
                       input=challenge, capture_output=True)
    return p.stdout


def main():
    dom = sys.argv[1]
    lines = sys.argv[2:]

    host, port = vnc_endpoint(dom)
    s = socket.create_connection((host, port), timeout=10)

    def recvn(n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise RuntimeError("eof")
            buf += chunk
        return buf

    s.sendall(b"RFB 003.008\n")
    recvn(12)
    ntypes = recvn(1)[0]
    types = recvn(ntypes)
    if 1 in types:                 # 1 = no authentication
        s.sendall(bytes([1]))
    elif 2 in types:               # 2 = VNC password
        s.sendall(bytes([2]))
        challenge = recvn(16)
        s.sendall(des_encrypt_response(vnc_password(dom), challenge))
        if struct.unpack(">I", recvn(4))[0] != 0:
            raise RuntimeError("VNC auth failed")
    else:
        raise RuntimeError(f"no usable VNC auth: {list(types)}")
    s.sendall(bytes([1]))          # shared session
    w, h = struct.unpack(">HH", recvn(4))
    recvn(16)
    s.sendall(bytes([0]))          # set pixel format
    # SetPixelFormat: bpp=32, depth=24, big-endian=0, true-colour=1,
    # maxes 255/255/255, shifts 16/8/0, three padding bytes.
    s.sendall(bytes([32, 24, 0, 1,
                     0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF,
                     16, 8, 0, 0, 0, 0]))
    s.sendall(bytes([2, 0]))       # set encodings: raw only
    print(f"[vnc] {w}x{h}", file=sys.stderr)

    def send_key(ch):
        ks = keysym(ch)
        s.sendall(struct.pack(">BBHI", 4, 1, 0, ks))
        s.sendall(struct.pack(">BBHI", 4, 0, 0, ks))
        time.sleep(0.05)

    time.sleep(1)
    for line in lines:
        for ch in line:
            send_key(ch)
        s.sendall(struct.pack(">BBHI", 4, 1, 0, 0xFF0D))
        s.sendall(struct.pack(">BBHI", 4, 0, 0, 0xFF0D))
        time.sleep(0.8)
    s.close()


if __name__ == "__main__":
    main()
