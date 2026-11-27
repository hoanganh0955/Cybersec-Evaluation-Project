#!/usr/bin/env bash
# lab-kvm/12-enable-ssh.sh - install openssh-server in a guest over its serial console.
#
# The Debian genericcloud image ships without openssh-server. The console is
# reachable as a TCP chardev, so this logs in as root and enables SSH without
# touching the disk image or needing a GUI.
#
# Usage: ./12-enable-ssh.sh <tcp-port> <distro-gateway>

set -euo pipefail
PORT=${1:?serial tcp port}
GW=${2:?gateway for the temporary default route}

python3 - "$PORT" "$GW" <<'PY'
import re
import socket
import sys
import time

port = int(sys.argv[1])
gw = sys.argv[2]

s = socket.create_connection(("127.0.0.1", port), timeout=10)
buf = ""


def read(secs=2.0):
    global buf
    s.settimeout(0.3)
    end = time.time() + secs
    while time.time() < end:
        try:
            d = s.recv(8192)
            if not d:
                break
            buf += d.decode("utf-8", "replace")
        except socket.timeout:
            pass
    out, buf = buf, ""
    return out


def send(line, pause=1.0):
    s.sendall((line + "\r").encode())
    time.sleep(pause)
    return read(pause)


print(read(3))
send("root")
send("SecureCorp2024")
print(read(2))

# The guest has no working default route until the firewall answers, so point
# it at the host side of the segment for the duration of the package install.
cmds = [
    f"ip route replace default via {gw}",
    "apt-get update -qq",
    "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server",
    "systemctl enable --now ssh",
    "ss -lntp | grep :22",
]
for c in cmds:
    if c.startswith("apt-get update"):
        out = send(c, 20)
    elif "install" in c:
        out = send(c, 60)
    else:
        out = send(c, 3)
    print(out[-400:])
PY
