#!/usr/bin/env python3
"""Drive the OPNsense serial console over a TCP chardev.

Every step waits for the expected prompt before sending, so the sequence does
not depend on timing. This is how interface assignment and static addressing
are automated without a GUI.
"""
import re
import socket
import sys
import time

PORT = 4555


class Con:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", PORT), timeout=10)
        self.buf = ""

    def read(self, seconds=1.0):
        self.s.settimeout(0.3)
        end = time.time() + seconds
        while time.time() < end:
            try:
                d = self.s.recv(8192)
                if not d:
                    break
                self.buf += d.decode("utf-8", "replace")
            except socket.timeout:
                pass
        out, self.buf = self.buf, ""
        return out

    def wait(self, pattern, timeout=30):
        end = time.time() + timeout
        acc = ""
        while time.time() < end:
            acc += self.read(0.6)
            if re.search(pattern, acc, re.I | re.M):
                return acc
        raise TimeoutError(f"no {pattern!r} in:\n{acc[-800:]}")

    def send(self, line):
        self.s.sendall((line + "\r").encode())
        time.sleep(0.4)


def main():
    c = Con()
    time.sleep(1)
    banner = c.read(2)

    # Fresh login if needed. A previous run may have left us at the menu
    # already, in which case there is no login prompt to answer.
    if re.search(r"login:", banner):
        c.send("root")
        c.wait(r"Password|password")
        c.send("opnsense")
        c.read(2)

    c.send("")               # nudge the menu
    c.wait(r"Enter an option", 30)
    print("[*] at menu")

    # --- assign interfaces -------------------------------------------------
    c.send("1")
    c.wait(r"LAGGs", 30)
    c.send("n")
    c.wait(r"VLANs", 30)
    c.send("n")
    c.wait(r"WAN interface name", 30)
    c.send("vtnet0")
    c.wait(r"LAN interface name", 30)
    c.send("vtnet1")
    c.wait(r"Optional interface 1", 30)
    c.send("vtnet2")
    c.wait(r"Optional interface 2", 30)
    c.send("vtnet3")
    out = c.wait(r"Optional 3|proceed", 30)
    if re.search(r"Optional 3", out):
        c.send("")           # no more optional interfaces
        c.wait(r"proceed", 30)
    c.send("y")
    print("[*] interfaces assigned")
    c.wait(r"Enter an option", 60)

    # --- address WAN -------------------------------------------------------
    c.send("2")
    out = c.wait(r"interface", 30)
    if re.search(r"WAN.*LAN", out):
        c.send("1")          # 1 = WAN
    c.wait(r"IPv4 address", 30)
    c.send("10.0.0.1")
    c.wait(r"subnet bit", 30)
    c.send("24")
    c.wait(r"gateway", 30)
    c.send("10.0.0.254")     # fake upstream gateway, nothing routes to it
    c.wait(r"DHCP|IPv6|Do you want", 30)
    c.send("n")
    c.wait(r"Enter an option", 60)
    print("[*] WAN addressed")

    # --- address LAN -------------------------------------------------------
    c.send("2")
    c.wait(r"interface", 30)
    c.send("2")              # 2 = LAN
    c.wait(r"IPv4 address", 30)
    c.send("10.10.10.1")
    c.wait(r"subnet bit", 30)
    c.send("24")
    c.wait(r"DHCP|Do you want", 30)
    c.send("n")
    c.wait(r"Enter an option", 60)
    print("[*] LAN addressed")

    # --- address OPT1 (mail) ----------------------------------------------
    c.send("2")
    c.wait(r"interface", 30)
    c.send("3")
    c.wait(r"IPv4 address", 30)
    c.send("10.20.20.1")
    c.wait(r"subnet bit", 30)
    c.send("24")
    c.wait(r"DHCP|Do you want", 30)
    c.send("n")
    c.wait(r"Enter an option", 60)
    print("[*] OPT1 addressed")

    # --- address OPT2 (db) -------------------------------------------------
    c.send("2")
    c.wait(r"interface", 30)
    c.send("4")
    c.wait(r"IPv4 address", 30)
    c.send("10.30.30.1")
    c.wait(r"subnet bit", 30)
    c.send("24")
    c.wait(r"DHCP|Do you want", 30)
    c.send("n")
    c.wait(r"Enter an option", 60)
    print("[*] OPT2 addressed")

    # --- enable SSH + password login --------------------------------------
    c.send("8")
    c.wait(r"[#\$]", 30)
    c.send("echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config")
    c.send("echo 'PasswordAuthentication yes' >> /etc/ssh/sshd_config")
    c.send("sysrc sshd_enable=YES")
    c.send("service sshd restart")
    c.send("cat /etc/ssh/sshd_config | tail -3")
    print(c.read(3))
    print("[*] sshd configured")

    print(c.read(2))


if __name__ == "__main__":
    main()
