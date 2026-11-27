#!/usr/bin/env python3
"""Apply the lab's deliberate firewall weaknesses to OPNsense.

Sends each script base64-encoded on a single line, because a serial console
mangles multi-line heredocs (the shell's PS2 prompt eats the continuation).

Deliberate weaknesses, each a report finding:
  F-01  WAN 443 -> 10.10.10.10:80   (no TLS anywhere in the web path)
  F-03  any LAN may reach the firewall (OPNsense default, left enabled)
  F-04  sshd enabled, root login with a password
  F-05  admin password stays the default dictionary word
  F-06  firewall may reach 10.30.30.10:3306 (it is the DB admin host)
"""
import base64
import re
import socket
import time

PORT = 4555

PHP_APPLY = r'''<?php
require_once("config.inc");
require_once("util.inc");
require_once("filter.inc");

// The config array must be fetched through the global, not parsed by hand.
global $config;
if (!isset($config["nat"]) || !is_array($config["nat"])) {
    $config["nat"] = [];
}
// Drop the legacy-format leftovers from earlier runs: a rule written into
// $config["nat"]["rule"] is no longer rendered by OPNsense 26 (it produced a
// catch-all redirect before it was replaced by the MVC model in apply-dnat.php).
if (isset($config["nat"]["rule"]) && is_array($config["nat"]["rule"])) {
    $config["nat"]["rule"] = array_values(array_filter(
        $config["nat"]["rule"], function ($r) {
            return strpos(isset($r["descr"]) ? $r["descr"] : "", "F-01 ") !== 0;
        }));
    if (!count($config["nat"]["rule"])) {
        unset($config["nat"]["rule"]);
    }
}

// The attacker runs from RFC1918 space on the lab WAN, and OPNsense's default
// WAN bogon filter drops 10.0.0.0/8 before the DNAT pass rule can match. The
// filter is a public-internet default, not a lab requirement, so it is turned
// off for the WAN interface (it stays on for the three inner segments).
if (isset($config["interfaces"]["wan"])) {
    // OPNsense's key is blockpriv; the similar-looking "blockprivate" is not
    // read by the config renderer and leaves the anti-spoof rule in place.
    $config["interfaces"]["wan"]["blockbogons"] = "0";
    $config["interfaces"]["wan"]["blockpriv"] = "0";
    unset($config["interfaces"]["wan"]["blockprivate"]);
}

// The lab WAN is a direct-attached /24 (attacker and firewall on the same
// segment), but the interface kept a DHCP-era gateway at 10.0.0.254 that does
// not exist. Replies to the attacker were routed to that dead next hop, so the
// DNAT never answered and every WAN request timed out.
unset($config["interfaces"]["wan"]["gateway"]);
if (isset($config["gateways"]["gateway_item"])) {
    $items = [];
    foreach ($config["gateways"]["gateway_item"] as $g) {
        if (isset($g["gateway"]) && $g["gateway"] === "10.0.0.254") {
            continue;
        }
        $items[] = $g;
    }
    $config["gateways"]["gateway_item"] = $items;
}

if (!isset($config["filter"]) || !is_array($config["filter"])) {
    $config["filter"] = [];
}
$rules = isset($config["filter"]["rule"]) && is_array($config["filter"]["rule"])
    ? $config["filter"]["rule"] : [];
$rules = array_values(array_filter($rules, function ($r) {
    $d = isset($r["descr"]) ? $r["descr"] : "";
    return strpos($d, "F-01 ") !== 0 && strpos($d, "LAB ") !== 0;
}));
// The firewall's sshd listens on every interface, and this lab's WAN is meant
// to expose one port only. Without this the attacker would skip the web stage
// entirely and log into the firewall from the WAN side.
// Modern rule shape: OPNsense 26 reads the port from destination.port. The old
// flat "dstport" key is ignored and renders the rule as a match-all -- which,
// for a block rule, silently drops every WAN packet.
array_unshift($rules, [
    "type" => "block", "interface" => "wan", "ipprotocol" => "inet",
    "protocol" => "tcp",
    "destination" => ["network" => "any", "port" => "22"],
    "log" => "1",
    "descr" => "LAB block WAN ssh",
    "direction" => "in",
]);
// The pass rule is not written here: the DNAT entry uses pass = "rule", and
// OPNsense registers the matching filter rule itself. Writing one too produced
// two identical rules in pf.
$config["filter"]["rule"] = $rules;

write_config("lab: WAN 443 to web 80");
filter_configure();
// system_routing_configure lives in a different include on some OPNsense
// builds; the config change alone is enough, routing is rebuilt on reload.
if (function_exists("system_routing_configure")) {
    system_routing_configure();
}
echo "APPLIED\n";
'''

# OPNsense ships openssh as an add-on package. Its rc script (/usr/local/etc/
# rc.d/openssh) refuses to start while the base sshd_enable flag is set, because
# both would bind :22 -- and base sshd does not exist, so nothing listens.
# After a reboot the service stayed down and stage 3 could not even connect.
SSHD = '''#!/bin/sh
CONF=/usr/local/etc/ssh/sshd_config
grep -q "^PermitRootLogin yes" $CONF || echo "PermitRootLogin yes" >> $CONF
grep -q "^PasswordAuthentication yes" $CONF || echo "PasswordAuthentication yes" >> $CONF
sysrc sshd_enable=NO
sysrc openssh_enable=YES
service openssh restart
echo SSHD_DONE
'''

# The port forward goes through the DNAT model, not the legacy nat array: the
# legacy path renders without the destination port, which turned the rule into
# a catch-all that redirected every WAN port to the portal.
PHP_DNAT = r'''<?php
require_once("config.inc");

$mdl = new \OPNsense\Firewall\DNat();
foreach ($mdl->rule->iterateItems() as $uuid => $node) {
    if (strpos((string)$node->descr, "F-01 ") === 0) {
        $mdl->rule->del($uuid);
    }
}
$fwd = $mdl->rule->add();
$fwd->interface = "wan";
$fwd->ipprotocol = "inet";
$fwd->protocol = "tcp";
$fwd->destination->network = "any";
$fwd->destination->port = "443";
$fwd->target = "10.10.10.10";
$fwd->{"local-port"} = "80";
$fwd->descr = "F-01 public web plain HTTP backend";
$fwd->pass = "rule";
/* ArrayField requires a sequence; the GUI fills it on save, a script must. */
$fwd->sequence = "10";

$errs = "";
foreach ($mdl->performValidation() as $msg) {
    $errs .= $msg->getField() . "=" . $msg->getMessage() . " ";
}
if ($errs !== "") {
    echo "DNAT_INVALID " . $errs . "\n";
    exit(1);
}
$mdl->serializeToConfig();
\OPNsense\Core\Config::getInstance()->save();
echo "DNAT_APPLIED\n";
'''

PHP_RELOAD = r'''<?php
require_once("config.inc");
require_once("filter.inc");
filter_configure();
echo "RELOADED\n";
'''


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

    def wait(self, pattern, timeout=45):
        end = time.time() + timeout
        acc = ""
        while time.time() < end:
            acc += self.read(0.6)
            if re.search(pattern, acc, re.I | re.M):
                return acc
        raise TimeoutError(f"no {pattern!r} in:\n{acc[-1500:]}")

    def send(self, line, pause=0.4):
        self.s.sendall((line + "\r").encode())
        time.sleep(pause)

    def shell(self, cmd, wait=2.0):
        self.send(cmd)
        return self.read(wait)


def drop(c: Con, name: str, body: str):
    """Write a script in chunks.

    A single long line is truncated by the serial console, so the base64 is
    sent in 200-character pieces, each appended with `>>`.
    """
    b64 = base64.b64encode(body.encode()).decode()
    c.send(f": > /tmp/{name}.b64", 0.3)
    for i in range(0, len(b64), 200):
        c.send(f"echo -n '{b64[i:i + 200]}' >> /tmp/{name}.b64", 0.25)
    c.send(f"b64decode -r < /tmp/{name}.b64 > /tmp/{name}", 0.6)
    c.send(f"chmod +x /tmp/{name}", 0.3)
    c.send(f"wc -c /tmp/{name}", 0.5)
    return c.read(1.0)


def main():
    c = Con()
    time.sleep(1)
    banner = c.read(2)

    # Get to a root shell whatever state the console is in: login prompt,
    # menu, or already a shell. Ctrl-C is harmless in all three.
    if re.search(r"login:", banner):
        c.send("root")
        c.wait(r"[Pp]assword")
        c.send("opnsense")
        c.read(2)

    c.s.sendall(b"\x03")
    time.sleep(1)
    state = c.read(2)
    if not re.search(r"root@OPNsense:[^#]*#", state):
        c.send("")
        state = c.read(2)
        if re.search(r"Enter an option", state):
            c.send("8")
            c.wait(r"root@OPNsense:[^#]*#", 30)
        else:
            c.send("8")
            c.wait(r"root@OPNsense:[^#]*#", 30)
    print("[*] at root shell")

    print("[*] staging scripts")
    print(drop(c, "apply.php", PHP_APPLY))
    print(drop(c, "dnat.php", PHP_DNAT))
    print(drop(c, "reload.php", PHP_RELOAD))
    print(drop(c, "sshd.sh", SSHD))

    print("[*] applying interface + filter rules")
    print(c.shell("php /tmp/apply.php", 12.0))

    print("[*] applying the port forward")
    print(c.shell("php /tmp/dnat.php", 12.0))
    print(c.shell("php /tmp/reload.php", 12.0))

    print("[*] sshd")
    print(c.shell("sh /tmp/sshd.sh", 8.0))

    print("[*] verify")
    print(c.shell("ifconfig vtnet0 | grep 'inet '", 2.0))
    print(c.shell("sockstat -4l | grep -E ':22|:443'", 2.0))
    print(c.shell("pfctl -s nat | head -5", 2.0))


if __name__ == "__main__":
    main()
