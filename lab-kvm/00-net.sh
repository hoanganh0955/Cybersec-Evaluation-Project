#!/usr/bin/env bash
# lab-kvm/00-net.sh - isolated libvirt networks for the SecureCorp lab.
#
# Four networks, one per segment. Only WAN touches the host:
#
#   securecorp-wan   10.0.0.0/24    host .2, firewall .1  (attacker = host)
#   securecorp-web   10.10.10.0/24  firewall .1, web .10  (no host address)
#   securecorp-mail  10.20.20.0/24  firewall .1, mail .10 (no host address)
#   securecorp-db    10.30.30.0/24  firewall .1, db .10   (no host address)
#
# The three inner networks are created with <forward mode='none'/> and no
# host IP, so the host cannot reach web/mail/db directly. The only path in is
# through the firewall, which is what the scenario depends on.

set -euo pipefail

NETDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/net"

mknet() {
  local name=$1 xml=$2
  if virsh net-info "$name" >/dev/null 2>&1; then
    echo "[=] $name exists"
  else
    virsh net-define "$xml" >/dev/null
    echo "[+] $name defined"
  fi
  virsh net-start "$name" >/dev/null 2>&1 || true
  virsh net-autostart "$name" >/dev/null
}

mknet securecorp-wan  "$NETDIR/wan.xml"
mknet securecorp-web  "$NETDIR/web.xml"
mknet securecorp-mail "$NETDIR/mail.xml"
mknet securecorp-db   "$NETDIR/db.xml"

# The three inner bridges carry no host address in normal operation, so the host
# cannot reach web/mail/db directly. Provisioning still needs a path in (apt,
# scp): 99-provision.sh adds 10.x.x.250 to the bridge only for the duration of
# an install, and the guest routes through it. Nothing here does that
# permanently -- a permanent address would give the host a way around the
# firewall, which is the whole point of the lab.
echo
echo "[*] provisioning tip:"
echo "    sudo ip addr add 10.10.10.250/24 dev br-web   # web"
echo "    sudo ip addr add 10.20.20.250/24 dev br-mail  # mail"
echo "    sudo ip addr add 10.30.30.250/24 dev br-db    # db"
echo "    (remove with: sudo ip addr del ...)"

echo
virsh net-list --all
echo
ip -4 addr show | grep -E 'virbr|inet ' | head -12
