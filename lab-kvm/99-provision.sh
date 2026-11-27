#!/usr/bin/env bash
# lab-kvm/99-provision.sh - run a guest's provision script over SSH.
#
# The provision scripts expect the files from etc/ in /tmp and were written to
# be run *inside* the guest. This pushes the config, copies the script over, and
# runs it with a temporary route through the host so apt can reach a mirror.
#
# Usage: ./99-provision.sh web|mail|db
set -euo pipefail

ROLE=${1:?web|mail|db}
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
PASS=${LAB_PASS:-SecureCorp2024}

case "$ROLE" in
  web)  IP=10.10.10.10; GW=10.10.10.1 ;;
  mail) IP=10.20.20.10; GW=10.20.20.1 ;;
  db)   IP=10.30.30.10; GW=10.30.30.1 ;;
  *) echo "unknown role: $ROLE" >&2; exit 2 ;;
esac

SSH=(sshpass -p "$PASS" ssh -o StrictHostKeyChecking=no
     -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no)
SCP=(sshpass -p "$PASS" scp -o StrictHostKeyChecking=no
     -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no)

echo "[*] $ROLE: staging config"
"${SCP[@]}" "$ROOT/provision/$ROLE.sh" "root@$IP:/tmp/provision.sh"
for f in "$ROOT/etc"/*; do
  "${SCP[@]}" "$f" "root@$IP:/tmp/$(basename "$f")"
done
if [ "$ROLE" = web ]; then
  "${SCP[@]}" -r "$ROOT/html" "root@$IP:/tmp/html"
elif [ "$ROLE" = mail ]; then
  # Roundcube is committed as an artifact so the build needs no network.
  "${SCP[@]}" "$ROOT/artifacts/roundcubemail-1.6.10-complete.tar.gz" \
    "root@$IP:/tmp/"
fi

echo "[*] $ROLE: running provision"
# The host side of the segment is 10.x.x.250, added by 00-net.sh only while
# provisioning. The guest's own default route points at the firewall, which does
# not forward yet, so route through the host for the duration of the install.
"${SSH[@]}" "root@$IP" \
  "ip route replace default via ${GW%.*}.250 2>/dev/null || true; \
   bash /tmp/provision.sh; rc=\$?; \
   ip route replace default via $GW; exit \$rc"
