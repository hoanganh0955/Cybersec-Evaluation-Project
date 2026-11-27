#!/usr/bin/env bash
# lab-kvm/99-build-all.sh - full build, in order, with the checks that matter.
#
# Expects the Debian cloud images to exist locally (they are not committed:
# several hundred MB each). Everything else -- the PHP/Apache artifact and
# Roundcube -- comes from this repository, so the build needs no network.
#
# Usage:
#   sudo CLOUD12=/tmp/debian12-cloud.qcow2 CLOUD13=/tmp/debian13-cloud.qcow2 \
#        ./99-build-all.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
CLOUD12=${CLOUD12:-/tmp/debian12-cloud.qcow2}
CLOUD13=${CLOUD13:-/tmp/debian13-cloud.qcow2}

[ -f "$CLOUD12" ] || { echo "[!] missing $CLOUD12" >&2; exit 1; }
[ -f "$CLOUD13" ] || { echo "[!] missing $CLOUD13" >&2; exit 1; }
[ -f "$ROOT/artifacts/php8426-apache.tar.gz" ] || {
  echo "[!] missing artifacts/php8426-apache.tar.gz" >&2; exit 1; }

echo "=== 1/5 networks"
"$HERE/00-net.sh"

echo "=== 2/5 guests"
# sc-web is the only trixie guest: the PHP artifact needs GLIBC 2.38.
CLOUD_IMAGE=$CLOUD13 "$HERE/10-build-web.sh" \
  web 10.10.10.10 10.10.10.1 52:54:00:e5:a4:6e
CLOUD_IMAGE=$CLOUD12 "$HERE/10-build-web.sh" \
  mail 10.20.20.10 10.20.20.1 52:54:00:e5:a4:6f
CLOUD_IMAGE=$CLOUD12 "$HERE/10-build-web.sh" \
  db 10.30.30.10 10.30.30.1 52:54:00:e5:a4:70

echo "=== 3/5 firewall"
"$HERE/11-fw.sh"
echo "    waiting for the console to settle"
sleep 45
"$HERE/fw-rules.py"

echo "=== 4/5 web tier artifact"
"$HERE/03-php-image.sh" root@10.10.10.10

echo "=== 5/5 provision guests"
for role in web mail db; do
  "$HERE/99-provision.sh" "$role"
done

echo
echo "[+] build complete"
echo "    python3 attack/run.py all --evidence out/evidence"
echo "    python3 attack/make_report.py"
