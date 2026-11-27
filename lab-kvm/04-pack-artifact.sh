#!/usr/bin/env bash
# lab-kvm/04-pack-artifact.sh - rebuild artifacts/php8426-apache.tar.gz.
#
# Only needed when the pinned image or the file list changes; the tarball is
# committed so ordinary builds never touch the network. Requires skopeo.
#
# Usage: sudo ./04-pack-artifact.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
IMAGE=${IMAGE:-docker.io/library/php:8.4.26-apache}
TAG=${TAG:-8.4.26}
WORK=${WORK:-/var/tmp/php8426}
SRC=$WORK/rootfs
OUT=$ROOT/artifacts/php8426-apache.tar.gz

if [ ! -d "$SRC/usr/local/bin" ]; then
  echo "[*] pulling $IMAGE"
  rm -rf "$WORK/oci" "$SRC"
  skopeo copy --override-arch amd64 "docker://$IMAGE" "oci:$WORK/oci:$TAG"
  python3 "$HERE/oci-extract.py" "$WORK/oci" "$SRC"
fi

DIGEST=$(python3 - "$WORK/oci/index.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["manifests"][0]["digest"])
PY
)

mkdir -p "$ROOT/artifacts"
tar -cf - -C "$SRC" \
  usr/local usr/lib/apache2 usr/share/apache2 etc/apache2 \
  usr/sbin/apache2 usr/sbin/apache2ctl usr/sbin/apachectl \
  usr/sbin/a2enmod usr/sbin/a2dismod usr/sbin/a2enconf usr/sbin/a2disconf \
  usr/sbin/a2ensite usr/sbin/a2dissite \
  lib/systemd/system/apache2.service etc/init.d/apache2 \
  | gzip -9 > "$OUT"

SHA=$(sha256sum "$OUT" | cut -d' ' -f1)
cat > "$ROOT/artifacts/php8426-apache.txt" <<EOF
image=$IMAGE
digest=$DIGEST
sha256=$SHA
size=$(stat -c %s "$OUT")
packed=$(date -u +%FT%TZ)
glibc=2.38
apache=2.4.69
php=8.4.26
EOF
echo "[+] $OUT"
echo "    $(du -h "$OUT" | cut -f1)  sha256=$SHA"
