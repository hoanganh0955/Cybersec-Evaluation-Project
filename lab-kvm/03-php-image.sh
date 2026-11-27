#!/usr/bin/env bash
# lab-kvm/03-php-image.sh - stage the official php:8.4.26-apache artifact.
#
# The php2shell profile `php-8.4.26-bookworm-amd64` is a fingerprint of one
# exact build: PHP 8.4.26 with a specific configure line, stripped the same way,
# on Apache 2.4.69. Rebuilding it from source does not reproduce it (symbol
# offsets move by ~0x1c780). So the build artifact is copied, not reproduced.
#
# The artifact is committed to this repository (artifacts/php8426-apache.tar.gz)
# so the lab builds with no network and no container runtime: the tarball holds
# /usr/local, /usr/lib/apache2, /etc/apache2 and the Apache units, and
# provision/web.sh unpacks it in the guest.
#
# Source of the tarball, when it has to be regenerated:
#
#   skopeo copy --override-arch amd64 \
#     docker://docker.io/library/php:8.4.26-apache oci:/var/tmp/php8426/oci:8.4.26
#   python3 lab-kvm/oci-extract.py /var/tmp/php8426/oci /var/tmp/php8426/rootfs
#   sudo ./lab-kvm/04-pack-artifact.sh        # writes artifacts/*.tar.gz
#
# The image is Debian 13 (trixie) with Apache 2.4.69; its libphp.so needs
# GLIBC_2.38, so the web guest must be trixie too (see 10-build-web.sh).
#
# Usage: sudo ./03-php-image.sh [root@10.10.10.10]
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
GUEST=${1:-root@10.10.10.10}
PASS=${LAB_PASS:-SecureCorp2024}
ARTIFACT="$ROOT/artifacts/php8426-apache.tar.gz"

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o PubkeyAuthentication=no)

[ -f "$ARTIFACT" ] || {
  echo "[!] missing $ARTIFACT" >&2
  echo "    regenerate it with lab-kvm/04-pack-artifact.sh (see this file's header)" >&2
  exit 1
}

echo "[*] artifact $(sha256sum "$ARTIFACT" | cut -c1-16)… $(du -h "$ARTIFACT" | cut -f1)"

# The symbol offsets come from the tarball that is actually shipped, so the
# exploit never depends on constants remembered from another build.
python3 - "$ARTIFACT" "$ROOT/attack/php2shell/vendor/php2shell-upstream" <<'PY'
import importlib.util, os, sys, tarfile, tempfile
artifact, toolkit = sys.argv[1], sys.argv[2]
with tarfile.open(artifact) as t:
    m = t.extractfile("usr/lib/apache2/modules/libphp.so")
    tmp = tempfile.NamedTemporaryFile(suffix=".so", delete=False)
    tmp.write(m.read())
    tmp.close()
spec = importlib.util.spec_from_file_location(
    "off", os.path.join(toolkit, "docker", "offsets.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
_, syms = mod.parse_elf(tmp.name)
os.unlink(tmp.name)
os.makedirs(os.path.join(toolkit, "out"), exist_ok=True)
path = os.path.join(toolkit, "out", "offsets.env")
with open(path, "w", encoding="utf-8") as f:
    f.write("ZIF_OFFSET=0x%x\nDTOR_OFFSET=0x%x\n"
            % (syms["zif_system"], syms["zval_ptr_dtor"]))
print("[*] %s: zif=0x%x dtor=0x%x"
      % (path, syms["zif_system"], syms["zval_ptr_dtor"]))
PY

echo "[*] staging to $GUEST"
sshpass -p "$PASS" scp "${SSH_OPTS[@]}" "$ARTIFACT" "$GUEST:/tmp/php-artifact.tar.gz"
# The two configs are part of the verified profile: the toolkit's own php.ini
# and apache.conf are what the calibration was measured with.
TOOLKIT="$ROOT/attack/php2shell/vendor/php2shell-upstream"
sshpass -p "$PASS" scp "${SSH_OPTS[@]}" \
  "$TOOLKIT/docker/php.ini" "$GUEST:/tmp/php2shell.ini"
sshpass -p "$PASS" scp "${SSH_OPTS[@]}" \
  "$TOOLKIT/docker/apache.conf" "$GUEST:/tmp/apache-prefork.conf"
echo "[+] staged; run provision/web.sh inside the guest"
