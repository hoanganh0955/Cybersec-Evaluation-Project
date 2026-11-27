#!/usr/bin/env bash
# lab-kvm/02-web.sh - boot the web guest on the securecorp-web segment.
set -euo pipefail
IMG=/var/lib/libvirt/images/securecorp

sudo virt-install \
  --name sc-web \
  --memory 2048 --vcpus 2 \
  --disk "$IMG/web.qcow2",format=qcow2,bus=virtio \
  --disk "$IMG/seed-web.iso",device=cdrom \
  --network network=securecorp-web,model=virtio \
  --os-variant debian12 \
  --graphics none --console pty,target_type=serial \
  --import --noautoconsole

echo "[*] waiting for boot"
sudo virsh list --all
