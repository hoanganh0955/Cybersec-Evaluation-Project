#!/usr/bin/env bash
# lab-kvm/01-vm.sh - define the four SecureCorp VMs on libvirt.
#
#   fw    OPNsense   WAN 10.0.0.1 | web .1 | mail .1 | db .1
#   web   Debian 12  web 10.10.10.10
#   mail  Debian 12  mail 10.20.20.10
#   db    Debian 12  db 10.30.30.10
#
# Addressing is static inside the guests (cloud-init), so no DHCP on the
# inner segments. WAN gets its address from the host bridge.

set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMG=/var/lib/libvirt/images/securecorp
BASE=/tmp/debian12.qcow2
OPN=/tmp/opn-serial.img

die() { echo "[!] $*" >&2; exit 1; }
[ -f "$BASE" ] || die "missing $BASE (convert the bento vmdk first)"
[ -f "$OPN" ]  || die "missing $OPN"

sudo mkdir -p "$IMG"

# Clone a fresh Debian disk per guest so the base image stays pristine.
mkdisk() {
  local name=$1
  if [ -f "$IMG/$name.qcow2" ]; then
    echo "[=] $name.qcow2 exists"
  else
    sudo qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" "$IMG/$name.qcow2" 64G
    echo "[+] $name.qcow2"
  fi
}

mkdisk web
mkdisk mail
mkdisk db

# OPNsense ships a raw image; import it as qcow2 once.
if [ ! -f "$IMG/fw.qcow2" ]; then
  sudo qemu-img convert -f raw -O qcow2 "$OPN" "$IMG/fw.qcow2"
  sudo qemu-img resize "$IMG/fw.qcow2" 8G >/dev/null
  echo "[+] fw.qcow2"
else
  echo "[=] fw.qcow2 exists"
fi

sudo chown libvirt-qemu:kvm "$IMG"/*.qcow2 2>/dev/null || true

# Cloud-init seed for the three Debian guests.
mkseed() {
  local name=$1 ip=$2 gw=$3
  local dir="$IMG/seed-$name"
  rm -rf "$dir"; mkdir -p "$dir"
  cat > "$dir/user-data" <<EOF
#cloud-config
hostname: $name
manage_etc_hosts: true
ssh_pwauth: true
users:
  - name: securecorp
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: 'SecureCorp2024!'
chpasswd:
  expire: false
write_files:
  - path: /etc/netplan/50-lab.yaml
    permissions: '0600'
    content: |
      network:
        version: 2
        ethernets:
          ens3:
            addresses: [$ip/24]
            routes:
              - to: default
                via: $gw
            nameservers:
              addresses: [$gw]
runcmd:
  - netplan apply
  - systemctl restart ssh
EOF
  cat > "$dir/meta-data" <<EOF
instance-id: $name
local-hostname: $name
EOF
  sudo cloud-localds "$IMG/seed-$name.iso" "$dir/user-data" "$dir/meta-data"
  echo "[+] seed-$name.iso"
}

mkseed web  10.10.10.10 10.10.10.1
mkseed mail 10.20.20.10 10.20.20.1
mkseed db   10.30.30.10 10.30.30.1

echo
echo "[*] disks:"; ls -la "$IMG"
