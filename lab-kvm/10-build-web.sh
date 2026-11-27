#!/usr/bin/env bash
# lab-kvm/10-build-web.sh - build one Debian guest from the official cloud image.
#
# Why this exists: the bento/VMware box cannot be used. It is an LVM layout
# that produces I/O errors through qemu-nbd, and its NIC is renamed by udev.
# The Debian genericcloud image is a plain ext4 root partition and boots
# cleanly under QEMU with virto-net.
#
# Usage: sudo ./10-build-web.sh <name> <ip> <gateway> <mac>
#   e.g. sudo ./10-build-web.sh web 10.10.10.10 10.10.10.1 52:54:00:e5:a4:6e

set -euo pipefail

NAME=${1:?name}
IP=${2:?ip}
GW=${3:?gateway}
MAC=${4:?mac}

IMG=/var/lib/libvirt/images/securecorp
CLOUD=${CLOUD_IMAGE:-/tmp/deb12-cloud.qcow2}
NIC=enp1s0

[ -f "$CLOUD" ] || {
  echo "[*] fetching Debian 12 genericcloud"
  curl -fsSL -o "$CLOUD" \
    https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2
  qemu-img resize "$CLOUD" 20G
}
qemu-img resize "$CLOUD" 10G >/dev/null 2>&1 || true

echo "[*] $NAME: base overlay"
virsh destroy "sc-$NAME" >/dev/null 2>&1 || true
virsh undefine "sc-$NAME" --nvram >/dev/null 2>&1 || true
rm -f "$IMG/$NAME.qcow2"
qemu-img create -q -f qcow2 -F qcow2 -b "$CLOUD" "$IMG/$NAME.qcow2" 20G
chown libvirt-qemu:kvm "$IMG/$NAME.qcow2"

echo "[*] $NAME: inject static network, root password, serial console"
modprobe nbd max_part=8
qemu-nbd --connect=/dev/nbd0 -f qcow2 "$IMG/$NAME.qcow2"
sleep 3
mkdir -p /mnt/guest
mount /dev/nbd0p1 /mnt/guest

G=/mnt/guest
# cloud-init must never touch the network again; its generated netplan used
# DHCP against a hardcoded MAC and silently won over hand-written config.
mkdir -p "$G/etc/cloud/cloud.cfg.d"
printf 'network: {config: disabled}\n' \
  > "$G/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg"
rm -rf "$G/var/lib/cloud/instances" "$G/var/lib/cloud/data" "$G/var/lib/cloud/sem"

rm -f "$G"/etc/netplan/*.yaml
cat > "$G/etc/netplan/10-lab.yaml" <<EOF
network:
  version: 2
  ethernets:
    $NIC:
      match:
        macaddress: "$MAC"
      set-name: $NIC
      dhcp4: false
      dhcp6: false
      addresses: [$IP/24]
      routes:
        - to: default
          via: $GW
      nameservers:
        addresses: [$GW]
EOF
chmod 600 "$G/etc/netplan/10-lab.yaml"

# Optional second NIC on libvirt's default network. It exists for package
# installs only: use-routes=false keeps the default route on the firewall LAN,
# so the lab topology (and the DNAT reply path) stays correct.
if [ -n "${MGMT_MAC:-}" ]; then
  cat > "$G/etc/netplan/20-mgmt.yaml" <<EOF2
network:
  version: 2
  ethernets:
    enp2s0:
      match:
        macaddress: "$MGMT_MAC"
      set-name: enp2s0
      dhcp4: true
      dhcp4-overrides:
        use-routes: false
        use-dns: false
EOF2
  chmod 600 "$G/etc/netplan/20-mgmt.yaml"
fi

echo "$NAME.securecorp.local" > "$G/etc/hostname"
# trixie ships resolv.conf as a dangling symlink into /run until resolved starts
rm -f "$G/etc/resolv.conf"
echo "nameserver $GW" > "$G/etc/resolv.conf"

# root login for the lab; the attacker path does not use it, it exists so the
# console is usable during build and evidence capture.
HASH=$(openssl passwd -6 'SecureCorp2024')
sed -i "s|^root:[^:]*:|root:$HASH:|" "$G/etc/shadow"
mkdir -p "$G/etc/ssh/sshd_config.d"
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' \
  > "$G/etc/ssh/sshd_config.d/99-lab.conf"

mkdir -p "$G/etc/systemd/system/serial-getty@ttyS0.service.d"
cat > "$G/etc/systemd/system/serial-getty@ttyS0.service.d/autologin.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin root --keep-baud 115200,38400,9600 %I $TERM
EOF

# The genericcloud image ships openssh-server without host keys, so sshd fails
# to start. Generate them now; sshd will not create them on first boot.
if [ ! -f "$G/etc/ssh/ssh_host_ed25519_key" ]; then
  ssh-keygen -q -t ed25519 -f "$G/etc/ssh/ssh_host_ed25519_key" -N '' </dev/null
  ssh-keygen -q -t rsa -b 2048 -f "$G/etc/ssh/ssh_host_rsa_key" -N '' </dev/null
  ssh-keygen -q -t ecdsa -f "$G/etc/ssh/ssh_host_ecdsa_key" -N '' </dev/null
  chmod 600 "$G"/etc/ssh/ssh_host_*_key
  chmod 644 "$G"/etc/ssh/ssh_host_*_key.pub
fi

sync
umount /mnt/guest
qemu-nbd --disconnect /dev/nbd0 >/dev/null
sleep 1

echo "[*] $NAME: define and boot"
virsh define /dev/stdin <<EOF
<domain type='kvm'>
  <name>sc-$NAME</name>
  <memory unit='MiB'>2048</memory>
  <vcpu>2</vcpu>
  <os><type arch='x86_64'>hvm</type><boot dev='hd'/></os>
  <features><acpi/><apic/></features>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='$IMG/$NAME.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <mac address='$MAC'/>
      <source network='securecorp-$NAME'/>
      <model type='virtio'/>
    </interface>
    ${MGMT_MAC:+<interface type='network'><mac address='$MGMT_MAC'/><source network='default'/><model type='virtio'/></interface>}
    <serial type='pty'><target port='0'/></serial>
    <console type='pty'><target type='serial' port='0'/></console>
    <graphics type='vnc' listen='127.0.0.1' autoport='yes'/>
  </devices>
</domain>
EOF
virsh start "sc-$NAME" >/dev/null
echo "[+] sc-$NAME started, expect $IP"
