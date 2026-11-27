#!/usr/bin/env bash
# lab-kvm/11-fw.sh - boot the OPNsense firewall with four NICs.
#
# Interface order matters and must match opnsense/config.xml:
#   vtnet0 = WAN   10.0.0.1     (securecorp-wan)
#   vtnet1 = WEB   10.10.10.1   (securecorp-web)
#   vtnet2 = MAIL  10.20.20.1   (securecorp-mail)
#   vtnet3 = DB    10.30.30.1   (securecorp-db)
#
# The serial image is used, so the console is on ttyS0 and no VGA is needed.

set -euo pipefail
IMG=/var/lib/libvirt/images/securecorp

virsh destroy sc-fw >/dev/null 2>&1 || true
virsh undefine sc-fw --nvram >/dev/null 2>&1 || true

virsh define /dev/stdin <<EOF
<domain type='kvm'>
  <name>sc-fw</name>
  <memory unit='MiB'>1536</memory>
  <vcpu>2</vcpu>
  <os><type arch='x86_64'>hvm</type><boot dev='hd'/></os>
  <features><acpi/><apic/></features>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='$IMG/fw.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <mac address='52:54:00:aa:00:01'/>
      <source network='securecorp-wan'/><model type='virtio'/>
    </interface>
    <interface type='network'>
      <mac address='52:54:00:aa:00:11'/>
      <source network='securecorp-web'/><model type='virtio'/>
    </interface>
    <interface type='network'>
      <mac address='52:54:00:aa:00:21'/>
      <source network='securecorp-mail'/><model type='virtio'/>
    </interface>
    <interface type='network'>
      <mac address='52:54:00:aa:00:31'/>
      <source network='securecorp-db'/><model type='virtio'/>
    </interface>
    <serial type='pty'><target port='0'/></serial>
    <console type='pty'><target type='serial' port='0'/></console>
  </devices>
</domain>
EOF
virsh start sc-fw >/dev/null
echo "[+] sc-fw started"
