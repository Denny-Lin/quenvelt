#!/bin/bash
# Builds a disk with Debian, Proxmox VE and the test guests.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p work/out
case "$PVE" in 9) debian=trixie number=13 ;; 8) debian=bookworm number=12 ;; esac
curl -sSfL -o work/pve.qcow2 "https://cloud.debian.org/images/cloud/$debian/latest/debian-$number-generic-amd64.qcow2"
qemu-img resize work/pve.qcow2 24G
ssh-keygen -q -t ed25519 -N '' -C lab -f work/key
cat > work/user-data <<EOF
#cloud-config
hostname: pve
fqdn: pve.lab
manage_etc_hosts: false
disable_root: false
ssh_authorized_keys: ["$(cat work/key.pub)"]
bootcmd:
  - sed -i '/127.0.1.1/d' /etc/hosts
  - grep -q pve.lab /etc/hosts || echo '10.0.2.15 pve.lab pve' >> /etc/hosts
EOF
cloud-localds work/seed.iso work/user-data
bash lab/vm.sh start
bash lab/vm.sh run "bash -s $debian" < lab/install.sh
bash lab/vm.sh stop
rm work/seed.iso
bash lab/vm.sh start
bash lab/vm.sh run "bash -s" < lab/guests.sh
bash lab/vm.sh stop
qemu-img convert -c -O qcow2 work/pve.qcow2 work/small.qcow2
mv work/small.qcow2 work/pve.qcow2
ls -lh work
