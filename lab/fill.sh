#!/bin/bash
# Adds the storages, guests and backups to the disk.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p work/out
bash lab/vm.sh start
bash lab/vm.sh run "bash -s" < lab/guests.sh
bash lab/vm.sh stop
qemu-img convert -c -O qcow2 work/pve.qcow2 work/small.qcow2
mv work/small.qcow2 work/pve.qcow2
ls -lh work
