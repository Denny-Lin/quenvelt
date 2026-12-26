#!/bin/bash
# Starts or stops the test node, or runs a command on it.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p work/out
ssh_opts=(-i work/key -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
case "$1" in
start)
  chmod 600 work/key
  memory=$(($(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo) * 3 / 4))
  qemu-system-x86_64 -enable-kvm -cpu host -smp "$(nproc)" -m "$memory" \
    -drive file=work/pve.qcow2,if=virtio,discard=unmap \
    $([ -f work/seed.iso ] && echo "-drive file=work/seed.iso,if=virtio,format=raw") \
    -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:8006-:8006 \
    -display none -serial file:work/serial.log -daemonize -pidfile work/pid
  for _ in $(seq 60); do
    ssh "${ssh_opts[@]}" root@127.0.0.1 true 2>/dev/null && exit 0
    sleep 5
  done
  echo "the node did not start"; tail -40 work/serial.log; exit 1
  ;;
stop)
  ssh "${ssh_opts[@]}" root@127.0.0.1 poweroff || true
  for _ in $(seq 60); do
    [ -f work/pid ] && kill -0 "$(cat work/pid)" 2>/dev/null || exit 0
    sleep 2
  done
  exit 1
  ;;
run) shift; ssh "${ssh_opts[@]}" root@127.0.0.1 "$@" ;;
esac
