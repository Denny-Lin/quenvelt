# Runs on the node: storages, guests, backups. Guests run without hardware virtualisation.
set -euxo pipefail
uname -r; pveversion -v | head -20
for _ in $(seq 30); do pvesh get /version >/dev/null 2>&1 && break; sleep 2; done
cat /etc/network/interfaces
cat > /etc/systemd/system/lab-bridge.service <<EOF
[Unit]
After=network.target networking.service
Before=pve-guests.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '[ -d /sys/class/net/vmbr0 ] || ip link add vmbr0 type bridge; ip address replace 10.10.10.1/24 dev vmbr0; ip link set vmbr0 up'

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload; systemctl enable --now lab-bridge; ip -br address
pvesm set local --content iso,vztmpl,backup
mkdir -p /srv/disks /srv/backups /srv/pbs /root/files
pvesm add dir disks --path /srv/disks --content images,rootdir
pvesm add dir nightly --path /srv/backups --content backup

base=https://dl-cdn.alpinelinux.org/alpine/v3.23/releases
cd /root/files
image=$(curl -sSfL $base/cloud/ | grep -oE 'nocloud_alpine-[0-9.]+-x86_64-bios-cloudinit-r[0-9]+\.qcow2' | sort -Vu | tail -1)
curl -sSfL -o alpine.qcow2 "$base/cloud/$image"
iso=$(curl -sSfL $base/x86_64/ | grep -oE 'alpine-virt-[0-9.]+-x86_64\.iso' | sort -Vu | tail -1)
curl -sSfL -o /var/lib/vz/template/iso/alpine-virt.iso "$base/x86_64/$iso"

# Put the guest agent into the disk image.
modprobe nbd max_part=8
qemu-nbd --connect=/dev/nbd0 alpine.qcow2; sleep 2; lsblk /dev/nbd0
part=/dev/nbd0; [ -b /dev/nbd0p1 ] && part=$(lsblk -lnpo NAME,SIZE -b /dev/nbd0 | sort -k2 -n | tail -2 | grep nbd0p | tail -1 | cut -d' ' -f1)
mount "$part" /mnt
cp /etc/resolv.conf /mnt/etc/resolv.conf
for d in proc sys dev; do mount --bind /$d /mnt/$d; done
chroot /mnt /sbin/apk add --no-cache qemu-guest-agent
chroot /mnt /sbin/rc-update add qemu-guest-agent default
grep -v '^ *#' /mnt/etc/conf.d/qemu-guest-agent || true
for d in dev sys proc; do umount /mnt/$d; done
umount /mnt; qemu-nbd --disconnect /dev/nbd0

vm() { # number, name, more settings
  local id=$1 name=$2; shift 2
  qm create "$id" --name "$name" --memory 512 --kvm 0 --cpu qemu64 --ostype l26 --scsihw virtio-scsi-pci \
    --net0 virtio,bridge=vmbr0 --serial0 socket --scsi0 disks:0,import-from=/root/files/alpine.qcow2 --boot order=scsi0 "$@"
}
vm 100 files --agent 1 --ide2 disks:cloudinit --ciuser alpine --cipassword first-password --ipconfig0 ip=10.10.10.100/24
vm 101 dc01
vm 102 secret --agent 1 --ide2 disks:cloudinit --ciuser alpine --cipassword first-password --ipconfig0 ip=10.10.10.102/24

pveam update
template=$(pveam available --section system | awk '/alpine.*amd64/{print $2}' | sort -V | tail -1)
pveam download local "$template"
pct create 200 "local:vztmpl/$template" --hostname web --unprivileged 1 --memory 128 --rootfs disks:1 --password web-password --net0 name=eth0,bridge=vmbr0,ip=10.10.10.200/24
pct create 201 "local:vztmpl/$template" --hostname old --unprivileged 0 --memory 128 --rootfs disks:1 --password old-password

proxmox-backup-manager datastore create main /srv/pbs | tail -2
proxmox-backup-manager user create pve@pbs --password backup-server-password
proxmox-backup-manager acl update /datastore/main DatastoreAdmin --auth-id pve@pbs
print=$(proxmox-backup-manager cert info | awk '/Fingerprint/{print $NF}')
pvesm add pbs vault --server 127.0.0.1 --datastore main --username pve@pbs --password backup-server-password --fingerprint "$print" --content backup

save() { # guest, storage, more settings
  local id=$1 storage=$2; shift 2
  vzdump "$id" --storage "$storage" --mode stop "$@" > /root/save.log 2>&1 || { cat /root/save.log; exit 1; }
}
for id in 100 101 200; do save $id nightly --compress zstd; done
save 101 nightly --compress zstd --protected 1
save 200 vault
pvesm list nightly; pvesm list vault; qm list; pct list
