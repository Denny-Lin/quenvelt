# Runs on the node: turns Debian into Proxmox VE, as the Proxmox wiki describes it.
set -euxo pipefail
debian=$1
export DEBIAN_FRONTEND=noninteractive
cloud-init status --wait || true
hostname --ip-address
key=/usr/share/keyrings/proxmox-archive-keyring.gpg
if [ "$debian" = trixie ]; then
  wget -nv "https://enterprise.proxmox.com/debian/proxmox-archive-keyring-trixie.gpg" -O $key
else
  wget -nv "https://enterprise.proxmox.com/debian/proxmox-release-bookworm.gpg" -O $key
fi
echo "deb [signed-by=$key] http://download.proxmox.com/debian/pve $debian pve-no-subscription" > /etc/apt/sources.list.d/pve-free.list
echo "deb [signed-by=$key] http://download.proxmox.com/debian/pbs $debian pbs-no-subscription" > /etc/apt/sources.list.d/pbs-free.list
apt-get update -q
echo "postfix postfix/main_mailer_type select Local only" | debconf-set-selections
echo "grub-pc grub-pc/install_devices multiselect /dev/vda" | debconf-set-selections
apt-get -qy -o Dpkg::Options::=--force-confold full-upgrade >/dev/null
apt-get -qy -o Dpkg::Options::=--force-confold install proxmox-ve postfix open-iscsi chrony >/dev/null
rm -f /etc/apt/sources.list.d/pve-enterprise.* /etc/apt/sources.list.d/ceph.*
apt-get -qy -o Dpkg::Options::=--force-confold install proxmox-backup-server proxmox-backup-file-restore >/dev/null
rm -f /etc/apt/sources.list.d/pbs-enterprise.*
cat >> /etc/network/interfaces <<EOF

auto vmbr0
iface vmbr0 inet static
	address 10.10.10.1/24
	bridge-ports none
	bridge-stp off
	bridge-fd 0
EOF
touch /etc/cloud/cloud-init.disabled
apt-get clean
pveversion
