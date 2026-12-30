"""Real two-node membership, remote helpers and disk-refusal checks on fresh overlays."""
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import shlex
import sys
import time
import traceback

from extended_common import (ROOT, OuterNode, agent_ready, command, emit, load_lab,
                             qga, report_at, task)


def bootstrap(node, name, address, mac, nonce, *, empty=False):
    script = r'''
set -euo pipefail
test ! -e /etc/pve/corosync.conf
test ! -e /root/extended-cluster-owner
printf '%s' "$1" > /root/extended-cluster-owner
name=$2 address=$3 mac=$4 empty=$5
device=
for entry in /sys/class/net/*; do
  if [ "$(cat "$entry/address")" = "$mac" ]; then device=${entry##*/}; fi
done
test -n "$device"
ip address replace "$address/24" dev "$device"
ip link set "$device" up
python3 - <<'PY'
from pathlib import Path
p=Path('/etc/hosts')
lines=[l for l in p.read_text().splitlines()
       if not {'pve','pve.lab','pve2','pve2.lab'} & set(l.split('#',1)[0].split()[1:])]
lines += ['10.77.0.11 pve.lab pve','10.77.0.12 pve2.lab pve2']
p.write_text('\n'.join(lines)+'\n')
PY
if [ "$empty" = yes ]; then
  mkdir /root/extended-seed-configs
  python3 - <<'PY'
import json,subprocess
from pathlib import Path
rows=json.loads(subprocess.check_output(['pvesh','get','/cluster/resources','--type','vm','--output-format','json']))
for row in rows:
    if row.get('status')=='running':
        subprocess.run(['qm' if row['type']=='qemu' else 'pct','stop',str(row['vmid'])],check=True)
for kind in ('qemu-server','lxc'):
    for p in (Path('/etc/pve/nodes/pve')/kind).glob('*.conf'):
        backup=Path('/root/extended-seed-configs')/(kind+'-'+p.name)
        backup.write_bytes(p.read_bytes())
        p.unlink()
PY
  hostnamectl set-hostname "$name"
  printf '%s\n' "$name" > /etc/hostname
  truncate -s 0 /etc/machine-id
  systemd-machine-id-setup
  for key in /root/.ssh/id_rsa /root/.ssh/id_rsa.pub; do
    if [ -f "$key" ]; then mv "$key" "$key.before-extended"; fi
  done
  ssh-keygen -q -t rsa -b 3072 -N '' -f /root/.ssh/id_rsa
  rm -f /etc/ssh/ssh_host_*
  ssh-keygen -A
  systemctl reload ssh
  systemctl restart pve-cluster
  pvecm updatecerts --force
  systemctl restart pvedaemon pvestatd pveproxy
fi
hostname
ip -br address
pveversion -v | head -20
'''
    args = " ".join(shlex.quote(v) for v in (nonce, name, address, mac, "yes" if empty else "no"))
    result = node.run("bash -s -- " + args, input=script)
    print(result.stdout, flush=True)


def prepare_network():
    if os.environ.get("GITHUB_ACTIONS") != "true":
        raise RuntimeError("network setup requires a disposable Actions runner")
    names = ("qxbridge", "qxtap1", "qxtap2")
    for name in names:
        assert command(["ip", "link", "show", "dev", name], check=False).returncode != 0
    created = []
    try:
        command(["sudo", "ip", "link", "add", names[0], "type", "bridge"])
        created.append(names[0])
        command(["sudo", "ip", "link", "set", names[0], "up"])
        for name in names[1:]:
            command(["sudo", "ip", "tuntap", "add", "dev", name, "mode", "tap", "user", str(os.getuid())])
            created.append(name)
            command(["sudo", "ip", "link", "set", name, "master", names[0]])
            command(["sudo", "ip", "link", "set", name, "up"])
        return created
    except BaseException:
        for name in reversed(created):
            command(["sudo", "ip", "link", "delete", name], check=False)
        raise


def main():
    os.chdir(ROOT)
    lab = load_lab()
    nonce = secrets.token_hex(6)
    result = dict(kind="two-node-cluster", source_sha256=hashlib.sha256(
        (ROOT / "quenvelt.py").read_bytes()).hexdigest(), checks=[], pending=[], complete=False)
    output = ROOT / "work/extended/cluster-result.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    network, nodes, root_token = [], [], None

    def check(name, good, **details):
        result["checks"].append(dict(case=name, passed=bool(good), **details))
        emit("CLUSTER_CHECK", result["checks"][-1])
        assert good, (name, details)

    try:
        network = prepare_network()
        command(["sudo", "iptables", "-I", "FORWARD", "1", "-i", "qxbridge", "-o", "qxbridge", "-j", "ACCEPT"])
        for name, ssh_port, api_port, tap, mac in (
            ("pve", 2222, 8006, "qxtap1", "52:54:77:00:00:11"),
            ("pve2", 2223, 8007, "qxtap2", "52:54:77:00:00:12"),
        ):
            node = OuterNode(name, ROOT / "work/pve.qcow2", ROOT / "work/key",
                             ssh_port, api_port, tap=tap, mac=mac)
            nodes.append(node)
            node.start()
        first, second = nodes
        bootstrap(first, "pve", "10.77.0.11", "52:54:77:00:00:11", nonce)
        bootstrap(second, "pve2", "10.77.0.12", "52:54:77:00:00:12", nonce, empty=True)
        first.run("pvecm create ext" + nonce + " --link0 10.77.0.11")
        end = time.monotonic() + 90
        while time.monotonic() < end:
            state = first.run("set -eu; pvecm status; perl -MPVE::Cluster -e " + shlex.quote(
                'exit(PVE::Cluster::check_cfs_quorum(1) ? 0 : 1)'), check=False)
            if state.returncode == 0 and re.search(r"^Quorate:\s+Yes\s*$", state.stdout, re.M):
                break
            time.sleep(2)
        else:
            print(first.run("pvecm status; cat /etc/pve/.members; "
                            "journalctl -b -u pve-cluster -u corosync --no-pager -n 100",
                            check=False).stdout, flush=True)
            raise RuntimeError("the new first node did not obtain writable cluster quorum: " + state.stdout + state.stderr)
        check("cluster filesystem itself obtained quorum", True)
        check("private node-to-node link is reachable", second.run(
            "ping -c 2 -W 2 10.77.0.11", check=False).returncode == 0)
        public = second.run("cat /root/.ssh/id_rsa.pub").stdout.strip()
        # Rewrite through Proxmox's own pmxcfs helper, preserving all existing
        # management keys. A shell append failed on the real cluster filesystem.
        print(first.run("pvecm status; stat -Lc '%a %U %s %n' /root/.ssh/authorized_keys").stdout, flush=True)
        first.run("perl -MPVE::Tools -e " + shlex.quote(r'''
my $key = do { local $/; <STDIN> };
chomp $key;
die "invalid public key" if $key !~ /^ssh-rsa [A-Za-z0-9+\/=]+(?: .*)?$/;
my $path = '/etc/pve/priv/authorized_keys';
my $old = PVE::Tools::file_get_contents($path);
PVE::Tools::file_set_contents('/root/authorized_keys.before-extended', $old, 0600);
my $new = $old . ($old =~ /\n$/ ? '' : "\n") . $key . "\n";
PVE::Tools::file_set_contents($path, $new, 0600);
die "key write did not persist" if PVE::Tools::file_get_contents($path) ne $new;
'''), input=public + "\n")
        host_key = first.run("cat /etc/ssh/ssh_host_ed25519_key.pub").stdout.split()[:2]
        known = "10.77.0.11 " + " ".join(host_key)
        second.run("printf '%s\\n' " + shlex.quote(known) + " >> /root/.ssh/known_hosts")
        second.run("ssh -o BatchMode=yes root@10.77.0.11 true")
        print(second.run("cd /root && pvecm add 10.77.0.11 --use_ssh 1 --link0 10.77.0.12",
                         timeout=900).stdout, flush=True)
        check("distinct kernels and hostnames", first.run("cat /proc/sys/kernel/random/boot_id").stdout
              != second.run("cat /proc/sys/kernel/random/boot_id").stdout
              and first.run("hostname").stdout.strip() == "pve"
              and second.run("hostname").stdout.strip() == "pve2")

        def primary(command_, check=True):
            return first.run(command_, check=check).stdout

        lab.node = primary
        root_token = "extended" + nonce
        lab.ROOT = lab.token("root@pam", root_token, 0)
        root = lab.Client(*lab.ROOT)
        end = time.monotonic() + 180
        while time.monotonic() < end:
            status, cluster = root("GET", "/cluster/status")
            status2, online = root("GET", "/nodes")
            if (status == status2 == 200 and any(r.get("type") == "cluster" and r.get("quorate") for r in cluster)
                and {r["node"] for r in online if r.get("status") == "online"} == {"pve", "pve2"}):
                break
            time.sleep(3)
        else:
            raise RuntimeError("both real nodes did not become quorate and online")
        check("two live cluster members and quorum", True, cluster=cluster)
        versions = {n.name: json.loads(n.run("pvesh get /version --output-format json").stdout)
                    for n in nodes}
        result["versions"] = versions

        # Build independent remote seeds from files in the second node's own overlay.
        remote_qemu, remote_lxc = 860102, 860200
        remote_name = "extended-seed-" + nonce
        rows = root("GET", "/cluster/resources", type="vm")[1]
        check("remote seed IDs unused", not {remote_qemu, remote_lxc} & {int(r["vmid"]) for r in rows})
        second.run(f"qm create {remote_qemu} --name {remote_name} --description {nonce} --memory 512 "
                   "--kvm 0 --cpu qemu64 --ostype l26 --agent 1 --scsihw virtio-scsi-pci "
                   "--scsi0 disks:0,import-from=/root/files/alpine.qcow2 --boot order=scsi0")
        templates = root("GET", "/nodes/pve2/storage/local/content", content="vztmpl")[1]
        template = sorted(t["volid"] for t in templates if "alpine" in t["volid"])[-1]
        second.run(f"pct create {remote_lxc} {shlex.quote(template)} --hostname {remote_name} "
                   f"--description {nonce} --unprivileged 1 --memory 128 --rootfs disks:1")
        task(root, "POST", f"/nodes/pve2/qemu/{remote_qemu}/status/start")
        agent_ready(root, "pve2", remote_qemu)
        check("remote QEMU really executes as root", qga(root, "pve2", remote_qemu, "id -u\n").strip() == "0")
        task(root, "POST", f"/nodes/pve2/qemu/{remote_qemu}/status/stop")
        task(root, "POST", f"/nodes/pve2/lxc/{remote_lxc}/status/start")
        check("remote LXC really executes as root", second.run(f"pct exec {remote_lxc} -- id -u").stdout.strip() == "0")
        task(root, "POST", f"/nodes/pve2/lxc/{remote_lxc}/status/stop")

        from lab.gap_reassignment import disk_reassignment_with_storage
        evidence = disk_reassignment_with_storage(lab, root, qemu_seed=102, remote_seeds={
            "qemu": dict(seed=remote_qemu, node="pve2", storage="disks"),
            "lxc": dict(seed=remote_lxc, node="pve2", storage="disks"),
        })
        result["reassignment"] = evidence
        for kind in ("qemu", "lxc"):
            check(kind + " cross-node negative completed", any(
                r["case"] == kind + " different-node refusal" and r.get("passed") is True
                for r in evidence))
        check("no cross-node check left pending", all(r.get("passed") is not None for r in evidence))
        scan_migration(lab, root, check, result, nonce)

        for kind, number in (("qemu", remote_qemu), ("lxc", remote_lxc)):
            status, config = root("GET", f"/nodes/pve2/{kind}/{number}/config")
            check(kind + " seed cleanup ownership", status == 200
                  and config.get("name", config.get("hostname")) == remote_name
                  and config.get("description", "").strip() == nonce)
            task(root, "DELETE", f"/nodes/pve2/{kind}/{number}", purge=1)
        result["complete"] = True
    except BaseException as error:
        result["error"] = str(error)
        traceback.print_exc()
    finally:
        if root_token and nodes:
            nodes[0].run("pveum user token remove root@pam " + root_token, check=False)
        for node in reversed(nodes):
            try:
                node.stop()
            except Exception as error:
                result.setdefault("cleanup_errors", []).append(str(error))
        for name in reversed(network):
            if name == "qxbridge":
                command(["sudo", "iptables", "-D", "FORWARD", "-i", "qxbridge", "-o", "qxbridge", "-j", "ACCEPT"], check=False)
            if command(["sudo", "ip", "link", "delete", name], check=False).returncode:
                result.setdefault("cleanup_errors", []).append("could not remove " + name)
        result["outer_cleanup"] = not result.get("cleanup_errors")
        output.write_text(json.dumps(result, indent=2) + "\n")
        emit("CLUSTER_RESULT", result)
    assert result["complete"] and result["outer_cleanup"], "cluster validation incomplete"


def scan_migration(lab, root, check, result, nonce):
    number = 860310
    username, password = "ext" + nonce + "@pve", "Lab-" + secrets.token_hex(16)
    role, label = "Ext" + nonce + "Agent", "extended-migration-" + nonce
    created = user = made_role = False
    location = "pve"
    try:
        rows = root("GET", "/cluster/resources", type="vm")[1]
        check("migration fixture ID unused", number not in {int(r["vmid"]) for r in rows})
        task(root, "POST", "/nodes/pve/qemu/102/clone", newid=number, full=1,
             storage="disks", name=label, description=nonce)
        created = True
        ability = "VM.GuestAgent.Unrestricted" if lab.NINE else "VM.Monitor"
        assert root("POST", "/access/roles", roleid=role, privs="VM.Audit " + ability)[0] == 200
        made_role = True
        assert root("POST", "/access/users", userid=username, password=password, comment=nonce)[0] == 200
        user = True
        assert root("PUT", "/access/acl", path=f"/vms/{number}", users=username, roles=role)[0] == 200
        actor = lab.Client(username, password)
        marker = secrets.token_hex(32)
        marker_path = "/root/extended-marker"
        for expected_node in ("pve", "pve2"):
            task(root, "POST", f"/nodes/{expected_node}/qemu/{number}/status/start")
            agent_ready(root, expected_node, number)
            if expected_node == "pve":
                result["migration_root_mount"] = qga(root, expected_node, number,
                    "awk '$2 == \"/\" {print}' /proc/mounts\n")
                qga(root, expected_node, number, "set -eu\nprintf %s " + shlex.quote(marker)
                    + " > " + marker_path + "\nsync\n")
            content = qga(actor, expected_node, number, "id -u\ncat " + marker_path + "\n")
            check("restricted agent reads marker on " + expected_node,
                  content.splitlines() == ["0", marker])
            for port in (8006, 8007):
                report = report_at(lab, (username, password), port)
                ways = [w for g in report["guests"] if g["id"] == number for w in g["ways"]]
                check(f"agent report through {port} on {expected_node}", any(
                    "with the guest agent" in w["how"] for w in ways), ways=ways)
            if expected_node == "pve":
                task(root, "POST", f"/nodes/{expected_node}/qemu/{number}/status/shutdown", timeout=180)
                task(root, "POST", f"/nodes/{expected_node}/qemu/{number}/status/start")
                agent_ready(root, expected_node, number)
                check("marker persists across a primary boot before migration", qga(actor, expected_node,
                      number, "id -u\ncat " + marker_path + "\n").splitlines() == ["0", marker])
                task(root, "POST", f"/nodes/{expected_node}/qemu/{number}/status/shutdown", timeout=180)
                task(root, "POST", f"/nodes/pve/qemu/{number}/migrate", target="pve2",
                     with_local_disks=1, targetstorage="disks", seconds=1800)
                location = "pve2"
                rows = root("GET", "/cluster/resources", type="vm")[1]
                check("own guest actually migrated", next(r for r in rows if int(r["vmid"]) == number)["node"] == location)
        check("remote guest stays running for the missing-right negative", root(
            "GET", f"/nodes/pve2/qemu/{number}/status/current")[1].get("status") == "running")
        assert root("PUT", "/access/roles/" + role, privs="VM.Audit")[0] == 200
        check("remote missing agent right really refused", actor(
            "POST", f"/nodes/pve2/qemu/{number}/agent/exec", command="/bin/sh", input_data="id\n")[0] == 403)
        report = report_at(lab, (username, password), 8006)
        check("remote missing agent right not reported", not any(
            "with the guest agent" in w["how"] for g in report["guests"] if g["id"] == number for w in g["ways"]))
    finally:
        if created:
            rows = root("GET", "/cluster/resources", type="vm")[1]
            row = next((r for r in rows if int(r["vmid"]) == number), None)
            if row:
                location = row["node"]
                status, config = root("GET", f"/nodes/{location}/qemu/{number}/config")
                assert status == 200 and config.get("name") == label and config.get("description", "").strip() == nonce
                if row.get("status") == "running":
                    task(root, "POST", f"/nodes/{location}/qemu/{number}/status/stop")
                task(root, "DELETE", f"/nodes/{location}/qemu/{number}", purge=1)
        if user:
            assert root("PUT", "/access/acl", path=f"/vms/{number}", users=username, roles=role, delete=1)[0] == 200
            assert root("DELETE", "/access/users/" + username)[0] == 200
        if made_role:
            assert not any(a["roleid"] == role for a in root("GET", "/access/acl")[1])
            assert root("DELETE", "/access/roles/" + role)[0] == 200
        check("migration fixture cleanup", True)


if __name__ == "__main__":
    main()
