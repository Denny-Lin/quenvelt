"""Read bounded setup logs from this fixture's stopped Windows disk only."""
import json
import re
import shlex

from extended_common import ROOT, emit, task


def setup_logs(node, root, number, name, nonce, secrets_in_use):
    base = f"/nodes/pve/qemu/{number}"
    status, config = root("GET", base + "/config")
    assert status == 200 and config.get("name") == name
    assert config.get("description", "").strip() == nonce
    status, state = root("GET", base + "/status/current")
    assert status == 200
    if state.get("status") == "running":
        task(root, "POST", base + "/status/stop")
    volume = config["sata0"].split(",", 1)[0]
    assert re.fullmatch(rf"disks:{number}/vm-{number}-disk-\d+\.qcow2", volume)
    path = node.run("pvesm path " + shlex.quote(volume)).stdout.strip()
    assert re.fullmatch(rf"/srv/disks/images/{number}/vm-{number}-disk-\d+\.qcow2", path)
    node.run("set -eu; DEBIAN_FRONTEND=noninteractive apt-get -qy install ntfs-3g >/dev/null; "
             "modprobe nbd max_part=16")
    script = r'''
import json,re,subprocess,sys,time
from pathlib import Path
disk=Path(sys.argv[1]).resolve()
assert disk.is_file() and disk.suffix=='.qcow2'
device='/dev/nbd7'
pid=Path('/sys/block/nbd7/pid')
assert not (pid.exists() and pid.read_text().strip()), 'NBD already owned by another process'
assert Path('/sys/block/nbd7/size').read_text().strip()=='0', 'NBD already has a disk'
owned=False
result={}
def run(args):
    return subprocess.run(args,capture_output=True,timeout=60)
try:
    subprocess.run(['qemu-nbd','-r','-f','qcow2','-c',device,str(disk)],check=True,timeout=30)
    owned=True
    for _ in range(30):
        if Path(device+'p2').exists(): break
        time.sleep(1)
    layout=run(['sfdisk','--json',device])
    result['partition_table']=layout.stdout.decode('utf-8','replace')
    result['partitions']=[]
    paths=('/Windows/Panther/setuperr.log','/Windows/Panther/setupact.log',
           '/Windows/Panther/UnattendGC/setuperr.log','/Windows/Panther/UnattendGC/setupact.log',
           '/$WINDOWS.~BT/Sources/Panther/setuperr.log',
           '/$WINDOWS.~BT/Sources/Panther/setupact.log',
           '/extended/bootstrap-error.txt','/extended/bootstrap.log',
           '/extended/qemu-ga.msi.log','/extended/cloudbase.msi.log',
           '/extended/ready.ps1','/extended/ready-error.txt',
           '/extended/ready.json','/extended/cloudbase.log',
           '/Program Files/Cloudbase Solutions/Cloudbase-Init/conf/cloudbase-init.conf',
           '/Program Files/Cloudbase Solutions/Cloudbase-Init/conf/cloudbase-init-unattend.conf',
           '/Program Files/Cloudbase Solutions/Cloudbase-Init/log/cloudbase-init.log')
    for index in (1,2):
        part=device+'p'+str(index)
        if not Path(part).exists(): continue
        listing=run(['ntfsls','-p','/',part])
        row={'partition':index,'root_listing':listing.stdout.decode('utf-8','replace')[:6000],
             'listing_status':listing.returncode,'logs':[]}
        for path in paths:
            captured=run(['ntfscat',part,path])
            if captured.returncode: continue
            data=captured.stdout
            encoding='utf-16' if data.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8'
            text=data.decode(encoding,'replace')
            tail=text.splitlines()[-80:]
            if path.endswith('.msi.log'):
                tail=['[credential-related diagnostic line redacted]' if re.search(
                    r'password|passwd|pwd|secret|token|credential|private.?key', line, re.I) else line
                    for line in tail]
            row['logs'].append({'path':path,'bytes':len(data),'tail':'\n'.join(tail)[-18000:]})
        result['partitions'].append(row)
finally:
    if owned:
        done=run(['qemu-nbd','-d',device])
        result['read_only_nbd_cleanup']=done.returncode==0
print(json.dumps(result))
'''
    value = json.loads(node.run("python3 - " + shlex.quote(path), input=script).stdout)
    encoded = json.dumps(value, ensure_ascii=False, indent=2)
    for secret in secrets_in_use:
        encoded = encoded.replace(secret, "[redacted]")
    value = json.loads(encoded)
    value["hardware"] = {key: config[key] for key in
        ("bios", "machine", "cpu", "memory", "cores", "kvm", "boot", "ostype", "sata0") if key in config}
    value["kernel_tail"] = node.run("journalctl -k -b --no-pager -n 80", check=False).stdout
    encoded = json.dumps(value, ensure_ascii=False, indent=2)
    for secret in secrets_in_use:
        encoded = encoded.replace(secret, "[redacted]")
    (ROOT / "work/extended/windows-offline.json").write_text(encoded + "\n")
    emit("WINDOWS_OFFLINE", json.loads(encoded))
    return json.loads(encoded)
