"""First run: only show that the node answers."""
import json, subprocess, sys
sys.path.insert(0, ".")
import pvereach
def node(command):
    return subprocess.run(["bash", "lab/vm.sh", "run", command], capture_output=True, text=True, check=True).stdout
print(node("pveversion; qm list; pct list; pvesm status; pvesm list nightly; pvesm list vault"))
node("pveum user add look@pve --password look-password; pveum acl modify / --users look@pve --roles PVEVMAdmin,PVEDatastoreUser")
api = pvereach.Api("127.0.0.1", 8006, True)
api.login("look@pve", "look-password", None)
report = pvereach.examine(api, "look@pve")
print(json.dumps(report, indent=1)); print(pvereach.show(report))
