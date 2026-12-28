"""Disposable-node acceptance of settings preserved across a pool move.

No operations run on import. Root prepares and cleans labelled fixtures only.
The limited account configures, moves, starts and reads its private mapped folder.
"""
import json
import re
import shlex
import time
import uuid


def pool_setting_stages(lab, *, first_id=1986):
    root = lab.Client(*lab.ROOT)
    tag = "qg05" + uuid.uuid4().hex[:10]

    def call(c, method, path, /, **params):
        code, value = c(method, path, **params)
        if code != 200:
            raise AssertionError((method, path, code, value))
        return value

    def task(c, method, path, /, **params):
        result = c.task(method, path, **params)
        if result != "OK":
            raise AssertionError((method, path, result))

    def node(*args):
        return lab.node(shlex.join([str(x) for x in args]))

    def must(label, actual, expected):
        lab.same(label, actual, expected)
        if actual != expected:
            raise AssertionError(label)

    inventory = call(root, "GET", "/cluster/resources", type="vm")
    if {first_id, first_id + 1} & {int(x["vmid"]) for x in inventory}:
        raise AssertionError("pool-stage fixture numbers are occupied")
    for path, key in (("/access/users", "userid"), ("/access/roles", "roleid"),
                      ("/pools", "poolid"), ("/cluster/mapping/dir", "id")):
        if any(str(x.get(key, "")).startswith(tag) for x in call(root, "GET", path)):
            raise AssertionError("pool-stage namespace is occupied")
    if any(tag in json.dumps(x) for x in call(root, "GET", "/access/acl")):
        raise AssertionError("pool-stage namespace has existing ACL references")

    seed_before = call(root, "GET", "/nodes/pve/qemu/102/config")
    for index, disk_before in enumerate((True, False)):
        vmid, name = first_id + index, tag + str(index)
        base, folder = f"/nodes/pve/qemu/{vmid}", "/srv/" + name
        old, new, mapping, actor = name + "old", name + "new", name + "map", name + "@pve"
        secret, marker = uuid.uuid4().hex, "POOL_STAGE_" + uuid.uuid4().hex
        label = "G05 disk " + ("before" if disk_before else "after")
        roles, acls, pools = [], [], []
        made_vm = made_user = made_folder = made_mapping = False
        config_rights = {"VM.Config.HWType"} | ({"VM.Config.Memory"} if not lab.NINE else set())
        source_rights = {"Pool.Audit", "Pool.Allocate", "VM.Allocate"} | ({"VM.Config.Disk"} if disk_before else config_rights)
        target_rights = {"Pool.Audit", "Pool.Allocate", "VM.PowerMgmt", lab.AGENT} | (config_rights if disk_before else {"VM.Config.Disk"})

        def grant(path, role):
            call(root, "PUT", "/access/acl", path=path, users=actor, roles=role, propagate=1)
            acls.append((path, role))

        try:
            must(label + ": VMID still free", str(call(root, "GET", "/cluster/nextid", vmid=vmid)), str(vmid))
            node("mkdir", "-m", "755", folder)
            made_folder = True
            node("python3", "-c", "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text(sys.argv[2])", folder + "/marker", marker)
            made_vm = True  # include a partially-created clone, but require its unique name below
            task(root, "POST", "/nodes/pve/qemu/102/clone", newid=vmid, full=1, storage="disks", name=name)
            cfg = call(root, "GET", base + "/config")
            remove = [k for k in cfg if re.fullmatch(r"net\d+|virtiofs\d+", k)]
            settings = dict(agent=1, hotplug="disk,memory", description=name)
            if not lab.NINE:
                settings["memory"] = "current=512"
            if remove:
                settings["delete"] = ",".join(remove)
            call(root, "PUT", base + "/config", **settings)
            for pool in (old, new):
                call(root, "POST", "/pools", poolid=pool)
                pools.append(pool)
            call(root, "PUT", "/pools", poolid=old, vms=vmid)
            for suffix, privileges in (("Old", source_rights), ("New", target_rights),
                                       ("See", {"VM.Audit"}), ("Audit", {"Sys.Audit"}),
                                       ("Map", {"Mapping.Modify", "Mapping.Use"})):
                role = name + suffix
                call(root, "POST", "/access/roles", roleid=role, privs=" ".join(sorted(privileges)))
                roles.append(role)
            call(root, "POST", "/access/users", userid=actor, password=secret, comment=name)
            made_user = True
            for path, suffix in ((f"/pool/{old}", "Old"), (f"/pool/{new}", "New"),
                                 (f"/vms/{vmid}", "See"), ("/access", "Audit"),
                                 ("/mapping/dir", "Map")):
                grant(path, name + suffix)
            c = lab.Client(actor, secret)
            call(c, "POST", "/cluster/mapping/dir", id=mapping, map=f"node=pve,path={folder}")
            made_mapping = True
            lab.settle()
            report = lab.look(actor, secret)
            claims = [w for w in report["full_control"] if f"guest {vmid}" in w["how"] and "share a folder" in w["how"]]
            must(label + ": scanner preserves both stages", bool(claims), True)

            # Before moving, each account is deliberately missing the other stage's setting.
            wrong = {"hotplug": "disk"} if disk_before else {"virtiofs0": "dirid=" + mapping}
            must(label + ": wrong-stage setting denied", c("PUT", base + "/config", **wrong)[0], 403)
            first = {"virtiofs0": "dirid=" + mapping} if disk_before else {"hotplug": "disk"}
            if not disk_before and not lab.NINE:
                first["memory"] = 512
            call(c, "PUT", base + "/config", **first)
            must(label + ": cannot start before move", c("POST", base + "/status/start")[0], 403)
            call(c, "PUT", "/pools", poolid=new, vms=vmid, allow_move=1)
            moved = call(root, "GET", base + "/config")
            for key, value in first.items():
                must(label + ": earlier setting remains: " + key, str(moved[key]), str(value))
            second = {"hotplug": "disk"} if disk_before else {"virtiofs0": "dirid=" + mapping}
            if disk_before and not lab.NINE:
                second["memory"] = 512
            call(c, "PUT", base + "/config", **second)
            # The old pool's configuration right must actually have disappeared.
            must(label + ": earlier setting no longer authorized", c("PUT", base + "/config", **first)[0], 403)
            task(c, "POST", base + "/status/start")
            must(label + ": guest agent available", lab.agent_up(vmid), True)
            # The expected marker never enters the command sent to the guest.
            script = f"set -eu\nmkdir -p /tmp/qg05\nmodprobe virtiofs\nmount -t virtiofs {mapping} /tmp/qg05\ncat /tmp/qg05/marker\numount /tmp/qg05\n"
            must(label + ": marker is not sent to guest", marker in script, False)
            pid = call(c, "POST", base + "/agent/exec", command="/bin/sh", input_data=script)["pid"]
            end = time.monotonic() + 120
            while time.monotonic() < end:
                answer = call(c, "GET", base + "/agent/exec-status", pid=pid)
                if answer.get("exited"):
                    must(label + ": mapped folder read completed", answer.get("exitcode"), 0)
                    must(label + ": restricted account really read marker", marker in answer.get("out-data", ""), True)
                    break
                time.sleep(1)
            else:
                raise AssertionError("mapped-folder read timed out")
        finally:
            errors = []
            if made_vm:
                try:
                    rows = call(root, "GET", "/cluster/resources", type="vm")
                    if any(int(x["vmid"]) == vmid for x in rows):
                        cfg = call(root, "GET", base + "/config")
                        if cfg.get("name") != name:
                            raise AssertionError("guest identity changed; left untouched")
                        if call(root, "GET", base + "/status/current")["status"] == "running":
                            task(root, "POST", base + "/status/stop")
                        task(root, "DELETE", base, purge=1)
                except Exception as error:
                    errors.append(str(error))
            for path, role in reversed(acls):
                try:
                    call(root, "PUT", "/access/acl", path=path, users=actor, roles=role, delete=1)
                except Exception as error:
                    errors.append(str(error))
            cleanup = [("/access/users/" + actor, {})] if made_user else []
            cleanup += [("/access/roles/" + role, {}) for role in reversed(roles)]
            cleanup += [("/pools", {"poolid": pool}) for pool in reversed(pools)]
            if made_mapping and not errors:
                cleanup += [("/cluster/mapping/dir/" + mapping, {})]
            for path, params in cleanup:
                try:
                    call(root, "DELETE", path, **params)
                except Exception as error:
                    errors.append(str(error))
            if made_folder and not errors:
                try:
                    must(label + ": cleanup marker ownership", node("cat", folder + "/marker").strip(), marker)
                    node("rm", "--", folder + "/marker")
                    node("rmdir", "--", folder)
                except Exception as error:
                    errors.append(str(error))
            must(label + ": cleanup", errors, [])
    must("G05 original seed unchanged", call(root, "GET", "/nodes/pve/qemu/102/config"), seed_before)
