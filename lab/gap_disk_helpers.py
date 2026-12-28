"""G03 disposable-lab cases; importing this file performs no operations.

Call disk_helper_gap_cases(lab) from the existing lab runner. Requires its
node/Client/look/ways/same/menu_shell/settle helpers, a lab VM 101 with
an Alpine boot menu and scsi0 system disk, its original network configuration,
and writable lab storage ``disks``. The function never changes VM 101.

The runner must supply an exclusively owned lab. A live pass requires the
reported rights, denied requests, guest marker reads and cleanup to succeed.
Each scope includes a missing-Disk denial before the positive test.
disk_folder_helper_gap_cases(lab) independently exercises G04/F83 on fresh IDs.
"""
import hashlib
import json
import re
import shlex
import uuid


def _data_disk_command(serial, finished):
    """Read the labelled virtio 8 MiB fixture, without relying on udev or disk order."""
    if not re.fullmatch(r"[a-z0-9]{1,20}", serial):
        raise ValueError("Invalid fixture disk serial")
    if not re.fullmatch(r"[a-f0-9]{32}", finished):
        raise ValueError("Invalid console completion identifier")
    command = (
        "( test -r /proc/partitions || mount -t proc proc /proc || exit 78; "
        "test -d /sys/class/block || mount -t sysfs sysfs /sys || exit 78; "
        "for m in virtio_pci virtio_blk; do modprobe \"$m\" 2>&1 || true; done; "
        "printf '\\nG03 block inventory\\n'; cat /proc/partitions; "
        "ls -l /sys/class/block /dev/disk/by-id 2>&1; "
        "n=0; hits=0; while test \"$n\" -lt 30; do hits=0; chosen=; "
        "for x in /sys/class/block/*; do test -f \"$x/partition\" && continue; "
        "test -r \"$x/serial\" || continue; "
        "sn=$(cat \"$x/serial\") || continue; "
        f"test \"$sn\" = {shlex.quote(serial)} || continue; "
        "hits=$((hits+1)); chosen=$x; done; "
        "test \"$hits\" -ne 0 && break; n=$((n+1)); sleep 1; done; "
        "printf 'G03 matching whole disks: %s\\n' \"$hits\"; "
        "test \"$hits\" -eq 1 || exit 78; "
        "printf 'G03 selected: %s device=' \"$chosen\"; readlink \"$chosen/device\"; "
        "printf 'G03 sectors/ro: '; cat \"$chosen/size\" \"$chosen/ro\"; "
        "test \"$(cat \"$chosen/size\")\" = 16384 || exit 78; "
        "d=/dev/${chosen##*/}; "
        "if ! test -b \"$d\"; then test ! -e \"$d\" || exit 78; "
        "pair=$(cat \"$chosen/dev\") || exit 78; "
        "mknod \"$d\" b \"${pair%:*}\" \"${pair#*:}\" || exit 78; fi; "
        "test -b \"$d\" || exit 78; "
        "dd if=\"$d\" bs=4096 skip=256 count=1 | tr -d '\\000'; printf '\\n'; "
        "); rc=$?; "
        f"printf '\\n%s%s:%s\\n' 'G03_DONE_' '{finished}' \"$rc\"\r"
    )
    # Short input lines also work with the small BusyBox line editor in init=/bin/sh.
    return command.replace("; ", ";\r")


def _read_data_disk(client, path, label, serial, marker):
    """Send the read once, waiting for a shell and an unambiguous completion line."""
    finished = uuid.uuid4().hex
    command = _data_disk_command(serial, finished)
    if marker in command:
        raise AssertionError("Expected marker must never be sent to the console")
    end = rf"(?:^|[\r\n])G03_DONE_{finished}:([0-9]+)\r?\n"
    shown = client.shell(path, [
        ("\r", 120, r"(?:^|[\r\n])[^\r\n]*[~/:][^\r\n]*# ?$"),
        (command, 180, end),
    ], trace=label + " data disk")
    plain = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", shown)
    result = re.search(end, plain)
    if not result or result[1] != "0":
        raise AssertionError(label + ": fixture disk could not be identified or read")
    return shown


def disk_helper_gap_cases(lab, *, tag=None, first_vmid=835100,
                          scopes=("leaf", "global", "pool"), seed_vmid=101,
                          folder_variant=False):
    tag = tag or "qg03" + uuid.uuid4().hex[:8]
    if not re.fullmatch(r"qg03[a-z0-9]{1,16}", tag):
        raise ValueError("Use an isolated qg03-prefixed alphanumeric tag")
    if any(scope not in ("leaf", "global", "pool") for scope in scopes):
        raise ValueError("Unknown ACL scope")
    if not 100 <= first_vmid <= 999999900:
        raise ValueError("VMID range is outside the disposable fixture allocation")
    if folder_variant and scopes != ("leaf",):
        raise ValueError("G04 uses its own leaf fixture; G03 scope claims stay separate")
    seed_vmid = int(seed_vmid)

    def node(*args):
        return lab.node(shlex.join([str(a) for a in args]))

    def root(method, path, /, **params):
        args = ["pvesh", method, path]
        for key, value in params.items():
            args += ["--" + key.replace("_", "-"), str(value)]
        return node(*args)

    def data(path, /, **params):
        return json.loads(root("get", path, output_format="json", **params))

    def must(label, actual, expected):
        lab.same(label, actual, expected)
        if actual != expected:
            raise AssertionError(label)

    before = data(f"/nodes/pve/qemu/{seed_vmid}/config")
    if not before.get("scsi0") or not any(re.fullmatch(r"net\d+", key) for key in before):
        raise RuntimeError("The read-only seed must have scsi0 and a retained network")
    reserved_numbers = {first_vmid + 10 * i + n for i in range(len(scopes)) for n in (0, 1, 2)}
    if seed_vmid in reserved_numbers or 101 in reserved_numbers:
        raise ValueError("Reserved fixture IDs overlap a protected seed")
    all_vms = data("/cluster/resources", type="vm")
    if reserved_numbers & {int(v["vmid"]) for v in all_vms}:
        raise RuntimeError("A reserved G03 VMID is occupied")
    for number in reserved_numbers:
        must(f"G03 fixture: number {number} free",
             int(data("/cluster/nextid", vmid=number)), number)
    inventories = [(data("/access/users"), "userid"), (data("/access/roles"), "roleid"),
                   (data("/storage"), "storage"), (data("/pools"), "poolid")]
    occupied = [r[key] for rows, key in inventories for r in rows if str(r[key]).startswith(tag)]
    occupied += [str(r) for r in data("/access/acl") if tag in json.dumps(r)]
    if occupied:
        raise RuntimeError("Reserved G03 namespace is already in use: " + repr(occupied))
    for index in range(len(scopes)):
        number = first_vmid + index * 10 + 2
        if data("/nodes/pve/storage/disks/content", vmid=number):
            raise RuntimeError(f"Unreferenced disks already use helper VMID {number}")
    if folder_variant:
        if any(str(row.get("id", "")).startswith(tag) for row in data("/cluster/mapping/dir")):
            raise RuntimeError("Reserved mapping namespace is occupied")

    for index, scope in enumerate(scopes):
        source, victim, helper = (first_vmid + index * 10 + n for n in (0, 1, 2))
        stem = tag + str(index)
        actor, secret = stem + "@pve", "lab-only-" + uuid.uuid4().hex
        storage, folder, pool = stem + "private", "/srv/" + stem, stem + "pool"
        marker = "G03_DATA_" + uuid.uuid4().hex
        disk_serial = "g03" + uuid.uuid4().hex[:16]
        volume = f"{storage}:{helper}/vm-{helper}-disk-0.raw"
        label = ("G04/F83 " if folder_variant else "G03 ") + scope
        folder_label, mapping = stem + "-owned-" + uuid.uuid4().hex, stem + "map"
        share_folder = folder + "/export"
        read_marker, write_marker = uuid.uuid4().hex, uuid.uuid4().hex
        read_digest = hashlib.sha256(read_marker.encode()).hexdigest()
        helper_attempted = False
        names = {source: stem + "source", victim: stem + "victim", helper: stem + "helper"}
        made_vms, created_storage, created_folder = set(), False, False
        objects, acls = [], []

        def create(path, cleanup_path, /, **params):
            root("create", path, **params)
            objects.append(cleanup_path)

        def grant(path, role, delete=False):
            args = dict(path=path, roles=role, users=actor, propagate=1)
            root("set", "/access/acl", **args, **({"delete": 1} if delete else {}))
            item = (path, role)
            if delete:
                acls.remove(item)
            else:
                acls.append(item)

        def claim_helper():
            """Only label the fresh import made by this case; never grant naming rights."""
            cfg = data(f"/nodes/pve/qemu/{helper}/config")
            disk = cfg.get("ide0", "").split(",", 1)[0]
            if not disk.startswith(f"disks:{helper}/vm-{helper}-") or cfg.get("name"):
                raise RuntimeError("Fresh helper has an unexpected identity or boot disk")
            node("qm", "set", helper, "--name", names[helper], "--description", folder_label)
            made_vms.add(helper)

        try:
            # mkdir is exclusive: do not reuse or clean an old directory.
            node("mkdir", "-m", "700", folder)
            created_folder = True
            node("python3", "-c",
                 "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text(sys.argv[2])",
                 folder + "/" + stem + ".owned", folder_label)
            node("pvesm", "add", "dir", storage, "--path", folder, "--content", "images")
            created_storage = True
            node("qm", "clone", seed_vmid, source, "--full", 1, "--name", names[source],
                 "--storage", storage)
            made_vms.add(source)
            source_config = data(f"/nodes/pve/qemu/{source}/config")
            must(label + ": retained network",
                 any(re.fullmatch(r"net\d+", k) for k in source_config), True)
            boot_volume = source_config["scsi0"].split(",", 1)[0]
            must(label + ": copied system disk is private",
                 boot_volume.startswith(storage + ":"), True)

            # The data volume belongs numerically to the still-free helper,
            # but is visibly attached to another running VM. A raw 8 MiB image
            # avoids NBD devices and is larger than the firmware-size heuristic.
            if not folder_variant:
                node("pvesm", "alloc", storage, helper, f"vm-{helper}-disk-0.raw", "8M",
                     "--format", "raw")
                raw_path = node("pvesm", "path", volume).strip()
                if not raw_path.startswith(folder + "/"):
                    raise RuntimeError("The allocated fixture volume escaped its private directory")
                script = ("import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
                          "f=p.open('r+b'); f.seek(1048576); f.write(sys.argv[2].encode()); "
                          "f.flush(); f.close()")
                node("python3", "-c", script, raw_path, marker)
                node("qm", "create", victim, "--name", names[victim], "--memory", 64, "--kvm", 0,
                     "--cpu", "qemu64", "--scsi0", volume)
                made_vms.add(victim)
                node("qm", "start", victim)
                must(label + ": data VM really running",
                     data(f"/nodes/pve/qemu/{victim}/status/current")["status"], "running")
            else:
                node("mkdir", "-m", "700", share_folder)
                node("python3", "-c",
                     "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text(sys.argv[2])",
                     share_folder + "/read-marker", read_marker)

            rights = {
                "Clone": "VM.Audit VM.Clone", "See": "VM.Audit",
                "Space": "Datastore.AllocateSpace",
                "Make": "VM.Allocate VM.Config.Disk VM.PowerMgmt VM.Console",
                "NoDisk": "VM.Allocate VM.PowerMgmt VM.Console",
            }
            if scope == "pool":
                rights["Make"] += " Pool.Audit"
                rights["NoDisk"] += " Pool.Audit"
                create("/pools", f"/pools/{pool}", poolid=pool, comment=folder_label)
            if folder_variant:
                rights.update(Memory="VM.Config.Memory", MapMaker="Mapping.Modify",
                              MapUse="Mapping.Audit Mapping.Use")
            for short, privs in rights.items():
                create("/access/roles", f"/access/roles/{stem}{short}",
                       roleid=stem + short, privs=privs)
            create("/access/users", f"/access/users/{actor}", userid=actor,
                   password=secret, comment=folder_label)
            grant(f"/vms/{source}", stem + "Clone")
            if not folder_variant:
                grant(f"/vms/{victim}", stem + "See")
            else:
                grant("/mapping/dir", stem + "MapMaker")
                grant(f"/mapping/dir/{mapping}", stem + "MapUse")
            grant("/storage/disks", stem + "Space")
            destination = f"/pool/{pool}" if scope == "pool" else \
                "/vms" if scope == "global" else f"/vms/{helper}"
            grant(destination, stem + "NoDisk")
            c = lab.Client(actor, secret)
            helper_path = f"/nodes/pve/qemu/{helper}"
            # name and description require VM.Config.Options. The actor intentionally lacks
            # that unrelated privilege; root adds an ownership label only after import.
            given = dict(vmid=helper, ide0=f"disks:0,import-from={boot_volume}", boot="order=ide0")
            if scope == "pool":
                given["pool"] = pool
            lab.settle()
            report = lab.look(actor, secret)
            # VE8 can report a separate pool restore that does not require Disk.
            disk_claimed = (any("share a folder of node" in w["how"]
                                for w in report["full_control"]) if folder_variant else
                            any("attach its disk" in how for how in lab.ways(report, victim)))
            must(label + ": missing Disk not claimed",
                 disk_claimed, False)
            helper_attempted = True
            refused = c.task("POST", "/nodes/pve/qemu", **given)
            if refused == "OK":
                claim_helper()
            must(label + ": missing Disk actually denied", refused.startswith("403"), True)

            grant(destination, stem + "NoDisk", delete=True)
            grant(destination, stem + "Make")
            status, perms = c("GET", "/access/permissions", path=f"/storage/{storage}")
            must(label + ": can inspect own private-storage rights", status, 200)
            private_rights = set(perms.get(f"/storage/{storage}", {}))
            must(label + ": no private Audit/Allocate",
                 bool(private_rights & {"Datastore.Audit", "Datastore.Allocate"}), False)
            if not folder_variant:
                report = lab.look(actor, secret)
                guest = next(g for g in report["guests"] if g["id"] == victim)
                entries = guest["ways"]
                attached = [w for w in entries if "attach its disk" in w["how"]]
                if not attached and scope == "pool" and report.get("version", "").startswith("8."):
                    # all_disks keeps the stronger pool takeover instead of read-only access.
                    how = (f"restore its backup over itself in the pool {pool}, which deletes "
                           "everything newer than the backup, and open that")
                    conditions = {"if it knows the name of a backup", "if it is in no other pool",
                                  "once somebody stops it", "if it runs Linux, and neither its "
                                  "boot menu nor its disk has a password"}
                    selected = entries[0] if len(entries) == 1 else None
                    only = selected.get("only") if selected else None
                    valid = (guest.get("type") == "qemu" and guest.get("status") == "running"
                             and selected and selected["how"] == how and not selected.get("reads")
                             and isinstance(only, str)
                             and set(re.split(r" and (?=(?:if|once|after|with) )", only))
                             == conditions)
                    must(label + ": reports selected conditional VE8 pool restore",
                         bool(valid), True)
                else:
                    named = all(re.search(rf"\bthe new guest {helper}\b", w["how"])
                                for w in attached)
                    must(label + ": reports fixed helper attachment",
                         bool(attached) and named, True)
                    must(label + ": reports read-only attachment",
                         bool(attached) and all(w.get("reads") is True for w in attached), True)
                must(label + ": no node control claimed", report["full_control"], [])
            clone_params = dict(newid=helper, full=1, storage="disks")
            if scope == "pool":
                clone_params["pool"] = pool
            denied_clone = c.task("POST", f"/nodes/pve/qemu/{source}/clone", **clone_params)
            if denied_clone == "OK":
                node("qm", "set", helper, "--name", names[helper], "--description", folder_label)
                made_vms.add(helper)
            must(label + ": retained source network blocks full clone",
                 denied_clone.startswith("403"), True)

            must(label + ": number remains free before import",
                 int(data("/cluster/nextid", vmid=helper)), helper)
            if folder_variant:
                package = node("dpkg-query", "-W", "-f=${Version}", "qemu-server").strip()
                compare = ("import subprocess,sys; print(int(subprocess.run("
                           "['dpkg','--compare-versions',sys.argv[1],'ge','9.2.16'])"
                           ".returncode==0))")
                without_size = node("python3", "-c", compare, package).strip() == "1"
                print(json.dumps({"case": label, "qemu_server": package,
                                  "explicit_memory_needed": not without_size}))
                mapped, _ = c("POST", "/cluster/mapping/dir", id=mapping,
                              map=f"node=pve,path={share_folder}", description=folder_label)
                must(label + ": restricted actor creates private mapping", mapped, 200)

                def denied_create(title, params):
                    answer = c.task("POST", "/nodes/pve/qemu", **params)
                    if answer == "OK":
                        claim_helper()
                    must(title, answer.startswith("403"), True)
                    must(title + ": leaves VMID free",
                         int(data("/cluster/nextid", vmid=helper)), helper)

                grant(f"/vms/{source}", stem + "Memory")
                report = lab.look(actor, secret)
                folder_ways = [w for w in report["full_control"]
                               if "share a folder of node" in w["how"]]
                must(label + ": source Memory does not supply destination Memory",
                     bool(folder_ways), without_size)
                denied_create(label + ": destination memory change actually denied",
                              {**given, "memory": 512, "virtiofs0": f"dirid={mapping}"})
                grant(f"/vms/{source}", stem + "Memory", delete=True)

                grant(f"/mapping/dir/{mapping}", stem + "MapUse", delete=True)
                denied_create(label + ": missing Mapping.Use actually denied",
                              {**given, "virtiofs0": f"dirid={mapping}"})
                grant(f"/mapping/dir/{mapping}", stem + "MapUse")
                grant(f"/vms/{source}", stem + "Clone", delete=True)
                denied_create(label + ": missing source VM.Clone actually denied", given)
                grant(f"/vms/{source}", stem + "Clone")

                if not without_size:
                    grant(destination, stem + "Memory")
                    given["memory"] = 512
                given["virtiofs0"] = f"dirid={mapping}"
                report = lab.look(actor, secret)
                folder_ways = [w for w in report["full_control"]
                               if "share a folder of node" in w["how"]]
                must(label + ": folder claim names the new helper",
                     any(str(helper) in w["how"] for w in folder_ways), True)
                must(label + ": folder claim never targets the source",
                     any(f"with guest {source}," in w["how"] or f"with guest {source} " in w["how"]
                         for w in folder_ways), False)
            imported = c.task("POST", "/nodes/pve/qemu", **given)
            if imported == "OK":
                claim_helper()
            must(label + ": restricted actor imports boot disk", imported, "OK")
            status, permissions = c("GET", "/access/permissions", path=f"/vms/{helper}")
            must(label + ": reads helper effective rights", status, 200)
            actual = set(permissions.get(f"/vms/{helper}", {}))
            must(label + ": destination owns required rights",
                 {"VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"} <= actual, True)
            must(label + ": naming privilege was not added", "VM.Config.Options" in actual, False)
            status, permissions = c("GET", "/access/permissions", path=f"/vms/{source}")
            must(label + ": reads source effective rights", status, 200)
            actual = set(permissions.get(f"/vms/{source}", {}))
            must(label + ": source only needs Audit and Clone", actual, {"VM.Audit", "VM.Clone"})
            if scope == "pool":
                membership = data("/pools", poolid=pool)
                must(label + ": helper actually belongs to destination pool",
                     any(int(member.get("vmid", -1)) == helper
                         for row in membership for member in row.get("members", [])), True)
            # These three root changes compensate solely for nested TCG and
            # console transport in this lab. They do not attach a disk, grant
            # an ACL, boot the VM, or read a marker on behalf of the actor.
            node("qm", "set", helper, "--kvm", 0, "--cpu", "qemu64", "--serial0", "socket")
            if not folder_variant:
                # The small Alpine kernel has virtio_blk, but lacks the default LSI driver.
                # A virtio disk needs the same Disk right and no controller/HWType change.
                attached = volume + ",ro=1,serial=" + disk_serial
                must(label + ": actor attaches same-owner data",
                     c("PUT", helper_path + "/config", virtio1=attached)[0], 200)

            def restart():
                status = data(helper_path + "/status/current")["status"]
                if status == "running":
                    must(label + ": actor stops helper",
                         c.task("POST", helper_path + "/status/stop"), "OK")
                must(label + ": actor starts helper",
                     c.task("POST", helper_path + "/status/start"), "OK")
            lab.menu_shell(label, c, helper_path, restart)
            if folder_variant:
                mount = "/mnt/" + stem
                command = (f"mount -o remount,rw / && modprobe virtiofs && mkdir -p {mount} && "
                           f"mount -t virtiofs {mapping} {mount} && "
                           f"sha256sum {mount}/read-marker && "
                           f"printf '%s' {shlex.quote(write_marker)} > {mount}/write-marker "
                           "&& sync\r")
                if read_marker in command or read_digest in command:
                    raise AssertionError(
                        "Expected read marker/digest must never be sent to the console")
                shown = c.shell(helper_path, [(command, 25)])
                must(label + ": restricted console really reads node marker",
                     read_digest in shown, True)
                written = node("python3", "-c",
                               "import pathlib,sys; print(pathlib.Path(sys.argv[1]).read_text())",
                               share_folder + "/write-marker").strip()
                must(label + ": host actually received console write", written, write_marker)
            else:
                shown = _read_data_disk(c, helper_path, label, disk_serial, marker)
                must(label + ": actual console reads marker", marker in shown, True)
                must(label + ": other VM remains running",
                     data(f"/nodes/pve/qemu/{victim}/status/current")["status"], "running")
        finally:
            errors = []
            # Failed workers can leave a partial import. The ID and destination volume
            # namespace were both verified empty before the actor's create request.
            try:
                listed = {int(v["vmid"]): v for v in data("/cluster/resources", type="vm")}
            except Exception as error:
                listed = {}
                made_vms.clear()
                errors.append(f"inventory: {error}")
            for number, expected_name in names.items():
                if number in listed:
                    try:
                        cfg = data(f"/nodes/pve/qemu/{number}/config")
                        if number == helper and helper_attempted and not cfg.get("name"):
                            claim_helper()
                            cfg = data(f"/nodes/pve/qemu/{number}/config")
                        if cfg.get("name") != expected_name:
                            raise RuntimeError(f"VM {number} changed identity; refusing cleanup")
                        if number == helper and cfg.get("description") != folder_label:
                            raise RuntimeError("Helper ownership description changed")
                        made_vms.add(number)
                    except Exception as error:
                        made_vms.discard(number)
                        errors.append(f"identify {number}: {error}")
            for number in sorted(made_vms):
                try:
                    if data(f"/nodes/pve/qemu/{number}/status/current")["status"] == "running":
                        node("qm", "stop", number)
                except Exception as error:
                    errors.append(f"stop {number}: {error}")
            if not errors:
                # Remove the non-owner victim before the owner helper. Its destroy skips
                # the still-existing shared disk; helper destroy then owns the only reference.
                for number in (victim, helper, source):
                    if number in made_vms:
                        try:
                            node("qm", "destroy", number, "--purge", 1)
                        except Exception as error:
                            errors.append(f"destroy {number}: {error}")
                            break  # never free an owner's disk after a consumer failed to go
            if folder_variant and not errors:
                try:
                    mappings = {row["id"]: row for row in data("/cluster/mapping/dir")}
                    if mapping in mappings:
                        cfg = data(f"/cluster/mapping/dir/{mapping}")
                        maps = [dict(item.split("=", 1) for item in value.split(","))
                                for value in cfg.get("map", [])]
                        if (cfg.get("description") != folder_label
                                or maps != [{"node": "pve", "path": share_folder}]):
                            raise RuntimeError(
                                "Directory mapping ownership changed; left untouched")
                        root("delete", f"/cluster/mapping/dir/{mapping}")
                except Exception as error:
                    errors.append(f"mapping {mapping}: {error}")
            for path, role in reversed(acls):
                try:
                    root("set", "/access/acl", path=path, roles=role, users=actor, delete=1)
                except Exception as error:
                    errors.append(f"ACL {path}: {error}")
            for path in reversed(objects):
                try:
                    # Pools use their collection endpoint in both supported versions.
                    if path.startswith("/pools/"):
                        rows = data("/pools", poolid=pool)
                        if len(rows) != 1 or rows[0].get("comment") != folder_label:
                            raise RuntimeError("Pool ownership changed; left untouched")
                        root("delete", "/pools", poolid=path.rsplit("/", 1)[1])
                    else:
                        if path.startswith("/access/users/"):
                            if data(path).get("comment") != folder_label:
                                raise RuntimeError("User ownership changed; left untouched")
                        elif path.startswith("/access/roles/"):
                            if any(row.get("roleid") == path.rsplit("/", 1)[1]
                                   for row in data("/access/acl")):
                                raise RuntimeError("Role still has ACL references; left untouched")
                        root("delete", path)
                except Exception as error:
                    errors.append(f"{path}: {error}")
            if not errors and created_storage:
                try:
                    cfg = data(f"/storage/{storage}")
                    if cfg.get("type") != "dir" or cfg.get("path") != folder:
                        raise RuntimeError("Private storage ownership changed; left untouched")
                    references = []
                    for guest in data("/cluster/resources", type="vm"):
                        base = f"/nodes/{guest['node']}/{guest['type']}/{guest['vmid']}/config"
                        for cfg in (data(base), data(base, current=1)):
                            for value in cfg.values():
                                if isinstance(value, str) and (storage + ":" in value
                                                              or folder + "/" in value
                                                              or f"disks:{helper}/" in value):
                                    references.append((guest["vmid"], value))
                    if references:
                        raise RuntimeError(
                            "Fixture storage still has guest references: " + repr(references))
                    # No such volumes existed before this case. A failed import may leave
                    # unreferenced images on disks even after its partial VM is destroyed.
                    for row in data("/nodes/pve/storage/disks/content", vmid=helper):
                        volume_id = row["volid"]
                        if not volume_id.startswith(f"disks:{helper}/vm-{helper}-"):
                            raise RuntimeError(
                                "Unexpected leftover volume identity; left untouched")
                        node("pvesm", "free", volume_id)
                    node("pvesm", "remove", storage)
                except Exception as error:
                    errors.append(f"storage {storage}: {error}")
            if not errors and created_folder:
                try:
                    cleanup = ("import pathlib,shutil,sys; p=pathlib.Path(sys.argv[1]); "
                               "assert not p.is_symlink() and p.parent==pathlib.Path('/srv') "
                               "and (p/(sys.argv[2]+'.owned')).read_text()==sys.argv[3]; "
                               "shutil.rmtree(p)")
                    node("python3", "-c", cleanup, folder, stem, folder_label)
                except Exception as error:
                    errors.append(f"folder {folder}: {error}")
            try:
                current = data(f"/nodes/pve/qemu/{seed_vmid}/config")
                if {k: v for k, v in current.items() if k != "digest"} != {
                        k: v for k, v in before.items() if k != "digest"}:
                    errors.append("Original read-only seed configuration changed")
            except Exception as error:
                errors.append(f"seed validation: {error}")
            lab.same(label + ": cleanup", errors, [])
            if errors:
                raise RuntimeError(
                    label + " cleanup incomplete; stop this lab batch: " + repr(errors))


def disk_folder_helper_gap_cases(lab, *, tag=None, first_vmid=835200, seed_vmid=101):
    """G04/F83: VM.Clone disk import creates a distinct helper that opens a private folder.

    Invoke separately from G03, on VE8 and VE9. Uses no existing guest as the helper and
    reads/writes only random marker files under its exclusive /srv fixture directory.
    On packages before qemu-server 9.2.16, the positive path receives destination Memory;
    source Memory alone and an explicit destination-memory create remain negative controls.
    Neither import nor AST checks count as a live pass. No network or lab starts on import.
    """
    return disk_helper_gap_cases(lab, tag=tag, first_vmid=first_vmid,
                                 scopes=("leaf",), seed_vmid=seed_vmid, folder_variant=True)

