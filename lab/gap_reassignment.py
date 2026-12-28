"""Callable lab additions, deliberately not auto-run or imported into lab/check.py.

Pass the lab/check.py namespace as `lab`, its root Client as `root`, and dedicated Linux
fixture seeds. Seeds are read and cloned only; the storage wrapper creates a new stopped LXC seed.
Existing seeds are never stopped, changed or deleted.
The caller schedules this after integration. All evidence records begin pending, not passed.
"""
import hashlib
import json
import re
import secrets
import shlex
import textwrap
import time
import urllib.parse


def guest_tools_preflight(*tools, device=None):
    """Fail clearly on a minimal guest image; never install tools or guess another disk."""
    script = ("set -eu\nfor tool in " + " ".join(shlex.quote(tool) for tool in tools) + "; do\n"
              "  if ! command -v \"$tool\" >/dev/null 2>&1; then\n"
              "    printf 'fixture prerequisite missing: guest tool %s\\n' \"$tool\" >&2\n"
              "    exit 78\n  fi\ndone\n")
    if device is not None:
        script += (
            "dev=" + shlex.quote(device) + "\n"
            "if ! test -b \"$dev\"; then\n"
            "  printf 'fixture prerequisite missing: unique data block device %s\\n' \"$dev\" >&2\n"
            "  printf '%s\\n' 'This image may not create /dev/disk/by-id links; "
            "no other disk was selected.' >&2\n"
            "  ls -l /dev/disk/by-id /sys/class/block >&2 2>/dev/null || true\n"
            "  exit 78\nfi\n")
    return script


def fixture_description_matches(description, label):
    """PVE serializes a one-line description as a comment and reads back one extra LF."""
    return description in (label, label + "\n")


def guest_fixture_disk(serial, *, sysfs="/sys/class/block", devices="/dev", attempts=30):
    """Select the new 1 GiB scsi30 disk on our explicitly configured virtio-scsi fixture.

    PVE uses channel=0, scsi-id=0, lun=30 for this slot. The host number and Linux disk
    name are assigned by the guest. Reject ambiguous addresses, partitions, other device
    types and sizes. No udev link is needed; an available serial must also match.
    """
    if not re.fullmatch(r"[A-Za-z0-9]+", serial) or not 1 <= attempts <= 30:
        raise ValueError("invalid fixture disk identity or retry count")
    header = (guest_tools_preflight("sleep")
              + f"fixture_sysfs={shlex.quote(sysfs)}\n"
              + f"fixture_devices={shlex.quote(devices)}\n"
              + f"fixture_serial={shlex.quote(serial)}\n"
              + f"fixture_attempts={attempts}\n")
    return header + textwrap.dedent(r'''
        fixture_disk_error() {
            printf 'fixture prerequisite missing: scsi30 data disk: %s\n' "$*" >&2
            exit 78
        }
        fixture_try=0
        while :; do
            fixture_count=0
            fixture_entry=
            for entry in "$fixture_sysfs"/*; do
                test -e "$entry/partition" && continue
                address=$(cd -P "$entry/device" 2>/dev/null && pwd -P) || continue
                address=${address##*/}
                case "$address" in *:0:0:30) ;; *) continue ;; esac
                host=${address%:0:0:30}
                case "$host" in ''|*[!0-9]*) continue ;; esac
                fixture_count=$((fixture_count + 1))
                fixture_entry=$entry
            done
            test "$fixture_count" -le 1 || fixture_disk_error 'ambiguous SCSI address'
            if test "$fixture_count" -eq 1; then
                entry=$fixture_entry
                name=${entry##*/}
                dev=$fixture_devices/$name
                vendor= model= kind= sectors=
                read -r vendor < "$entry/device/vendor" || fixture_disk_error 'missing vendor'
                read -r model < "$entry/device/model" || fixture_disk_error 'missing model'
                read -r kind < "$entry/device/type" || fixture_disk_error 'missing device type'
                read -r sectors < "$entry/size" || fixture_disk_error 'missing sector count'
                test "$vendor" = QEMU || fixture_disk_error "unexpected vendor: $vendor"
                test "$model" = 'QEMU HARDDISK' || fixture_disk_error "unexpected model: $model"
                test "$kind" = 0 || fixture_disk_error "not a direct-access disk: type $kind"
                test "$sectors" = 2097152 ||
                    fixture_disk_error "not the fresh 1 GiB disk: $sectors sectors"
                if test -e "$entry/device/serial"; then
                    actual_serial=
                    read -r actual_serial < "$entry/device/serial" ||
                        fixture_disk_error 'unreadable serial'
                    test "$actual_serial" = "$fixture_serial" ||
                        fixture_disk_error 'serial does not match the fixture'
                fi
                test -b "$dev" && break
            fi
            fixture_try=$((fixture_try + 1))
            test "$fixture_try" -lt "$fixture_attempts" ||
                fixture_disk_error 'no unique block device at channel 0, target 0, LUN 30'
            sleep 1
        done
    ''')


def disk_reassignment_gap_cases(lab, root, *, qemu_seed, lxc_seed, node_name="pve",
                                qemu_storage="disks", lxc_storage="tank", first_id=970,
                                remote_seeds=None):
    """Exercise new fixture disks, including actual marker reads by the restricted account.

    remote_seeds optionally maps qemu/lxc to {seed, node, storage}; those are read-only seed
    fixtures on another node. Without them the cross-node rejection remains explicitly pending.
    QEMU seeds must boot Linux with a working guest agent, /bin/sh, mkfs.ext4 and sha256sum.
    LXC seeds must already be stopped; cloning a running CT needs an existing snapshot.
    LXC storage must support snapshots and rename. Use the storage wrapper below for an
    independent run; do not rely on another lab segment temporarily creating `tank`.
    """
    for name in (node_name, qemu_storage, lxc_storage):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
            raise ValueError("invalid lab node/storage name")
    qemu_seed, lxc_seed, first_id = map(int, (qemu_seed, lxc_seed, first_id))
    ids = list(range(first_id, first_id + 6))
    if first_id < 100 or set(ids) & {qemu_seed, lxc_seed, 101}:
        raise ValueError("fixture IDs overlap a seed or the existing guest 101")
    nonce = secrets.token_hex(6)
    label = "reassignment-fixture-" + nonce
    username, password = "reassign" + nonce + "@pve", secrets.token_urlsafe(24)
    roles = {key: "Reassign" + nonce + key for key in ("Source", "Helper", "Space")}
    created, made_roles, made_user, acl_paths, evidence = [], [], False, [], []
    original_seeds = {}

    def call(client, method, path, /, **params):
        status, data = client(method, path, **params)
        if status != 200:
            raise AssertionError((method, path, status, data))
        return data

    def task(client, method, path, /, **params):
        upid = call(client, method, path, **params)
        if not isinstance(upid, str) or not upid.startswith("UPID:"):
            raise AssertionError(("unexpected task identifier", method, path, upid))
        task_node = upid.split(":")[1]
        status_path = (f"/nodes/{urllib.parse.quote(task_node, safe='')}/tasks/"
                       f"{urllib.parse.quote(upid, safe='')}/status")
        end = time.monotonic() + 900
        while time.monotonic() < end:
            status = call(client, "GET", status_path)
            if status.get("status") == "stopped":
                if status.get("exitstatus") != "OK":
                    raise AssertionError((method, path, status))
                return
            time.sleep(2)
        raise AssertionError(("task timeout", method, path))

    def config(kind, number, at=node_name):
        return call(root, "GET", f"/nodes/{at}/{kind}/{number}/config")

    def rows():
        return call(root, "GET", "/cluster/resources", type="vm")

    def record(name, **detail):
        evidence.append({"case": name, **detail})

    def check(name, test, **detail):
        record(name, passed=bool(test), **detail)
        if not test:
            raise AssertionError((name, detail))

    def assert_unused(number):
        if any(int(g.get("vmid", -1)) == number for g in rows()):
            raise AssertionError(f"reserved fixture ID {number} is occupied")
        if str(call(root, "GET", "/cluster/nextid", vmid=number)) != str(number):
            raise AssertionError(f"fixture ID {number} cannot be allocated")

    def clone(kind, seed, number, storage, at=node_name):
        assert_unused(number)  # repeat immediately before allocation
        before = config(kind, seed, at)
        original_seeds[(kind, seed, at)] = before
        name = label + "-" + str(number)
        params = {"newid": number, "full": 1, "storage": storage}
        params["name" if kind == "qemu" else "hostname"] = name
        if kind == "qemu":
            params["format"] = "qcow2"
        # Record the owned name before waiting, so partially-created fixtures are checked too.
        created.append((kind, number, at, name))
        task(root, "POST", f"/nodes/{at}/{kind}/{seed}/clone", **params)
        own = config(kind, number, at)
        if own.get("name", own.get("hostname")) != name:
            raise AssertionError("new clone has an unexpected owner label")
        call(root, "PUT", f"/nodes/{at}/{kind}/{number}/config", description=label)
        return f"/nodes/{at}/{kind}/{number}"

    def set_role(which, privileges):
        call(root, "PUT", "/access/roles/" + roles[which], privs=" ".join(privileges))

    def grant(path, which):
        call(root, "PUT", "/access/acl", path=path, users=username, roles=roles[which], propagate=0)
        acl_paths.append((path, roles[which]))

    def qga(client, base, script, seconds=120):
        # API encodes stdin itself and decodes exec-status stdout. A one-element command
        # list is represented by the string /bin/sh in the independent lab Client.
        data = call(client, "POST", base + "/agent/exec", command="/bin/sh", input_data=script)
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            status = call(client, "GET", base + "/agent/exec-status", pid=data["pid"])
            if status.get("exited"):
                if status.get("exitcode") != 0 or status.get("out-truncated"):
                    raise AssertionError(("guest command failed", status))
                return status.get("out-data", "")
            time.sleep(1)
        raise AssertionError("guest command timed out")

    def agent_ready(base):
        end = time.monotonic() + 900
        while time.monotonic() < end:
            if root("POST", base + "/agent/ping")[0] == 200:
                return
            time.sleep(2)
        raise AssertionError("new fixture's guest agent is not ready")

    # Preflight is read-only. Never delete/reuse a pre-existing user, role, ACL or VMID.
    for number in ids:
        assert_unused(number)
    seed_status = call(root, "GET", f"/nodes/{node_name}/lxc/{lxc_seed}/status/current")
    if seed_status.get("status") != "stopped":
        raise AssertionError(
            "read-only LXC seed must be stopped; use the storage wrapper's new seed")
    remote_lxc = (remote_seeds or {}).get("lxc")
    if remote_lxc:
        at, number = remote_lxc["node"], int(remote_lxc["seed"])
        if call(root, "GET", f"/nodes/{at}/lxc/{number}/status/current").get("status") != "stopped":
            raise AssertionError("remote read-only LXC seed must be stopped")
    existing_users = call(root, "GET", "/access/users")
    existing_roles = call(root, "GET", "/access/roles")
    if any(x.get("userid") == username for x in existing_users):
        raise AssertionError("generated account already exists")
    if any(x.get("roleid") in roles.values() for x in existing_roles):
        raise AssertionError("generated role already exists")
    acl = call(root, "GET", "/access/acl")
    if any(x.get("ugid") == username or x.get("roleid") in roles.values() for x in acl):
        raise AssertionError("generated fixture ACL identity is already referenced")
    error = None
    try:
        for which in roles:
            call(root, "POST", "/access/roles", roleid=roles[which], privs="VM.Audit")
            made_roles.append(roles[which])
        call(root, "POST", "/access/users", userid=username, password=password, comment=label)
        made_user = True
        actor = lab.Client(username, password)
        for index, kind, seed, storage in ((0, "qemu", qemu_seed, qemu_storage),
                                            (2, "lxc", lxc_seed, lxc_storage)):
            source, target = first_id + index, first_id + index + 1
            source_base = clone(kind, seed, source, storage)
            target_base = clone(kind, seed, target, storage)
            source_slot, target_slot = (("scsi30", "scsi30") if kind == "qemu"
                                        else ("mp255", "mp255"))
            check(kind + " fixture slots unused", source_slot not in config(kind, source)
                  and target_slot not in config(kind, target)
                  and "unused255" not in config(kind, target))
            marker = secrets.token_hex(32)
            digest = hashlib.sha256(marker.encode()).hexdigest()
            serial = "data" + nonce
            if kind == "qemu":
                call(root, "PUT", source_base + "/config", agent=1, scsihw="virtio-scsi-pci",
                     **{source_slot: f"{storage}:1,format=qcow2,serial={serial}"})
                call(root, "PUT", target_base + "/config", agent=1, hotplug="disk",
                     scsihw="virtio-scsi-pci")
                task(root, "POST", source_base + "/status/start")
                agent_ready(source_base)
                # Only this clone's newly allocated scsi30 disk may be formatted.
                setup = (guest_tools_preflight("blkid", "mkfs.ext4", "mount", "umount",
                                               "mkdir", "sync") + guest_fixture_disk(serial) +
                         "test -z \"$(blkid -s TYPE -o value \"$dev\" || true)\"\n" +
                         "mkfs.ext4 -q \"$dev\"\nmkdir -p /reassign-data\n" +
                         "mount \"$dev\" /reassign-data\n" +
                         f"printf %s {shlex.quote(marker)} > /reassign-data/marker\n" +
                         "sync\numount /reassign-data\n")
                qga(root, source_base, setup)
                task(root, "POST", source_base + "/status/stop")
                task(root, "POST", target_base + "/status/start")
                agent_ready(target_base)
                qga(root, target_base, guest_tools_preflight("sha256sum", "mount", "umount"))
                helper_privileges = ["VM.Audit", "VM.Config.Disk",
                                     "VM.GuestAgent.Unrestricted" if lab.NINE else "VM.Monitor"]
            else:
                call(root, "PUT", source_base + "/config",
                     **{source_slot: f"{storage}:1,mp=/reassign-data"})
                call(root, "PUT", target_base + "/config", cmode="shell")
                task(root, "POST", source_base + "/status/start")
                write = f"printf %s {shlex.quote(marker)} > /reassign-data/marker; sync"
                lab.node(f"pct exec {source} -- /bin/sh -c {shlex.quote(write)}")
                task(root, "POST", source_base + "/status/stop")
                task(root, "POST", target_base + "/status/start")
                helper_privileges = ["VM.Audit", "VM.Config.Disk", "VM.Console"]
            set_role("Source", ["VM.Audit", "VM.Config.Disk"])
            set_role("Helper", helper_privileges)
            set_role("Space", ["Datastore.AllocateSpace"])
            grant(f"/vms/{source}", "Source")
            grant(f"/vms/{target}", "Helper")
            grant(f"/storage/{storage}", "Space")
            lab.settle()
            before = config(kind, source)
            original_volume = before[source_slot].split(",", 1)[0]
            endpoint = source_base + ("/move_disk" if kind == "qemu" else "/move_volume")
            move = {"target_vmid": target, "disk" if kind == "qemu" else "volume": source_slot,
                    "target_disk" if kind == "qemu" else "target_volume":
                        target_slot if kind == "qemu" else "unused255"}
            storage_rights = call(actor, "GET", "/access/permissions", path=f"/storage/{storage}")
            granted = set(storage_rights.get(f"/storage/{storage}", {}))
            check(kind + " exact storage rights", "Datastore.AllocateSpace" in granted
                  and not granted & {"Datastore.Audit", "Datastore.Allocate"},
                  rights=sorted(granted))
            for number in (source, target):
                effective = call(actor, "GET", "/access/permissions", path=f"/vms/{number}")
                check(kind + " no clone privilege",
                      "VM.Clone" not in effective.get(f"/vms/{number}", {}))
            report = lab.look(username, password)
            reported = [w for g in report["guests"] if g["id"] == source for w in g["ways"]
                        if "reassign its disk" in w["how"]]
            check(kind + " scanner file-access claim",
                  bool(reported) and all(w.get("reads") for w in reported))
            for which, weakened, restore in (
                ("Source", ["VM.Audit"], ["VM.Audit", "VM.Config.Disk"]),
                ("Helper", [p for p in helper_privileges if p != "VM.Config.Disk"],
                 helper_privileges),
                ("Space", [], ["Datastore.AllocateSpace"]),
            ):
                set_role(which, weakened)
                denied_status, denied = actor("POST", endpoint, **move)
                check(kind + " missing " + which + " permission refused", denied_status == 403,
                      status=denied_status, response=denied)
                check(kind + " denied move kept source",
                      config(kind, source).get(source_slot) == before[source_slot])
                set_role(which, restore)
            snapshot = "reassign" + nonce
            task(root, "POST", source_base + "/snapshot", snapname=snapshot)
            denied = actor.task("POST", endpoint, **move)
            check(kind + " snapshot reference blocks move",
                  denied != "OK" and "snapshot" in denied.lower(), response=denied)
            check(kind + " snapshot refusal kept source",
                  config(kind, source).get(source_slot) == before[source_slot])
            task(root, "DELETE", source_base + "/snapshot/" + snapshot)
            if (remote_seeds or {}).get(kind):
                remote = remote_seeds[kind]
                remote_id = first_id + (4 if kind == "qemu" else 5)
                if remote["node"] == node_name:
                    raise AssertionError("cross-node negative needs another node")
                clone(kind, int(remote["seed"]), remote_id, remote["storage"], remote["node"])
                grant(f"/vms/{remote_id}", "Source")
                denied = actor.task("POST", endpoint, **{**move, "target_vmid": remote_id})
                check(kind + " different-node refusal",
                      denied != "OK" and "same node" in denied.lower(), response=denied)
                check(kind + " node refusal kept source",
                      config(kind, source).get(source_slot) == before[source_slot])
            else:
                record(kind + " different-node refusal", passed=None,
                       pending="requires a second-node fixture seed")
            inventory = {int(g["vmid"]): g for g in rows()}
            check(kind + " same node before positive",
                  inventory[source]["node"] == inventory[target]["node"] == node_name)
            task(actor, "POST", endpoint, **move)
            after_source, after_target = config(kind, source), config(kind, target)
            target_key = target_slot if kind == "qemu" else "unused255"
            moved_volume = after_target[target_key].split(",", 1)[0]
            check(kind + " source slot removed", source_slot not in after_source)
            check(kind + " volume renamed for target", moved_volume != original_volume
                  and re.search(rf"(?:^|[/:-])(?:vm-|subvol-)?{target}(?:/|-)", moved_volume)
                  is not None,
                  old=original_volume, new=moved_volume)
            if kind == "qemu":
                # Resolve again in the target guest: host and disk names may differ there.
                read = (guest_tools_preflight("sha256sum", "mount", "umount", "mkdir") +
                        guest_fixture_disk(serial) +
                        "mkdir -p /reassign-read\n" +
                        "mount -o ro \"$dev\" /reassign-read\n" +
                        "sha256sum /reassign-read/marker\numount /reassign-read\n")
                observed = qga(actor, target_base, read)
            else:
                call(actor, "PUT", target_base + "/config",
                     **{target_slot: moved_volume + ",mp=/reassign-read,ro=1"})
                observed = actor.shell(target_base, [("sha256sum /reassign-read/marker\n", 5)])
            # The expected digest is never sent to the helper, avoiding terminal-echo false passes.
            check(kind + " restricted account really read marker",
                  bool(re.search(r"\b" + digest + r"\b", observed)),
                  expected_sha256=digest, observed=observed)
            record(kind + " storage rename and guest read", passed=True, storage=storage,
                   source=source, target=target, new_volume=moved_volume)
    except BaseException as caught:
        error = caught
        record("execution", passed=False, error=str(caught))
    finally:
        cleanup_errors = []
        for kind, number, at, expected_name in reversed(created):
            try:
                inventory = {int(g["vmid"]): g for g in rows()}
                if number not in inventory:
                    continue
                current = config(kind, number, at)
                if current.get("name", current.get("hostname")) != expected_name:
                    raise AssertionError(f"cleanup ownership mismatch for {number}; left untouched")
                if not fixture_description_matches(current.get("description", label), label):
                    raise AssertionError(
                        f"cleanup description mismatch for {number}; left untouched")
                base = f"/nodes/{at}/{kind}/{number}"
                if inventory[number].get("status") == "running":
                    task(root, "POST", base + "/status/stop")
                task(root, "DELETE", base, purge=1)
            except Exception as caught:
                cleanup_errors.append(str(caught))
        for path, role in reversed(acl_paths):
            try:
                call(root, "PUT", "/access/acl", path=path, users=username, roles=role, delete=1)
            except Exception as caught:
                cleanup_errors.append(str(caught))
        if made_user:
            try:
                saved = call(root, "GET", "/access/users/" + username)
                if saved.get("comment") != label:
                    raise AssertionError("cleanup account ownership mismatch")
                call(root, "DELETE", "/access/users/" + username)
            except Exception as caught:
                cleanup_errors.append(str(caught))
        for role in reversed(made_roles):
            try:
                # Roles were freshly created only after an absence check. Never delete a role
                # if another actor has acquired a reference to it during the run.
                remaining = call(root, "GET", "/access/acl")
                if any(x.get("roleid") == role for x in remaining):
                    raise AssertionError("role acquired another ACL reference; left untouched")
                call(root, "DELETE", "/access/roles/" + role)
            except Exception as caught:
                cleanup_errors.append(str(caught))
        for (kind, seed, at), before in original_seeds.items():
            try:
                after = config(kind, seed, at)
                # Transient digests can change independently; persistent options must not.
                stable = lambda c: {k: v for k, v in c.items() if k != "digest"}
                if stable(after) != stable(before):
                    raise AssertionError(f"seed {seed} changed during lab run")
            except Exception as caught:
                cleanup_errors.append(str(caught))
        record("cleanup", passed=not cleanup_errors, errors=cleanup_errors)
        print(json.dumps({"case_group": "disk-reassignment", "fixture": label,
                          "live_execution_requested": True, "evidence": evidence}, indent=2))
        if cleanup_errors and error is None:
            error = AssertionError(cleanup_errors)
    if error is not None:
        raise error
    return evidence


def disk_reassignment_with_storage(lab, root, *, qemu_seed, lxc_seed=None,
                                   lxc_template=None,
                                   node_name="pve", qemu_storage="disks",
                                   first_id=970, remote_seeds=None):
    """Create a private file-backed ZFS fixture, run the cases, and remove only that fixture.

    This is a draft callable for the disposable lab node, not a production-node bootstrap.
    lab.node addresses the primary node only; multi-node seeds must supply their own storage.
    An unavailable ZFS module or failed bootstrap is a failed prerequisite, never a pass.
    """
    if node_name != "pve":
        raise ValueError("lab.node only addresses the primary lab node pve")
    nonce = secrets.token_hex(8)
    storage = "reassign" + nonce
    directory = "/var/tmp/" + storage
    backing = directory + "/pool.img"
    mountpoint = directory + "/mount"
    made_directory = made_mountpoint = made_pool = made_storage = made_seed = False
    pool_attempted = False
    seed_id, seed_label = int(first_id) + 6, "reassignment-seed-" + nonce
    result, error, cleanup = None, None, []

    def api(method, path, /, **params):
        code, data = root(method, path, **params)
        if code != 200:
            raise AssertionError((method, path, code, data))
        return data

    if any(row.get("storage") == storage for row in api("GET", "/storage")):
        raise AssertionError("generated storage ID is occupied")
    if lxc_seed is None:
        if seed_id == 101 or seed_id == int(qemu_seed):
            raise AssertionError("new LXC seed ID overlaps an existing seed")
        if any(int(row.get("vmid", -1)) == seed_id
               for row in api("GET", "/cluster/resources", type="vm")):
            raise AssertionError("new LXC seed ID is occupied")
        if str(api("GET", "/cluster/nextid", vmid=seed_id)) != str(seed_id):
            raise AssertionError("new LXC seed ID cannot be allocated")
        if lxc_template is None:
            templates = api("GET", f"/nodes/{node_name}/storage/local/content", content="vztmpl")
            usable = sorted(row["volid"] for row in templates
                            if re.search(r"amd64|x86_64", row.get("volid", "")))
            if not usable:
                raise AssertionError("no cached x86-64 container template; supply lxc_template")
            lxc_template = usable[0]
    # mkdir is exclusive, and zpool create uses no force option. Existing paths and pools
    # therefore cause a failure rather than being reused, overwritten or destroyed.
    try:
        lab.node("mkdir -m 700 " + shlex.quote(directory))
        made_directory = True
        lab.node("mkdir -m 700 " + shlex.quote(mountpoint))
        made_mountpoint = True
        lab.node("truncate -s 12G " + shlex.quote(backing))
        lab.node("modprobe zfs")
        # PVE creates CT subvolumes without an explicit mountpoint. They inherit this
        # property, so 'none' would make activate_volume's later zfs mount fail.
        pool_attempted = True
        lab.node("zpool create -m " + shlex.quote(mountpoint)
                 + " -o cachefile=none -O canmount=on " + shlex.quote(storage)
                 + " " + shlex.quote(backing))
        made_pool = True
        actual_mountpoint = lab.node(
            "zfs get -H -o value mountpoint " + shlex.quote(storage)).strip()
        mounted = lab.node("zfs get -H -o value mounted " + shlex.quote(storage)).strip()
        if actual_mountpoint != mountpoint or mounted != "yes":
            raise AssertionError("new ZFS fixture is not mounted at its private mountpoint")
        # The PVE option describes paths; it does not set the ZFS property itself.
        api("POST", "/storage", storage=storage, type="zfspool", pool=storage,
            mountpoint=mountpoint, content="images,rootdir", sparse=1, nodes=node_name)
        made_storage = True
        config = api("GET", "/storage/" + storage)
        if (config.get("type") != "zfspool" or config.get("pool") != storage
                or config.get("mountpoint") != mountpoint):
            raise AssertionError("new ZFS storage has unexpected configuration")
        status = api("GET", f"/nodes/{node_name}/storage/{storage}/status")
        if not status.get("active"):
            raise AssertionError("new ZFS fixture storage is not active")
        if lxc_seed is None:
            # The new stopped seed avoids changing any existing CT or depending on a prior
            # segment's stop/snapshot. Use an already cached template; never download one here.
            if any(int(row.get("vmid", -1)) == seed_id
                   for row in api("GET", "/cluster/resources", type="vm")):
                raise AssertionError("new LXC seed ID was occupied during bootstrap")
            made_seed = True  # include partial task creation in ownership-checked cleanup
            done = root.task("POST", f"/nodes/{node_name}/lxc", vmid=seed_id,
                             hostname=seed_label, description=seed_label,
                             ostemplate=lxc_template, rootfs=f"{storage}:1", memory=256,
                             swap=0, cores=1, unprivileged=1, start=0)
            if done != "OK":
                raise AssertionError(("new stopped LXC seed", done))
            lxc_seed = seed_id
        result = disk_reassignment_gap_cases(
            lab, root, qemu_seed=qemu_seed, lxc_seed=lxc_seed, node_name=node_name,
            qemu_storage=qemu_storage, lxc_storage=storage, first_id=first_id,
            remote_seeds=remote_seeds)
    except BaseException as caught:
        error = caught
    finally:
        safe = not (pool_attempted and not made_pool)
        if not safe:
            # zpool create can fail after creating/importing the pool. Without a completed
            # create, never remove a backing file that might still be in use.
            cleanup.append(
                "pool creation did not finish; private backing file retained for inspection")
        if made_seed:
            try:
                rows = api("GET", "/cluster/resources", type="vm")
                if any(int(row.get("vmid", -1)) == seed_id for row in rows):
                    seed_base = f"/nodes/{node_name}/lxc/{seed_id}"
                    cfg = api("GET", seed_base + "/config")
                    if (cfg.get("hostname") != seed_label
                            or not fixture_description_matches(cfg.get("description"), seed_label)):
                        raise AssertionError("new LXC seed ownership changed; left untouched")
                    volume = cfg.get("rootfs", "").split(",", 1)[0]
                    if not re.fullmatch(re.escape(storage) + rf":subvol-{seed_id}-disk-\d+",
                                        volume):
                        raise AssertionError(
                            "new LXC seed rootfs ownership changed; left untouched")
                    done = root.task("DELETE", seed_base, purge=1)
                    if done != "OK":
                        raise AssertionError(("new LXC seed cleanup", done))
            except Exception as caught:
                safe = False
                cleanup.append(str(caught))
        if made_storage and safe:
            try:
                config = api("GET", "/storage/" + storage)
                if (config.get("type") != "zfspool" or config.get("pool") != storage
                        or config.get("mountpoint") != mountpoint):
                    raise AssertionError("storage ownership changed; left untouched")
                actual = lab.node("zfs get -H -o value mountpoint " + shlex.quote(storage)).strip()
                if actual != mountpoint:
                    raise AssertionError(
                        "ZFS mountpoint changed; pool and backing file left untouched")
                volumes = api("GET", f"/nodes/{node_name}/storage/{storage}/content")
                if volumes:
                    raise AssertionError("fixture volumes remain; storage left for inspection")
                api("DELETE", "/storage/" + storage)
            except Exception as caught:
                safe = False
                cleanup.append(str(caught))
        if made_pool and safe:
            try:
                # The only vdev must still be our exclusively created backing file.
                listing = lab.node("zpool status -LP " + shlex.quote(storage))
                files = re.findall(r"^\s+(/\S+)\s+ONLINE\b", listing, re.M)
                if files != [backing]:
                    raise AssertionError("pool topology changed; left untouched")
                actual = lab.node("zfs get -H -o value mountpoint " + shlex.quote(storage)).strip()
                if actual != mountpoint:
                    raise AssertionError("pool mountpoint changed; left untouched")
                lab.node("zpool destroy " + shlex.quote(storage))
            except Exception as caught:
                safe = False
                cleanup.append(str(caught))
        if made_directory and safe:
            try:
                if made_mountpoint:
                    # Some ZFS versions remove the empty mount directory on destroy. If
                    # present, remove only an empty directory, never a recursive tree.
                    remove_empty = ("import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
                                    "p.rmdir() if p.exists() else None")
                    lab.node("python3 -c " + shlex.quote(remove_empty)
                             + " " + shlex.quote(mountpoint))
                lab.node("rm -f -- " + shlex.quote(backing))
                lab.node("rmdir -- " + shlex.quote(directory))
            except Exception as caught:
                cleanup.append(str(caught))
        print(json.dumps({"case_group": "disk-reassignment-storage", "storage": storage,
                          "mountpoint": mountpoint,
                          "bootstrap_succeeded": made_storage,
                          "cleanup_passed": not cleanup, "errors": cleanup}, indent=2))
    if cleanup:
        raise AssertionError({"execution": str(error) if error else None, "cleanup": cleanup})
    if error is not None:
        raise error
    return result
