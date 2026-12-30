"""Owned fixtures for restore stages, ordinary cloud metadata and attached boot disks."""

import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid


class Fixture:
    def __init__(self, env, numbers):
        self.e, self.numbers = env, set(numbers)
        self.root = env["Client"](*env["ROOT"])
        self.tag = "nx" + uuid.uuid4().hex[:10]
        self.guests, self.roles, self.users, self.pools = {}, {}, [], []
        self.grants, self.archives, self.images = [], [], []
        self.groups, self.group_grants = [], []
        self.realms = []
        status, acl = self.root("GET", "/access/acl")
        assert status == 200 and not any(a["path"] in {f"/vms/{n}" for n in numbers}
                                         for a in acl), "reserved VMID has an ACL"
        for number in numbers:
            status, value = self.root("GET", "/cluster/nextid", vmid=number)
            assert status == 200 and int(value) == number, (number, status, value)
            for store in ("disks", "nightly"):
                status, files = self.root("GET", f"/nodes/pve/storage/{store}/content", vmid=number)
                assert status == 200 and not files, (number, store, status, files)

    def expect(self, name, actual, wanted):
        self.e["same"](name, actual, wanted)
        assert actual == wanted, (name, actual, wanted)

    def role(self, key, rights):
        name = self.roles.get(key, "Nx" + self.tag[2:] + key)
        method, args = ("PUT", {}) if key in self.roles else ("POST", {"roleid": name})
        path = f"/access/roles/{name}" if key in self.roles else "/access/roles"
        status, value = self.root(method, path, privs=" ".join(sorted(rights)), **args)
        assert status == 200, (status, value)
        self.roles[key] = name
        return name

    def user(self, key, assignments):
        name, secret = self.tag + key + "@pve", "lab-" + uuid.uuid4().hex
        status, value = self.root("POST", "/access/users", userid=name, password=secret)
        assert status == 200, (status, value)
        self.users.append(name)
        for path, role in assignments:
            status, value = self.root("PUT", "/access/acl", path=path, users=name,
                                      roles=role, propagate=1)
            assert status == 200, (path, status, value)
            self.grants.append((path, name, role))
        return (name, secret), self.e["Client"](name, secret)

    def pool(self, prefix, number=None):
        name = prefix + "-" + self.tag
        status, value = self.root("POST", "/pools", poolid=name)
        assert status == 200, (status, value)
        self.pools.append(name)
        if number is not None:
            status, value = self.root("PUT", f"/pools/{name}", vms=number)
            assert status == 200, (status, value)
        return name

    def group(self, suffix):
        name = self.tag + suffix
        status, value = self.root("POST", "/access/groups", groupid=name, comment=self.tag)
        assert status == 200, (status, value)
        self.groups.append(name)
        return name

    def base(self, kind, number):
        assert number in self.numbers
        return f"/nodes/pve/{kind}/{number}"

    def config(self, kind, number):
        status, config = self.root("GET", self.base(kind, number) + "/config")
        assert status == 200, (number, status, config)
        return config

    def task(self, client, method, path, **params):
        result = client.task(method, path, **params)
        assert result == "OK", (path, result)

    def make(self, kind, number):
        name = self.tag + "-" + str(number)
        if kind == "qemu":
            result = self.root.task("POST", "/nodes/pve/qemu/102/clone", newid=number,
                                    full=1, storage="disks", name=name, description=self.tag)
        else:
            status, templates = self.root("GET", "/nodes/pve/storage/local/content",
                                           content="vztmpl")
            assert status == 200 and templates, (status, templates)
            result = self.root.task("POST", "/nodes/pve/lxc", vmid=number,
                                    ostemplate=templates[0]["volid"], rootfs="disks:1",
                                    unprivileged=1, cmode="shell", hostname=name,
                                    description=self.tag)
        # A failed create may have left a partial guest. Claim it only by its random name.
        status, current = self.root("GET", self.base(kind, number) + "/config")
        if status == 200 and current.get("name", current.get("hostname")) == name:
            self.guests[kind, number] = name
        assert result == "OK", (kind, number, result)
        assert (kind, number) in self.guests, "new fixture lost its ownership label"
        config = self.config(kind, number)
        if kind == "qemu":
            deleted = [k for k in config if re.fullmatch(r"net\d+", k)]
            deleted += [k for k, v in config.items() if re.fullmatch(r"(?:ide|sata|scsi)\d+", k)
                        and self.e["quenvelt"].is_cloud_init(v)]
            deleted += [k for k in config if k in {"ciuser", "cipassword", "sshkeys", "cicustom"}
                        or re.fullmatch(r"ipconfig\d+", k)]
            if deleted:
                status, value = self.root("PUT", self.base(kind, number) + "/config",
                                          delete=",".join(deleted))
                assert status == 200, (status, value)
            status, value = self.root("PUT", self.base(kind, number) + "/config",
                                      boot="order=scsi0", agent=1)
            assert status == 200, (status, value)
        return self.base(kind, number)

    def stop(self, kind, number):
        base = self.base(kind, number)
        status, state = self.root("GET", base + "/status/current")
        assert status == 200, (status, state)
        if state["status"] != "stopped":
            self.task(self.root, "POST", base + "/status/stop")

    def fill_cd_slots(self, number):
        config = self.config("qemu", number)
        assert config.get("name") == self.guests["qemu", number], "fixture name changed"
        assert config.get("description", "").strip() == self.tag, "fixture nonce changed"
        params = [part for bus, count in (("ide", 4), ("sata", 6), ("scsi", 31))
                  for n in range(count) if f"{bus}{n}" not in config
                  for part in ("--" + bus + str(n), "disks:0.001")]
        self.e["node"](shlex.join(["qm", "set", str(number), *params]))
        config = self.config("qemu", number)
        self.expect("N07: all CD slots hold hard disks",
                    self.e["quenvelt"].has_cd_slot(config), False)
        self.expect("N07: protect the full fixture",
                    self.root("PUT", self.base("qemu", number) + "/config", protection=1)[0], 200)
        return config

    def reserve_image(self, name):
        assert name.startswith(self.tag) and re.fullmatch(r"[a-z0-9-]+\.iso", name)
        status, files = self.root("GET", "/nodes/pve/storage/local/content", content="iso")
        assert status == 200 and not any(v["volid"] == "local:iso/" + name for v in files)
        self.images.append(name)
        return name

    def exec(self, client, number, command, seconds=180):
        base = self.base("qemu", number) + "/agent"
        end, error = time.monotonic() + seconds, None
        while time.monotonic() < end:
            status, value = self.exec_request(client, base, command)
            if status == 200:
                break
            assert status not in (400, 401, 403, 404), ("agent request rejected", status, value)
            error = (status, value)
            time.sleep(3)
        else:
            raise AssertionError(("agent never accepted command", error))
        while time.monotonic() < end:
            status, result = client("GET", base + "/exec-status", pid=value["pid"])
            assert status == 200, (status, result)
            if result.get("exited"):
                print(f"    guest {number} agent result: {json.dumps(result)}", flush=True)
                assert result.get("exitcode") == 0, result
                return result.get("out-data", "")
            time.sleep(2)
        raise AssertionError("guest command timed out")

    def exec_request(self, client, base, command):
        # PVE 8 and 9 take an array, not a shell command in one string.
        body = json.dumps({"command": shlex.split(command)}).encode()
        url = f"https://{self.e['HOST']}:{self.e['PORT']}/api2/json{base}/exec"
        headers = {**client.head, "Content-Type": "application/json"}
        request = urllib.request.Request(url, body, headers, method="POST")
        try:
            with urllib.request.urlopen(request, context=self.e["TLS"], timeout=120) as response:
                return response.status, json.loads(response.read())["data"]
        except urllib.error.HTTPError as error:
            with error:
                return error.code, error.read().decode("utf-8", "replace")[:300]

    def marker(self, kind, number, label):
        path, value = "/root/" + self.tag + "-" + label, label + "-" + uuid.uuid4().hex
        self.task(self.root, "POST", self.base(kind, number) + "/status/start")
        command = "printf '%s\\n' " + shlex.quote(value) + " > " + shlex.quote(path) + "; sync"
        if kind == "qemu":
            assert self.e["agent_up"](number, 300), "fixture agent did not start"
            # The observer writes the marker before granting the actor its permissions.
            self.e["node"](shlex.join(["qm", "guest", "exec", str(number), "--", "sh", "-c",
                                       command]))
        else:
            self.e["node"](shlex.join(["pct", "exec", str(number), "--", "sh", "-c", command]))
        self.stop(kind, number)
        return path, value

    def finish(self):
        errors = []
        for (kind, number), name in reversed(list(self.guests.items())):
            try:
                config = self.config(kind, number)
                assert config.get("name", config.get("hostname")) == name, "ownership changed"
                assert config.get("description", "").strip() == self.tag, "owner nonce changed"
                self.stop(kind, number)
                if config.get("protection") in (1, "1"):
                    status, value = self.root("PUT", self.base(kind, number) + "/config",
                                              protection=0)
                    assert status == 200, ("clear owned protection", number, status, value)
                self.task(self.root, "DELETE", self.base(kind, number), purge=1)
                for store in ("disks",):
                    status, files = self.root("GET", f"/nodes/pve/storage/{store}/content",
                                               vmid=number)
                    assert status == 200 and not files, (number, store, status, files)
                status, available = self.root("GET", "/cluster/nextid", vmid=number)
                assert status == 200 and int(available) == number, (number, status, available)
            except Exception as error:
                errors.append(f"{kind}/{number}: {error}")
        if not errors:
            for archive in self.archives:
                try:
                    self.e["node"](shlex.join(["pvesm", "free", archive]))
                except Exception as error:
                    errors.append(str(error))
            for image in self.images:
                try:
                    assert re.fullmatch(self.tag + r"[-a-z0-9]*\.iso", image)
                    self.e["node"](shlex.join(["rm", "-f", "--",
                                               "/var/lib/vz/template/iso/" + image]))
                except Exception as error:
                    errors.append(str(error))
        for path, user, role in reversed(self.grants):
            status, value = self.root("PUT", "/access/acl", path=path, users=user,
                                      roles=role, delete=1, propagate=1)
            if status != 200:
                errors.append((path, status, value))
        for path, group, role in reversed(self.group_grants):
            status, value = self.root("PUT", "/access/acl", path=path, groups=group,
                                      roles=role, delete=1, propagate=1)
            if status != 200:
                errors.append((path, status, value))
        for path in [*("/pools/" + p for p in self.pools),
                     *("/access/users/" + u for u in self.users),
                     *("/access/groups/" + g for g in self.groups),
                     *("/access/domains/" + r for r in self.realms),
                     *("/access/roles/" + r for r in self.roles.values())]:
            status, value = self.root("DELETE", path)
            if status != 200:
                if path.startswith("/access/domains/"):
                    code, listed = self.root("GET", "/access/domains")
                    if code == 200 and path.rsplit("/", 1)[1] not in {r["realm"] for r in listed}:
                        continue  # the tested actor can have removed its own realm already
                errors.append((path, status, value))
        if self.groups:
            status, values = self.root("GET", "/access/groups")
            if status != 200 or set(self.groups) & {v["groupid"] for v in values}:
                errors.append(("group cleanup", status, values))
        if self.realms:
            status, values = self.root("GET", "/access/domains")
            if status != 200 or set(self.realms) & {v["realm"] for v in values}:
                errors.append(("realm cleanup", status, values))
        for path, field, reserved in (("/access/users", "userid", set(self.users)),
                                      ("/access/roles", "roleid", set(self.roles.values())),
                                      ("/pools", "poolid", set(self.pools))):
            status, values = self.root("GET", path)
            if status != 200 or reserved & {v[field] for v in values}:
                errors.append(("cleanup inventory", path, status, values))
        for number in self.numbers:
            status, files = self.root("GET", "/nodes/pve/storage/nightly/content", vmid=number)
            if status != 200 or files:
                errors.append(("backup cleanup", number, status, files))
        self.expect(self.tag + ": complete owned cleanup", errors, [])


def restore_pool_start(env):
    """A start at restore time uses the old pool, not only the resulting pool."""
    for offset, (kind, missing) in enumerate((k, m) for k in ("qemu", "lxc")
                                            for m in (True, False)):
        number = 835800 + offset
        f = Fixture(env, {number})
        try:
            base = f.make(kind, number)
            marker, expected = f.marker(kind, number, "restore")
            old_pool, new_pool = f.pool("z", number), f.pool("a")
            old = f.role("Old", {"VM.Audit", "VM.Backup"} |
                         (set() if missing else {"VM.PowerMgmt"}))
            ability = ("VM.GuestAgent.Unrestricted" if env["NINE"] else "VM.Monitor") \
                if kind == "qemu" else "VM.Console"
            new = f.role("New", {"VM.Audit", "Pool.Audit", ability})
            reader = f.role("Read", {"Sys.Audit", "Pool.Audit"})
            store = f.role("Store", {"Datastore.Audit", "Datastore.AllocateSpace"})
            me, actor = f.user("restore", [("/pool/" + old_pool, old), ("/pool/" + new_pool, new),
                                          ("/access", reader), ("/pool", reader),
                                          ("/nodes/pve", reader), ("/storage/disks", store),
                                          ("/storage/nightly", store)])
            f.task(actor, "POST", "/nodes/pve/vzdump", vmid=number, storage="nightly", mode="stop")
            archive = env["newest_backup"](actor, number)
            f.archives.append(archive)
            env["settle"]()
            report = env["look"](*me)
            ways = [w for g in report["guests"] if g["id"] == number for w in g["ways"]]
            label = f"N01 {kind} missing-before-power={missing}"
            wanted = not (env["NINE"] and missing)
            restored = [w for w in ways if "restore" in w["how"] and new_pool in w["how"]]
            f.expect(label + ": reported", bool(restored), wanted)
            if env["NINE"] and wanted:
                f.expect(label + ": start is part of restore",
                         any("start=1" in w["how"] for w in restored), True)
            params = {"archive": archive} if kind == "qemu" else {
                "ostemplate": archive, "restore": 1}
            result = actor.task("POST", f"/nodes/pve/{kind}", vmid=number, force=1,
                                pool=new_pool, storage="disks", start=1, **params)
            if not wanted:
                f.expect(label + ": restore-start rejected", result.startswith("403 "), True)
                continue
            f.expect(label + ": restore-start accepted", result, "OK")
            status, state = f.root("GET", base + "/status/current")
            f.expect(label + ": running after restore",
                     (status, state.get("status")), (200, "running"))
            status, rights = actor("GET", "/access/permissions", path=f"/vms/{number}")
            assert status == 200, (status, rights)
            f.expect(label + ": resulting rights have no power",
                     "VM.PowerMgmt" in rights.get(f"/vms/{number}", {}), False)
            f.expect(label + ": separate start rejected",
                     actor("POST", base + "/status/start")[0], 403)
            f.expect(label + ": separate stop rejected",
                     actor("POST", base + "/status/stop")[0], 403)
            if kind == "qemu":
                output = f.exec(actor, number, "cat " + marker)
                f.expect(label + ": actor reads pre-existing marker", output.strip(), expected)
                f.expect(label + ": agent executes as root",
                         f.exec(actor, number, "id -u").strip(), "0")
            else:
                done = uuid.uuid4().hex
                commands = (f"printf 'N01_UID='; id -u; cat {marker}; "
                            f"printf '\\n%s%s\\n' 'N01_DONE_' '{done}'\n")
                shown = actor.shell(base, [("\n", 3), (commands, 90,
                                   rf"(?:^|[\r\n])N01_DONE_{done}\r*\n")], trace=label)
                f.expect(label + ": actor reads pre-existing marker",
                         bool(re.search(r"(?:^|[\r\n])" + expected + r"\r*\n", shown)), True)
                f.expect(label + ": console is root",
                         bool(re.search(r"(?:^|[\r\n])N01_UID=0\r*\n", shown)), True)
        finally:
            f.finish()


def restore_protection(env):
    """Clear protection with the actor's option privilege before either restore destination."""
    number = 835850
    f = Fixture(env, {number})
    try:
        base = f.make("qemu", number)
        marker, expected = f.marker("qemu", number, "protection-pool")
        old_pool, new_pool = f.pool("z", number), f.pool("a")
        rights = {"VM.Audit", "VM.Backup", "VM.PowerMgmt"}
        old = f.role("Old", rights)
        ability = "VM.GuestAgent.Unrestricted" if env["NINE"] else "VM.Monitor"
        new = f.role("New", {"VM.Audit", "Pool.Audit", ability})
        reader = f.role("Read", {"Sys.Audit", "Pool.Audit"})
        store = f.role("Store", {"Datastore.Audit", "Datastore.AllocateSpace"})
        me, actor = f.user("protected", [("/pool/" + old_pool, old),
                                         ("/pool/" + new_pool, new), ("/access", reader),
                                         ("/pool", reader), ("/nodes/pve", reader),
                                         ("/storage/disks", store), ("/storage/nightly", store)])
        f.expect("N06 pool: observer protects fixture",
                 f.root("PUT", base + "/config", protection=1)[0], 200)
        f.task(actor, "POST", "/nodes/pve/vzdump", vmid=number, storage="nightly", mode="stop")
        archive = env["newest_backup"](actor, number)
        f.archives.append(archive)
        original = f.config("qemu", number)["scsi0"]
        for missing in (True, False):
            f.role("Old", rights | (set() if missing else {"VM.Config.Options"}))
            env["settle"]()
            label = f"N06 pool missing-options={missing}"
            report = env["look"](*me)
            ways = [w for g in report["guests"] if g["id"] == number for w in g["ways"]
                    if "restore" in w["how"] and new_pool in w["how"]]
            f.expect(label + ": reported", bool(ways), not missing)
            if ways:
                f.expect(label + ": clearing protection is explicit",
                         ways[0]["how"].startswith("remove its protection, "), True)
                f.expect(label + ": option right is retained",
                         any("VM.Config.Options" in n for n in ways[0]["needs"]), True)
            f.expect(label + ": actor cannot open the original guest",
                     actor("POST", base + "/agent/exec", command="id")[0], 403)
            status, value = actor("PUT", base + "/config", protection=0)
            f.expect(label + ": clearing protection", status, 403 if missing else 200)
            result = actor.task("POST", "/nodes/pve/qemu", vmid=number, archive=archive,
                                force=1, pool=new_pool, storage="disks", start=1)
            if missing:
                f.expect(label + ": protected restore is refused",
                         result != "OK" and "protect" in result.lower(), True)
                f.expect(label + ": original disk preserved",
                         f.config("qemu", number)["scsi0"], original)
                continue
            f.expect(label + ": restore-start accepted", result, "OK")
            status, state = f.root("GET", base + "/status/current")
            f.expect(label + ": restored guest runs", (status, state.get("status")),
                     (200, "running"))
            status, permissions = actor("GET", "/access/permissions", path=f"/vms/{number}")
            assert status == 200, (status, permissions)
            f.expect(label + ": no option or power privilege after pool change",
                     bool({"VM.Config.Options", "VM.PowerMgmt"} &
                          set(permissions.get(f"/vms/{number}", {}))), False)
            f.expect(label + ": original marker is readable",
                     f.exec(actor, number, "cat " + marker).strip(), expected)
            f.expect(label + ": agent runs as root", f.exec(actor, number, "id -u").strip(), "0")
    finally:
        f.finish()

    source, target = 835851, 835852
    f = Fixture(env, {source, target})
    try:
        source_base, target_base = f.make("qemu", source), f.make("qemu", target)
        marker, expected = f.marker("qemu", source, "protection-target")
        source_role = f.role("Source", {"VM.Audit", "VM.Backup"})
        ability = "VM.GuestAgent.Unrestricted" if env["NINE"] else "VM.Monitor"
        rights = {"VM.Audit", "VM.Allocate", "VM.PowerMgmt", ability}
        target_role = f.role("Target", rights)
        reader = f.role("Read", {"Sys.Audit"})
        store = f.role("Store", {"Datastore.Audit", "Datastore.AllocateSpace"})
        me, actor = f.user("target", [(f"/vms/{source}", source_role),
                                      (f"/vms/{target}", target_role), ("/nodes/pve", reader),
                                      ("/storage/disks", store), ("/storage/nightly", store)])
        f.expect("N06 target: observer protects fixture",
                 f.root("PUT", target_base + "/config", protection=1)[0], 200)
        f.task(actor, "POST", "/nodes/pve/vzdump", vmid=source, storage="nightly", mode="stop")
        archive = env["newest_backup"](actor, source)
        f.archives.append(archive)
        original = f.config("qemu", target)["scsi0"]
        for missing in (True, False):
            f.role("Target", rights | (set() if missing else {"VM.Config.Options"}))
            env["settle"]()
            label = f"N06 target missing-options={missing}"
            report = env["look"](*me)
            ways = [w for g in report["guests"] if g["id"] == source for w in g["ways"]
                    if f"over guest {target}" in w["how"]]
            f.expect(label + ": reported", bool(ways), not missing)
            if ways:
                f.expect(label + ": names the protected destination",
                         "after removing its protection" in ways[0]["how"], True)
                f.expect(label + ": attributes options to destination",
                         any("VM.Config.Options" in n and f"guest {target}" in n
                             for n in ways[0]["needs"]), True)
            f.expect(label + ": actor cannot open source",
                     actor("POST", source_base + "/agent/exec", command="id")[0], 403)
            status, value = actor("PUT", target_base + "/config", protection=0)
            f.expect(label + ": clearing protection", status, 403 if missing else 200)
            params = {"allow-identity-mismatch": 1} if env["NINE"] else {}
            result = actor.task("POST", "/nodes/pve/qemu", vmid=target, archive=archive,
                                force=1, storage="disks", start=1, **params)
            if missing:
                f.expect(label + ": protected restore is refused",
                         result != "OK" and "protect" in result.lower(), True)
                f.expect(label + ": original destination disk preserved",
                         f.config("qemu", target)["scsi0"], original)
                continue
            f.expect(label + ": restore-start accepted", result, "OK")
            # A restore copies the known source name. Retain the nonce and verify this exact
            # owned-source transition before updating the cleanup name for the owned target.
            config = f.config("qemu", target)
            f.expect(label + ": restored ownership nonce", config.get("description", "").strip(),
                     f.tag)
            f.expect(label + ": restored source name", config.get("name"),
                     f.guests["qemu", source])
            f.guests["qemu", target] = config["name"]
            f.expect(label + ": source marker is readable on target",
                     f.exec(actor, target, "cat " + marker).strip(), expected)
            f.expect(label + ": target agent runs as root",
                     f.exec(actor, target, "id -u").strip(), "0")
    finally:
        f.finish()


def managed_cloud_slots(env):
    """A managed CI drive needs a CD slot or permission to replace a spare attached disk."""
    for full in (False, True):
        number = 835860 + int(full)
        f = Fixture(env, {number})
        try:
            base = f.make("qemu", number)
            marker, expected = f.marker("qemu", number, "managed-slots")
            if full:
                f.fill_cd_slots(number)
            else:
                f.expect("N07: a free CD slot exists",
                         env["quenvelt"].has_cd_slot(f.config("qemu", number)), True)
            rights = {"VM.Audit", "VM.Config.Cloudinit", "VM.Config.CDROM",
                      "VM.PowerMgmt", "VM.Console"}
            role = f.role("Cloud", rights)
            me, actor = f.user("cloudslots", [(f"/vms/{number}", role)])
            missing = "VM.Config.Disk" if full else "VM.Config.CDROM"
            for lacks in (True, False):
                chosen = rights | ({"VM.Config.Disk"} if full else set())
                f.role("Cloud", chosen - ({missing} if lacks else set()))
                env["settle"]()
                label = f"N07 full={full} missing-{missing}={lacks}"
                report = env["look"](*me)
                routes = [w for g in report["guests"] if g["id"] == number for w in g["ways"]
                          if "cloud-init drive" in w["how"]]
                f.expect(label + ": reported", bool(routes), not lacks)
                if routes:
                    f.expect(label + ": extra disk privilege is attributed",
                             "VM.Config.Disk" in routes[0]["needs"], full)
                    f.expect(label + ": spare-drive prerequisite is explicit",
                             "if it can spare a disk drive" in routes[0].get("only", ""), full)
                status, value = actor("PUT", base + "/config", ide2="disks:cloudinit")
                f.expect(label + ": attach or replace", status, 403 if lacks else 200)
            if full:
                f.expect("N07: replacing the drive does not require clearing protection",
                         f.config("qemu", number).get("protection"), 1)
            config = f.config("qemu", number)
            f.expect("N07: original system remains the first boot device",
                     config["boot"].split("order=", 1)[1].split(";", 1)[0], "scsi0")
            f.expect("N07: resulting drive is managed cloud-init",
                     env["quenvelt"].is_cloud_init(config["ide2"]), True)
            password = "slot-" + uuid.uuid4().hex
            secret = env["node"](shlex.join(["openssl", "passwd", "-6", "-salt",
                                            f.tag[2:10], password])).strip()
            f.expect("N07: actor configures a new root password",
                     actor("PUT", base + "/config", ciuser="root", cipassword=secret)[0], 200)
            f.expect("N07: actor cannot execute with the guest agent",
                     actor("POST", base + "/agent/exec", command="id")[0], 403)
            f.task(actor, "POST", base + "/status/start")
            assert env["agent_up"](number, 300), "managed-drive fixture did not start"
            for _ in range(30):
                shadow = env["node"](shlex.join(["qm", "guest", "exec", str(number), "--",
                                                "grep", "^root:", "/etc/shadow"]), check=False)
                if secret in shadow:
                    break
                time.sleep(3)
            f.expect("N07: guest applied the actor's root password", secret in shadow, True)
            done = uuid.uuid4().hex
            command = (f"printf 'N07_UID='; id -u; cat {marker}; "
                       f"printf '\\n%s%s\\n' 'N07_DONE_' '{done}'\n")
            shown = actor.shell(base, [("\n", 3), ("root\n", 3), (password + "\n", 4),
                                       (command, 90, rf"(?:^|[\r\n])N07_DONE_{done}\r*\n")],
                                trace=f"N07 full={full}")
            f.expect("N07: password login opens the original root marker",
                     bool(re.search(r"(?:^|[\r\n])" + expected + r"\r*\n", shown)), True)
            f.expect("N07: password login is root",
                     bool(re.search(r"(?:^|[\r\n])N07_UID=0\r*\n", shown)), True)
        finally:
            f.finish()


def cloud_seed_cd(env, full=False):
    """An ordinary cidata ISO changes the installed guest without a managed CI drive."""
    number = 835862 if full else 835810
    f = Fixture(env, {number})
    try:
        base = f.make("qemu", number)
        initial = f.fill_cd_slots(number) if full else f.config("qemu", number)
        path, marker = "/root/" + f.tag + "-cloud", "cloud-" + uuid.uuid4().hex
        iso = f.reserve_image(f.tag + ".iso")
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "user-data").write_text("#cloud-config\nwrite_files:\n"
                f"  - path: {path}\n    permissions: '0600'\n    content: {marker}\n")
            (folder / "meta-data").write_text(f"instance-id: {f.tag}\nlocal-hostname: {f.tag}\n")
            subprocess.run(["cloud-localds", str(folder / iso), str(folder / "user-data"),
                            str(folder / "meta-data")], check=True, timeout=120)
            data = (folder / iso).read_bytes()
        rights = {"VM.Audit", "VM.Config.CDROM", "VM.PowerMgmt",
                  *(["VM.Config.Disk"] if full else [])}
        store_rights = {"Datastore.Audit", "Datastore.AllocateTemplate"}
        guest_role, store_role = f.role("Guest", rights), f.role("Iso", store_rights)
        me, actor = f.user("cloud", [(f"/vms/{number}", guest_role),
                                    ("/storage/local", store_role)])
        # Complete a real actor upload before testing permission to attach its existing volume.
        f.expect("N02: actor uploads seed ISO", env["upload"](actor, "local", iso, data), 200)
        for _ in range(60):
            status, files = f.root("GET", "/nodes/pve/storage/local/content", content="iso")
            if status == 200 and any(v["volid"] == "local:iso/" + iso for v in files):
                break
            time.sleep(2)
        else:
            raise AssertionError("uploaded seed ISO did not arrive")
        absent = ["Datastore.AllocateTemplate", "Datastore.Audit", "VM.Config.CDROM",
                  *(["VM.Config.Disk"] if full else []), "VM.PowerMgmt", None]
        for missing in absent:
            f.stop("qemu", number)
            if full:
                assert f.root("PUT", base + "/config", ide2=initial["ide2"])[0] == 200
            elif "ide2" in f.config("qemu", number):
                assert f.root("PUT", base + "/config", delete="ide2")[0] == 200
            f.role("Guest", rights - {missing})
            f.role("Iso", store_rights - {missing})
            env["settle"]()
            label = ("N07 full data CD missing=" if full else "N02 missing=") + str(missing)
            report = env["look"](*me)
            routes = [w for g in report["guests"] if g["id"] == number for w in g["ways"]
                      if "CD image with cloud-init settings" in w["how"]]
            f.expect(label + ": reported", bool(routes), missing in (None, "VM.PowerMgmt"))
            if missing == "Datastore.AllocateTemplate":
                f.expect(label + ": upload refused", env["upload"](actor, "local", iso, data), 403)
                continue
            status, value = actor("PUT", base + "/config", ide2="local:iso/" + iso + ",media=cdrom")
            if missing in ("Datastore.Audit", "VM.Config.CDROM", "VM.Config.Disk"):
                f.expect(label + ": attach refused", status, 403)
                continue
            f.expect(label + ": attach accepted", status, 200)
            f.expect(label + ": cannot set managed cloud-init fields",
                     actor("PUT", base + "/config", cipassword="unused-lab-password")[0], 403)
            f.expect(label + ": cannot use the agent", actor("POST", base + "/agent/exec",
                                                            command="id")[0], 403)
            result = actor.task("POST", base + "/status/start")
            if missing == "VM.PowerMgmt":
                f.expect(label + ": start refused", result.startswith("403 "), True)
                f.expect(label + ": report waits",
                         "once somebody starts it" in routes[0]["only"], True)
                continue
            f.expect(label + ": original OS starts", result, "OK")
            assert env["agent_up"](number, 300), "original guest agent did not start"
            end, output = time.monotonic() + 180, ""
            while time.monotonic() < end:
                try:
                    output = f.exec(f.root, number, "cat " + path, seconds=20)
                except AssertionError:
                    time.sleep(3)
                    continue
                if output.strip() == marker:
                    break
            f.expect(label + ": original guest applied ISO data", output.strip(), marker)
            current = f.config("qemu", number)
            f.expect(label + ": original disk unchanged", current["scsi0"], initial["scsi0"])
            # Adding a CD appends it to the boot order even without Config.Disk.
            # The installed disk must remain first; an appended data CD is harmless here.
            order = env["quenvelt"].parts_of(current["boot"]).get("order", "").split(";")
            f.expect(label + ": still boots original disk first", order[0], "scsi0")
            f.expect(label + ": no managed cloud-init drive", any(
                env["quenvelt"].is_cloud_init(v) for k, v in current.items()
                if re.fullmatch(env["quenvelt"].DRIVE, k)), False)
    finally:
        f.finish()


def attached_boot_disk(env):
    """Start an attached rescue disk and read a marker from the original installed disk."""
    number = 835820
    f = Fixture(env, {number})
    try:
        base = f.make("qemu", number)
        path, expected = f.marker("qemu", number, "other-disk")
        original = f.config("qemu", number)["scsi0"]
        # Only the actual root account can import an absolute host path. The observer's
        # root API token is deliberately not treated as that special account by PVE.
        env["node"](shlex.join(["qm", "set", str(number), "--virtio1",
            "disks:0,format=qcow2,import-from=/var/lib/vz/template/iso/alpine-virt.iso"]))
        status, value = f.root("PUT", base + "/config", ostype="win11", agent=0, serial0="socket")
        assert status == 200, (status, value)
        # This is a Linux disk fixture; the Windows hint only isolates the boot-disk route.
        rights = {"VM.Audit", "VM.Config.Disk", "VM.Console", "VM.PowerMgmt"}
        role = f.role("Boot", rights)
        me, actor = f.user("boot", [(f"/vms/{number}", role)])
        refused_iso = f.reserve_image(f.tag + "-refused.iso")
        for missing in ("VM.Config.Disk", "VM.Console", "VM.PowerMgmt", None):
            f.stop("qemu", number)
            assert f.root("PUT", base + "/config", boot="order=scsi0")[0] == 200
            f.role("Boot", rights - {missing})
            env["settle"]()
            label = "N03 missing=" + str(missing)
            report = env["look"](*me)
            routes = [w for g in report["guests"] if g["id"] == number for w in g["ways"]
                      if "set its boot disk to virtio1" in w["how"]]
            f.expect(label + ": reported", bool(routes), missing in (None, "VM.PowerMgmt"))
            f.expect(label + ": cannot upload another disk",
                     env["upload"](actor, "local", refused_iso, b"test"), 403)
            status, value = actor("PUT", base + "/config", boot="order=virtio1")
            if missing == "VM.Config.Disk":
                f.expect(label + ": boot change refused", status, 403)
                continue
            f.expect(label + ": boot change accepted", status, 200)
            result = actor.task("POST", base + "/status/start")
            if missing == "VM.PowerMgmt":
                f.expect(label + ": start refused", result.startswith("403 "), True)
                f.expect(label + ": report waits",
                         "once somebody starts it" in routes[0]["only"], True)
                continue
            f.expect(label + ": start accepted", result, "OK")
            if missing == "VM.Console":
                f.expect(label + ": console refused", actor("POST", base + "/termproxy")[0], 403)
                continue
            done = uuid.uuid4().hex
            command = ("printf 'N03_ROOT='; awk '$2==\"/\"{print $3; exit}' /proc/mounts; "
                       "printf 'N03_UID='; id -u; ls -d /media/*/apks; "
                       "modprobe ext4; mkdir -p /disk; "
                       "for d in /dev/sda /dev/sda[1-9]; do "
                       "mount -o ro,noload $d /disk 2>/dev/null || continue; "
                       f"cat /disk{path}; umount /disk; done; "
                       f"printf '\\n%s%s\\n' 'N03_DONE_' '{done}'\n")
            shown = actor.shell(base, [
                ("", 300, r"(?:^|[\r\n])[^\r\n]*login:\s*$"),
                ("root\n", 180, r"(?:^|[\r\n])[^\r\n]*[~/:][^\r\n]*# ?$"),
                (command, 180, rf"(?:^|[\r\n])N03_DONE_{done}\r*\n"),
            ], trace=label)
            shown = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", shown)
            f.expect(label + ": rescue has an in-memory root",
                     bool(re.search(r"(?:^|[\r\n])N03_ROOT=(?:rootfs|tmpfs)\r*\n", shown)), True)
            f.expect(label + ": actor is root",
                     bool(re.search(r"(?:^|[\r\n])N03_UID=0\r*\n", shown)), True)
            f.expect(label + ": reads original private marker",
                     bool(re.search(r"(?:^|[\r\n])" + expected + r"\r*\n", shown)), True)
            current = f.config("qemu", number)
            f.expect(label + ": retains original disk", current["scsi0"], original)
            f.expect(label + ": boot order names attached disk", current["boot"], "order=virtio1")
            f.expect(label + ": rescue is a hard disk", "media=cdrom" in current["virtio1"], False)
    finally:
        f.finish()


def current_template_config(env):
    """Controlled stale cluster data against genuine current settings and live operations."""
    f = Fixture(env, {835830, 835831})
    try:
        reader = f.role("Read", {"VM.Audit", "VM.Console", "VM.Clone",
                                  "VM.GuestAgent.Unrestricted" if env["NINE"] else "VM.Monitor"})
        for kind, number in (("qemu", 835830), ("lxc", 835831)):
            base = f.make(kind, number)
            path, expected = f.marker(kind, number, "current-config")
            me, actor = f.user(kind, [(f"/vms/{number}", reader)])
            f.task(f.root, "POST", base + "/status/start")
            env["settle"]()
            api = env["quenvelt"].Api(env["HOST"], env["PORT"], True)
            api.login(*me, None)
            get = api.get
            changed = []

            def stale(*path, **params):
                result = get(*path, **params)
                if path == ("/cluster/resources",):
                    result = [{**g, "template": 1} if g.get("vmid") == number else g
                              for g in result]
                    assert any(g.get("vmid") == number and g["template"] for g in result)
                    changed.append(number)
                return result

            api.get = stale
            report = env["quenvelt"].examine(api, me[0])
            guest = next(g for g in report["guests"] if g["id"] == number)
            print(env["quenvelt"].show(report), flush=True)
            f.expect(f"T01 {kind}: injected the requested stale flag", bool(changed), True)
            f.expect(f"T01 {kind}: config wins over injected stale cluster flag",
                     guest["template"], False)
            f.expect(f"T01 {kind}: direct access still reported", bool(guest["ways"]), True)
            if kind == "qemu":
                f.expect("T01: actual agent reads original marker",
                         f.exec(actor, number, "cat " + path).strip(), expected)
            else:
                done = uuid.uuid4().hex
                text = f"cat {path}; printf '\\n%s%s\\n' 'T01_DONE_' '{done}'\n"
                shown = actor.shell(base, [("\n", 3), (text, 90,
                                   rf"(?:^|[\r\n])T01_DONE_{done}\r*\n")], trace="T01 CT")
                f.expect("T01: actual console reads original marker",
                         bool(re.search(r"(?:^|[\r\n])" + expected + r"\r*\n", shown)), True)
    finally:
        f.finish()


def current_guest_state(env):
    """Refresh injected stale run states before deciding whether a live TPM guest can clone."""
    source, target = 835880, 835881
    f = Fixture(env, {source, target})
    try:
        base = f.make("qemu", source)
        path, expected = f.marker("qemu", source, "current-state")
        f.expect("N09: add a real TPM to the owned source",
                 f.root("PUT", base + "/config", tpmstate0="disks:1,version=v2.0")[0], 200)
        read = f.role("Clone", {"VM.Audit", "VM.Clone"})
        ability = "VM.GuestAgent.Unrestricted" if env["NINE"] else "VM.Monitor"
        enter = f.role("Enter", {"VM.Audit", "VM.Allocate", "VM.PowerMgmt", ability})
        store = f.role("Store", {"Datastore.Audit", "Datastore.AllocateSpace"})
        me, actor = f.user("clone", [(f"/vms/{source}", read), (f"/vms/{target}", enter),
                                      ("/storage/disks", store)])
        name = f.tag + "-" + str(target)

        def claim_target():
            status, config = f.root("GET", f.base("qemu", target) + "/config")
            if status == 200:
                assert config.get("name") == name, "clone target ownership changed"
                assert config.get("description", "").strip() == f.tag, "clone nonce changed"
                f.guests["qemu", target] = name
            return status == 200

        def examine(label, wanted, refused=False):
            api = env["quenvelt"].Api(env["HOST"], env["PORT"], True)
            api.login(*me, None)
            get, calls, changed = api.get, [], []

            def stale(*where, **params):
                if where == (base + "/status/current",):
                    calls.append(where)
                    if refused:
                        raise env["quenvelt"].Refused(500, "controlled status refusal")
                result = get(*where, **params)
                if where == ("/cluster/resources",):
                    result = [{**g, "status": "prelaunch"} if g.get("vmid") == source else g
                              for g in result]
                    assert any(g.get("vmid") == source and g["status"] == "prelaunch"
                               for g in result)
                    changed.append(source)
                return result

            api.get = stale
            report = env["quenvelt"].examine(api, me[0])
            print(env["quenvelt"].show(report), flush=True)
            guest = next(g for g in report["guests"] if g["id"] == source)
            routes = [w for w in guest["ways"] if "clone it" in w["how"]]
            f.expect(label + ": injected the cluster state", bool(changed), True)
            f.expect(label + ": reads the owned node status once", len(calls), 1)
            f.expect(label + ": canonical state", guest["status"], wanted)
            f.expect(label + ": retains the clone route", bool(routes), True)
            f.expect(label + ": correct stop prerequisite",
                     all("once somebody stops it" in w.get("only", "") for w in routes),
                     wanted != "stopped")

        f.task(f.root, "POST", base + "/status/start")
        assert env["agent_up"](source, 300), "owned source did not boot"
        examine("N09 running", "running")
        examine("N09 unread status", "unknown", refused=True)
        f.expect("N09: actor cannot stop the source",
                 actor("POST", base + "/status/stop")[0], 403)
        f.expect("N09: actor cannot execute in the source",
                 actor("POST", base + "/agent/exec", command="id")[0], 403)
        params = dict(newid=target, full=1, storage="disks", name=name, description=f.tag)
        result = actor.task("POST", base + "/clone", **params)
        claim_target()  # claim a partial owned create before any assertion or cleanup
        f.expect("N09: a live TPM clone is really refused", "TPM" in result, True)
        f.expect("N09: failed clone leaves its reserved destination free",
                 f.root("GET", "/cluster/nextid", vmid=target)[0], 200)
        f.stop("qemu", source)
        examine("N09 stopped", "stopped")
        result = actor.task("POST", base + "/clone", **params)
        owned = claim_target()
        f.expect("N09: clone succeeds after the administrator stops it", result, "OK")
        f.expect("N09: clone retains its owned labels", owned, True)
        f.task(actor, "POST", f.base("qemu", target) + "/status/start")
        f.expect("N09: clone exposes the original disk marker",
                 f.exec(actor, target, "cat " + path).strip(), expected)
        f.expect("N09: clone runs the reader as root",
                 f.exec(actor, target, "id -u").strip(), "0")
    finally:
        f.finish()


def current_guest_lock(env):
    """Use the real current lock while changing only the owned guest's cluster-cache entry."""
    for kind, number in (("qemu", 835890), ("lxc", 835891)):
        f = Fixture(env, {number})

        def unlock_owned():
            if (kind, number) not in f.guests:
                return
            config = f.config(kind, number)
            assert config.get("name", config.get("hostname")) == f.guests[kind, number]
            assert config.get("description", "").strip() == f.tag
            if config.get("lock"):
                env["node"](shlex.join(["qm" if kind == "qemu" else "pct", "unlock", str(number)]))

        try:
            base = f.make(kind, number)
            marker, expected = f.marker(kind, number, "current-lock")
            change = {"ide2": "disks:cloudinit"} if kind == "qemu" else {"cmode": "tty"}
            f.expect("N10: prepare owned " + kind, f.root("PUT", base + "/config", **change)[0], 200)
            rights = {"VM.Audit", "VM.PowerMgmt", "VM.Console"}
            rights |= {"VM.Config.Cloudinit", "VM.Config.CDROM"} if kind == "qemu" \
                else {"VM.Config.Options"}
            role = f.role("Lock", rights)
            me, actor = f.user("lock", [(f"/vms/{number}", role)])

            def examine(cached, locked):
                api = env["quenvelt"].Api(env["HOST"], env["PORT"], True)
                api.login(*me, None)
                get, altered, reads = api.get, [], []

                def stale(*where, **params):
                    result = get(*where, **params)
                    if where == (base + "/config",):
                        reads.append(params)
                    if where == ("/cluster/resources",):
                        result = [dict(g) for g in result]
                        for guest in result:
                            if guest.get("vmid") == number and guest.get("type") == kind:
                                guest.pop("lock", None)
                                if cached:
                                    guest["lock"] = cached
                                altered.append(number)
                    return result

                api.get = stale
                report = env["quenvelt"].examine(api, me[0])
                print(env["quenvelt"].show(report), flush=True)
                guest = next(g for g in report["guests"] if g["id"] == number)
                words = "cloud-init" if kind == "qemu" else "switch its console"
                routes = [step for step in guest["ways"] if words in step["how"]]
                label = "N10 " + kind + (" locked" if locked else " unlocked")
                f.expect(label + ": inject only the owned cache entry", altered, [number])
                f.expect(label + ": reads current settings", any(p.get("current") == 1 for p in reads), True)
                f.expect(label + ": retains the configuration route", bool(routes), True)
                f.expect(label + ": correct lock prerequisite",
                         all("once it is not locked any more (backup)" in s.get("only", "")
                             for s in routes), locked)

            password = "lock-" + uuid.uuid4().hex
            secret = env["node"](shlex.join(["openssl", "passwd", "-6", "-salt",
                                            f.tag[2:10], password])).strip()
            action = {"ciuser": "root", "cipassword": secret} if kind == "qemu" else {"cmode": "shell"}
            env["node"](shlex.join(["qm" if kind == "qemu" else "pct", "set", str(number),
                                    "--lock", "backup"]))
            f.expect("N10: current config really has a backup lock",
                     f.config(kind, number).get("lock"), "backup")
            examine(None, True)
            status, value = actor("PUT", base + "/config", **action)
            f.expect("N10: real configuration change is refused by the lock",
                     status >= 400 and "locked" in str(value).lower(), True)
            unlock_owned()
            f.expect("N10: current config no longer has a lock",
                     bool(f.config(kind, number).get("lock")), False)
            examine("backup", False)
            missing = "VM.Config.Cloudinit" if kind == "qemu" else "VM.Config.Options"
            f.role("Lock", rights - {missing})
            env["settle"]()
            denied = env["look"](*me)
            words = "cloud-init" if kind == "qemu" else "switch its console"
            f.expect("N10: missing privilege removes the configuration route",
                     any(words in w["how"] for g in denied["guests"] if g["id"] == number
                         for w in g["ways"]), False)
            f.expect("N10: missing option privilege is still refused",
                     actor("PUT", base + "/config", **action)[0], 403)
            f.role("Lock", rights)
            env["settle"]()
            f.expect("N10: actor changes settings after unlock",
                     actor("PUT", base + "/config", **action)[0], 200)
            f.task(actor, "POST", base + "/status/start")
            if kind == "qemu":
                assert env["agent_up"](number, 300), "lock fixture did not boot"
                for _ in range(30):
                    shadow = env["node"](shlex.join(["qm", "guest", "exec", str(number), "--",
                                                    "grep", "^root:", "/etc/shadow"]), check=False)
                    if secret in shadow:
                        break
                    time.sleep(3)
                f.expect("N10: guest applies the actor's password", secret in shadow, True)
                f.expect("N10: actor has no agent shortcut",
                         actor("POST", base + "/agent/exec", command="id")[0], 403)
            done = uuid.uuid4().hex
            command = (f"printf 'N10_UID='; id -u; cat {marker}; "
                       f"printf '\\n%s%s\\n' 'N10_DONE_' '{done}'\n")
            commands = [("\n", 3)]
            if kind == "qemu":
                commands += [("root\n", 3), (password + "\n", 4)]
            commands += [(command, 90, rf"(?:^|[\r\n])N10_DONE_{done}\r*\n")]
            shown = actor.shell(base, commands, trace="N10 " + kind)
            f.expect("N10: actor reads the original root marker",
                     bool(re.search(r"(?:^|[\r\n])" + expected + r"\r*\n", shown)), True)
            f.expect("N10: actor opens a root session",
                     bool(re.search(r"(?:^|[\r\n])N10_UID=0\r*\n", shown)), True)
        finally:
            try:
                unlock_owned()
            finally:
                f.finish()


def inactive_helper(env):
    """Re-enable an otherwise powerless helper before granting it group privileges."""
    number = 835840
    f = Fixture(env, {number})
    try:
        base = f.make("qemu", number)
        path, expected = f.marker("qemu", number, "helper")
        f.task(f.root, "POST", base + "/status/start")
        weak, strong = f.group("weak"), f.group("strong")
        edit_weak = f.role("Weak", {"Sys.Audit", "User.Modify"})
        edit_strong = f.role("Strong", {"Sys.Audit", "User.Modify"})
        see = f.role("See", {"VM.Audit", "Sys.Audit"})
        agent = f.role("Agent", {"VM.Audit", "VM.GuestAgent.Unrestricted"
                                 if env["NINE"] else "VM.Monitor"})
        status, value = f.root("PUT", "/access/acl", path=f"/vms/{number}", groups=strong,
                               roles=agent, propagate=1)
        assert status == 200, (status, value)
        f.group_grants.append((f"/vms/{number}", strong, agent))
        helper, _ = f.user("helper", [])
        me, actor = f.user("editor", [("/access", see), (f"/vms/{number}", see),
                                      ("/access/groups/" + weak, edit_weak),
                                      ("/access/groups/" + strong, edit_strong)])
        for state, missing in (("disabled", None), ("expired", None),
                               ("disabled", "weak"), ("disabled", "strong")):
            status, value = f.root("PUT", "/access/users/" + helper[0], groups=weak,
                                   enable=int(state != "disabled"),
                                   expire=1 if state == "expired" else 0)
            assert status == 200, (status, value)
            f.role("Weak", {"Sys.Audit"} | ({"User.Modify"} if missing != "weak" else set()))
            f.role("Strong", {"Sys.Audit"} | ({"User.Modify"} if missing != "strong" else set()))
            env["settle"]()
            label = f"N04 {state} missing={missing}"
            report = env["look"](*me)
            routes = [w for g in report["guests"] if g["id"] == number for w in g["ways"]
                      if "make an API token for " + helper[0] in w["how"]]
            f.expect(label + ": reported", bool(routes), not env["NINE"] and missing is None)
            if routes:
                f.expect(label + ": reports reactivation prerequisite",
                         all("switched off" in w.get("only", "") for w in routes), True)
            f.expect(label + ": actor has no direct agent access",
                     actor("POST", base + "/agent/exec", command="id")[0], 403)
            # With rights only on individual groups, this endpoint requires a group
            # parameter even when only changing enable/expire. Keep the existing group.
            status, value = actor("PUT", "/access/users/" + helper[0], enable=1, expire=0,
                                   groups=weak, append=1)
            if missing == "weak":
                f.expect(label + ": cannot reactivate helper", status, 403)
                continue
            f.expect(label + ": can reactivate helper", status, 200)
            status, value = actor("PUT", "/access/users/" + helper[0],
                                   groups=weak + "," + strong)
            if missing == "strong":
                f.expect(label + ": cannot add useful group", status, 403)
                continue
            f.expect(label + ": can add useful group", status, 200)
            token = "read" + uuid.uuid4().hex[:10]
            status, made = actor("POST", f"/access/users/{helper[0]}/token/{token}", privsep=0)
            if env["NINE"]:
                f.expect(label + ": unrestricted foreign token rejected", status, 403)
                continue
            f.expect(label + ": unrestricted foreign token accepted", status, 200)
            client = env["Client"](helper[0] + "!" + token, made["value"])
            f.expect(label + ": helper reads original guest marker",
                     f.exec(client, number, "cat " + path).strip(), expected)
            f.expect(label + ": helper executes as root",
                     f.exec(client, number, "id -u").strip(), "0")
    finally:
        f.finish()


def realm_helper(env):
    """Prepare a powerless existing realm user before logging in at its provider."""
    number = 835841
    f = Fixture(env, {number})
    try:
        base = f.make("qemu", number)
        path, expected = f.marker("qemu", number, "realm-helper")
        f.task(f.root, "POST", base + "/status/start")
        weak, strong = f.group("weak"), f.group("strong")
        realm, helper = f.tag + "realm", "helper@" + f.tag + "realm"
        status, value = f.root("POST", "/access/domains", realm=realm, type="openid",
                               issuer_url="http://127.0.0.1:3899", client_id="theirs", autocreate=0)
        assert status == 200, (status, value)
        f.realms.append(realm)
        status, value = f.root("POST", "/access/users", userid=helper, groups=weak)
        assert status == 200, (status, value)
        f.users.append(helper)
        old = f.role("Weak", {"User.Modify", "Sys.Audit"})
        new = f.role("Strong", {"User.Modify", "Sys.Audit"})
        realms = f.role("Realm", {"Realm.Allocate", "Sys.Audit"})
        see = f.role("See", {"VM.Audit", "Sys.Audit"})
        agent = f.role("Agent", {"VM.Audit", "VM.GuestAgent.Unrestricted"
                                 if env["NINE"] else "VM.Monitor"})
        status, value = f.root("PUT", "/access/acl", path=f"/vms/{number}", groups=strong,
                               roles=agent, propagate=1)
        assert status == 200, (status, value)
        f.group_grants.append((f"/vms/{number}", strong, agent))
        me, actor = f.user("editor", [("/access", see), (f"/vms/{number}", see),
                                      ("/access/groups/" + weak, old),
                                      ("/access/groups/" + strong, new),
                                      ("/access/realm", realms)])
        for state, missing in (("active", None), ("disabled", None), ("expired", None),
                               ("active", "weak"), ("active", "strong"), ("active", "realm")):
            status, value = f.root("PUT", "/access/users/" + helper, groups=weak,
                                   enable=int(state != "disabled"),
                                   expire=1 if state == "expired" else 0)
            assert status == 200, (status, value)
            status, value = f.root("PUT", "/access/domains/" + realm,
                                   issuer_url="http://127.0.0.1:3899", client_id="theirs")
            assert status == 200, (status, value)
            for key, privilege in (("Weak", "User.Modify"), ("Strong", "User.Modify"),
                                    ("Realm", "Realm.Allocate")):
                f.role(key, {"Sys.Audit"} | ({privilege} if missing != key.lower() else set()))
            env["settle"]()
            label = f"N05 {state} missing={missing}"
            report = env["look"](*me)
            routes = [w for g in report["guests"] if g["id"] == number for w in g["ways"]]
            wanted = missing not in ("weak", "strong") and (not env["NINE"] or missing != "realm")
            f.expect(label + ": reported capability", bool(routes), wanted)
            if env["NINE"] and wanted:
                f.expect(label + ": uses existing realm helper",
                         any(helper in w["how"] and "OpenID provider" in w["how"] for w in routes),
                         True)
            f.expect(label + ": actor has no direct agent access",
                     actor("POST", base + "/agent/exec", command="id")[0], 403)
            status, value = actor("PUT", "/access/users/" + helper, groups=weak, append=1,
                                   enable=1, expire=0)
            if missing == "weak":
                f.expect(label + ": cannot prepare helper", status, 403)
                continue
            f.expect(label + ": prepares helper", status, 200)
            status, value = actor("PUT", "/access/users/" + helper, groups=weak + "," + strong)
            if missing == "strong":
                f.expect(label + ": cannot grant useful group", status, 403)
                continue
            f.expect(label + ": grants useful group", status, 200)
            status, value = actor("PUT", "/access/domains/" + realm, **env["OWN_PROVIDER"])
            if missing == "realm":
                f.expect(label + ": cannot redirect provider", status, 403)
                continue
            f.expect(label + ": redirects owned realm", status, 200)
            client = env["by_provider"](realm, "helper")
            assert isinstance(client, env["Client"]), client
            f.expect(label + ": same prepared principal", client.user, helper)
            f.expect(label + ": helper reads original guest marker",
                     f.exec(client, number, "cat " + path).strip(), expected)
            f.expect(label + ": helper executes as root",
                     f.exec(client, number, "id -u").strip(), "0")
    finally:
        f.finish()


def provider_after_groups(env):
    """Choose password-capable login after a helper obtains password-management privileges."""
    from ldap_fixture import provider

    number = 835870
    f = Fixture(env, {number})
    try:
        base = f.make("qemu", number)
        path, expected = f.marker("qemu", number, "password-provider")
        f.task(f.root, "POST", base + "/status/start")
        weak, strong, target_group = f.group("weak"), f.group("strong"), f.group("target")
        realm, helper = f.tag + "realm", "helper@" + f.tag + "realm"
        status, value = f.root("POST", "/access/domains", realm=realm, type="openid",
                               issuer_url="http://127.0.0.1:3899", client_id="theirs", autocreate=0)
        assert status == 200, (status, value)
        f.realms.append(realm)
        status, value = f.root("POST", "/access/users", userid=helper, groups=weak)
        assert status == 200, (status, value)
        f.users.append(helper)
        edit = f.role("Edit", {"User.Modify"})
        see = f.role("See", {"Sys.Audit", "VM.Audit"})
        realm_role = f.role("Realm", {"Realm.Allocate", "Sys.Audit"})
        edit_target = f.role("TargetEdit", {"User.Modify", "Sys.Audit"})
        password_realm = f.role("PasswordRealm", {"Realm.AllocateUser", "Sys.Audit"})
        ability = "VM.GuestAgent.Unrestricted" if env["NINE"] else "VM.Monitor"
        agent = f.role("Agent", {"VM.Audit", ability})
        for path_name, role in (("/access/groups/" + target_group, edit_target),
                                ("/access/realm/pve", password_realm)):
            status, value = f.root("PUT", "/access/acl", path=path_name, groups=strong,
                                   roles=role, propagate=1)
            assert status == 200, (status, value)
            f.group_grants.append((path_name, strong, role))
        target, _ = f.user("victor", [(f"/vms/{number}", agent)])
        assert f.root("PUT", "/access/users/" + target[0], groups=target_group)[0] == 200
        me, actor = f.user("editor", [("/access", see), (f"/vms/{number}", see),
                                      ("/access/groups/" + weak, edit),
                                      ("/access/groups/" + strong, edit),
                                      ("/access/realm", realm_role)])
        confirm = env["node"]("python3 -c \"import pathlib; print(int('confirmation-password' in "
                              "pathlib.Path('/usr/share/perl5/PVE/API2/AccessControl.pm')"
                              ".read_text()))\"").strip() == "1"
        if env["NINE"]:
            f.expect("N08: current password API needs confirmation", confirm, True)
        ldap_password = "ldap-" + uuid.uuid4().hex
        with provider(f.tag, ldap_password) as (directory, lifetime):
            env["node"]("python3 -c \"import socket; "
                        "socket.create_connection(('10.0.2.2',3902),5).close()\"")
            for missing in (None, "target", "realm_user", "realm"):
                f.role("TargetEdit", {"Sys.Audit"} |
                       ({"User.Modify"} if missing != "target" else set()))
                f.role("PasswordRealm", {"Sys.Audit"} |
                       ({"Realm.AllocateUser"} if missing != "realm_user" else set()))
                f.role("Realm", {"Sys.Audit"} |
                       ({"Realm.Allocate"} if missing != "realm" else set()))
                assert f.root("PUT", "/access/users/" + helper, groups=weak)[0] == 200
                status, current = f.root("GET", "/access/domains/" + realm)
                assert status == 200, (status, current)
                if current["type"] != "openid":
                    assert f.root("DELETE", "/access/domains/" + realm)[0] == 200
                    assert f.root("POST", "/access/domains", realm=realm, type="openid",
                                  issuer_url="http://127.0.0.1:3899", client_id="theirs",
                                  autocreate=0)[0] == 200
                else:
                    assert f.root("PUT", "/access/domains/" + realm,
                                  issuer_url="http://127.0.0.1:3899", client_id="theirs")[0] == 200
                env["settle"]()
                label = "N08 missing=" + str(missing)
                report = env["look"](*me)
                routes = [w for g in report["guests"] if g["id"] == number for w in g["ways"]]
                wanted = missing != "target" and (not env["NINE"] or missing is None)
                f.expect(label + ": reported capability", bool(routes), wanted)
                if env["NINE"] and wanted:
                    f.expect(label + ": chooses a password-capable provider",
                             any("LDAP server" in w["how"] and helper in w["how"]
                                 and target[0] in w["how"] for w in routes), True)
                f.expect(label + ": actor cannot use the guest agent",
                         actor("POST", base + "/agent/exec", command="id")[0], 403)
                f.expect(label + ": actor prepares management helper",
                         actor("PUT", "/access/users/" + helper, groups=weak + "," + strong)[0],
                         200)
                status, value = actor("PUT", "/access/domains/" + realm, **env["OWN_PROVIDER"])
                f.expect(label + ": actor configures its OpenID provider",
                         status, 403 if missing == "realm" else 200)
                if missing == "realm":
                    continue
                if missing is None and confirm:
                    oid = env["by_provider"](realm, "helper")
                    assert isinstance(oid, env["Client"]), oid
                    f.expect(label + ": OpenID logs in as this helper", oid.user, helper)
                    result, data = oid("PUT", "/access/password", userid=target[0],
                                       password="openid-" + uuid.uuid4().hex,
                                       **{"confirmation-password": ldap_password})
                    print(f"    {label}: OpenID password confirmation returned {result}",
                          flush=True)
                    f.expect(label + ": OpenID has no password for confirmation",
                             result in (401, 403, 500), True)
                f.expect(label + ": actor deletes its owned realm",
                         actor("DELETE", "/access/domains/" + realm)[0], 200)
                status, value = actor("POST", "/access/domains", realm=realm, type="ldap",
                                       **directory)
                if status != 200:
                    print(f"    {label}: LDAP configuration returned {status}: {value}", flush=True)
                f.expect(label + ": actor recreates it with its LDAP directory", status, 200)
                client = env["Client"](helper, ldap_password)
                f.expect(label + ": LDAP keeps the prepared principal", client.user, helper)
                new_password = "target-" + uuid.uuid4().hex
                params = {"confirmation-password": ldap_password} if confirm else {}
                status, value = client("PUT", "/access/password", userid=target[0],
                                       password=new_password, **params)
                f.expect(label + ": changes target password",
                         status, 403 if missing in ("target", "realm_user") else 200)
                if missing in ("target", "realm_user"):
                    continue
                victim = env["Client"](target[0], new_password)
                f.expect(label + ": password login reads original guest marker",
                         f.exec(victim, number, "cat " + path).strip(), expected)
                f.expect(label + ": password login runs as root",
                         f.exec(victim, number, "id -u").strip(), "0")
        f.expect("N08: private LDAP process and listener cleaned",
                 lifetime, {"stopped": True, "closed": True})
    finally:
        f.finish()
