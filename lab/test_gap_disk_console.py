"""Execute the G03 lab case offline, including its real websocket console reader.

The guest command runs in /bin/sh against temporary regular-file devices and
sysfs fixtures. A disk appears only after its available bus driver is loaded;
virtio exposes block/serial while SCSI exposes device/vpd_pg80. Mounts, modules
and mknod are local shell stand-ins. No PVE, real block device or lab runner is
used. QUENVELT_DISK_TEST_REF selects an old revision.
The native BusyBox pipeline check may instead use an existing local image selected
by QUENVELT_BUSYBOX_IMAGE; it runs without network, mounts or writable container storage.
"""

import ast
import contextlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

try:
    from .test_gap_console_state import Clock, Console, Socket, definitions
except ImportError:
    from test_gap_console_state import Clock, Console, Socket, definitions


HERE = Path(__file__).resolve().parent


def module():
    reference = os.environ.get("QUENVELT_DISK_TEST_REF")
    source = subprocess.check_output(
        ["git", "show", f"{reference}:lab/gap_disk_helpers.py"], cwd=HERE, text=True
    ) if reference else (HERE / "gap_disk_helpers.py").read_text()
    loaded = types.ModuleType("disk_case_under_test")
    exec(compile(source, str(HERE / "gap_disk_helpers.py"), "exec"), loaded.__dict__)
    return loaded


def product_selection():
    """Load real ranking and the all_disks merge block without importing the CLI."""
    path = HERE.parent / "quenvelt.py"
    tree = ast.parse(path.read_text())
    functions = {"trouble", "on_others", "rank", "best", "version_in"}
    constants = {"LATER", "KNOWS_BACKUP", "KNOWS_OTHER", "KNOWS_POOL"}
    body = [node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in functions
            or isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id in constants for target in node.targets)]
    guests = next(node for node in tree.body
                  if isinstance(node, ast.ClassDef) and node.name == "Guests")
    method = next(node for node in guests.body
                  if isinstance(node, ast.FunctionDef) and node.name == "all_disks")
    limits = [node for node in ast.walk(method) if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == "limits"
                      for target in node.targets)]
    merge = [node for node in ast.walk(method) if isinstance(node, ast.AugAssign)
             and isinstance(node.target, ast.Name) and node.target.id == "ways"
             and any(isinstance(part, ast.Name) and part.id == "limits" for part in ast.walk(node))]
    assert len(limits) == len(merge) == 1, "all_disks merge shape changed"
    wrapper = ast.parse("def merge_disk_candidates(ways, more):\n    return ways\n").body[0]
    wrapper.body = limits + merge + wrapper.body
    body.append(wrapper)
    namespace = {"re": re}
    exec(compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])),
                 str(path), "exec"), namespace)
    return namespace


def pool_restore(pool):
    """Observed VE8 pool report; only the disposable pool name changes."""
    return {
        "how": f"restore its backup over itself in the pool {pool}, which deletes "
               "everything newer than the backup, and open that",
        "only": "if it knows the name of a backup and if it is in no other pool and "
                "once somebody stops it and if it runs Linux, and neither its boot "
                "menu nor its disk has a password",
    }


class DiskTree:
    """Real temporary file reads validate the selector instead of returning a fake marker."""
    def __init__(self, marker, serial, *, bus, missing_node=False, unmounted=False,
                 duplicate=False, wrong_size=False, no_serial=False, wrong_marker=False,
                 partition=False, lsi_driver=False, virtio_driver=True, pci_driver=True,
                 vpd_only=False, misplaced_serial=False):
        self.temp = tempfile.TemporaryDirectory(prefix="g03-console-")
        self.root = Path(self.temp.name)
        self.bus, self.lsi_driver = bus, lsi_driver
        self.virtio_driver, self.pci_driver = virtio_driver, pci_driver
        for path in ("dev", "proc", "backing", "template/class/block", "pending", "nodes"):
            (self.root / path).mkdir(parents=True, exist_ok=True)
        self.operations = self.root / "operations"
        self.operations.write_text("")
        self.add("sda", "boot", 32768, "BOOT_ONLY", True, bus="scsi", pending=False)
        data_serial = "unrelated" if no_serial else serial
        self.data_name = "vdq" if bus == "virtio" else "sdq"
        serial_bus = "misplaced" if misplaced_serial else "scsi" if vpd_only else bus
        self.add(self.data_name, data_serial, 8192 if wrong_size else 16384,
                 "WRONG_DATA" if wrong_marker else marker, not missing_node, partition,
                 bus=serial_bus)
        if duplicate:
            self.add("vdr" if bus == "virtio" else "sdr", serial, 16384, marker, True, bus=bus)
        if not unmounted:
            subprocess.run(["cp", "-R", str(self.root / "template"), str(self.root / "sys")],
                           check=True)
            (self.root / "proc/partitions").write_text("major minor blocks name\n")

    def add(self, name, serial, sectors, marker, node, partition=False, *, bus, pending=True):
        entry = self.root / ("pending" if pending else "template/class/block") / name
        (entry / "device").mkdir(parents=True)
        if bus == "virtio":
            # Linux virtio_blk returns the ID directly, without a VPD header or final LF.
            (entry / "serial").write_text(serial)
        elif bus == "misplaced":
            (entry / "device/serial").write_text(serial)
        else:
            page = bytes([0, 128, 0, len(serial)]) + serial.encode()
            (entry / "device/vpd_pg80").write_bytes(page)
        (entry / "size").write_text(str(sectors) + "\n")
        (entry / "ro").write_text("1\n")
        (entry / "dev").write_text("8:240\n")
        if partition:
            (entry / "partition").write_text("1\n")
        backing = self.root / "backing" / name
        with backing.open("wb") as file:
            file.truncate(sectors * 512)
            file.seek(1048576)
            file.write(marker.encode())
        if node:
            nodes = "nodes" if pending else "dev"
            subprocess.run(["cp", str(backing), str(self.root / nodes / name)], check=True)

    def run(self, command):
        folder = shlex.quote(str(self.root))
        # test -b is the sole type substitution: fixture "devices" are safe regular files.
        prelude = (
            f"fixture={folder}; bus={shlex.quote(self.bus)}; "
            f"have_lsi={int(self.lsi_driver)}; have_virtio={int(self.virtio_driver)}; "
            f"have_pci={int(self.pci_driver)}; "
            "test() { if [ \"$1\" = -b ]; then command test -f \"$2\"; "
            "else command test \"$@\"; fi; }; "
            "mount() { printf 'mount %s\\n' \"$*\" >> \"$fixture/operations\"; "
            "if [ \"$2\" = sysfs ]; then cp -R \"$fixture/template\" \"$fixture/sys\"; "
            "else printf 'partitions\\n' > \"$fixture/proc/partitions\"; fi; }; "
            "publish_disk() { cp -R \"$fixture/pending/.\" \"$fixture/sys/class/block/\"; "
            "cp -R \"$fixture/nodes/.\" \"$fixture/dev/\"; }; "
            "unavailable() { printf 'modprobe: FATAL: Module %s not found\\n' \"$1\" >&2; }; "
            "modprobe() { printf 'modprobe %s\\n' \"$*\" >> \"$fixture/operations\"; "
            "case \"$1\" in sym53c8xx) if [ \"$have_lsi\" != 1 ]; then "
            "unavailable \"$1\"; return 1; fi; "
            "[ \"$bus\" != scsi ] || publish_disk;; "
            "virtio_pci) if [ \"$have_pci\" != 1 ]; then "
            "unavailable \"$1\"; return 1; fi; : > \"$fixture/pci-loaded\";; "
            "virtio_blk) if [ \"$have_virtio\" != 1 ]; then "
            "unavailable \"$1\"; return 1; fi; "
            "if [ \"$bus\" = virtio ] && [ -f \"$fixture/pci-loaded\" ]; then "
            "publish_disk; fi;; esac; }; "
            "mknod() { printf 'mknod %s\\n' \"$*\" >> \"$fixture/operations\"; "
            "cp \"$fixture/backing/${1##*/}\" \"$1\"; }; "
            "sleep() { :; }; "
            "dd() { for arg; do case \"$arg\" in if=\"$fixture\"/dev/*) "
            "printf '%s\\n' \"$arg\" >> \"$fixture/operations\";; esac; done; "
            "command dd \"$@\"; }; "
        )
        command = command.replace("/sys", str(self.root / "sys"))
        command = command.replace("/proc", str(self.root / "proc"))
        command = command.replace("/dev/", str(self.root / "dev") + "/")
        done = subprocess.run(["/bin/sh", "-c", prelude + command.replace("\r", "\n")],
                              capture_output=True, text=True, timeout=10)
        return done.stdout + done.stderr

    def close(self):
        self.temp.cleanup()


class DiskConsole(Console):
    def __init__(self, fixture, tree):
        super().__init__(fixture.clock, fragment=fixture.fragment)
        self.fixture, self.tree = fixture, tree

    def emit(self, delay, text):
        if text.startswith("OK\r\nlocalhost login:"):
            text = "OK\r\n~ # \x1b[6n"
        super().emit(delay, text)

    def input(self, text):
        self.inputs.append(text)
        if text == "\r":
            self.emit(self.fixture.prompt_delay, "\r\n~ # \x1b[6n")
            return
        self.fixture.sent.append(text)
        self.emit(0, text.replace("\r", "\r\n"))
        if self.fixture.echo_only:
            return
        output = self.tree.run(text).replace("\n", "\r\n")
        self.emit(self.fixture.command_delay, "\r\n" + output + "\r\n~ # \x1b[6n")


class Lab:
    def __init__(self, *, command_delay=35, prompt_delay=1, fragment=False,
                 echo_only=False, **tree_options):
        self.clock, self.case = Clock(), module()
        self.command_delay, self.prompt_delay = command_delay, prompt_delay
        self.fragment, self.echo_only, self.tree_options = fragment, echo_only, tree_options
        self.vms = {101: {"name": "seed", "scsi0": "disks:101/boot.raw", "net0": "virtio"}}
        self.states, self.storages, self.roles, self.users, self.pools = {}, {}, {}, {}, {}
        self.acls, self.calls, self.results, self.sent, self.consoles = [], [], [], [], []
        self.buses = []
        self.markers, self.volumes, self.destroyed, self.trees = {}, set(), [], []
        self.ns = definitions()
        fixture, shell_client = self, self.ns["Client"]

        class Client(shell_client):
            def __init__(self, user, secret):
                self.user, self.secret, self.head = user, secret, {}

            def __call__(self, method, path, /, **params):
                fixture.calls.append(("actor", method, path, params))
                return fixture.api(method, path, params)

            def task(self, method, path, /, **params):
                fixture.calls.append(("actor", method, path, params))
                return fixture.task(method, path, params)

        class Tls:
            @staticmethod
            def wrap_socket(sock):
                return sock

        self.ns["TLS"] = Tls()
        self.Client = Client

    def same(self, label, actual, expected):
        self.results.append((label, actual, expected))

    def settle(self):
        self.clock.sleep(25)

    def ways(self, report, number):
        return self.ns["ways"](report, number)

    def make_rights(self):
        return set().union(*(self.roles[role] for _, role in self.acls
                             if role.endswith(("Make", "NoDisk"))))

    def look(self, *args):
        source = next(n for n, cfg in self.vms.items() if cfg["name"].endswith("source"))
        helper, victim = source + 2, source + 1
        ways = [{"how": f"attach its disk read-only to the new guest {helper}", "reads": True}]
        return {"version": "9.3.1", "full_control": [], "guests": [
            {"id": victim, "type": "qemu", "status": "running",
             "ways": ways if "VM.Config.Disk" in self.make_rights() else []}]}

    def menu_shell(self, label, client, path, restart):
        restart()
        self.same(label + ": is root", True, True)
        self.same(label + ": reads /etc/shadow", True, True)

    def data(self, path, params):
        if path == "/cluster/resources":
            return [{"vmid": n, "type": "qemu", "node": "pve"} for n in self.vms]
        if path == "/cluster/nextid":
            number = int(params["vmid"])
            assert number not in self.vms
            return number
        if path == "/access/acl":
            return [{"path": path, "roleid": role} for path, role in self.acls]
        if path in ("/access/users", "/access/roles", "/storage", "/pools"):
            table, field = {"/access/users": (self.users, "userid"),
                            "/access/roles": (self.roles, "roleid"),
                            "/storage": (self.storages, "storage"),
                            "/pools": (self.pools, "poolid")}[path]
            if path == "/pools" and "poolid" in params:
                pool = params["poolid"]
                return [{"poolid": pool, **self.pools[pool], "members": [
                    {"vmid": n} for n, cfg in self.vms.items() if cfg.get("pool") == pool]}]
            return [{field: key} for key in table]
        if path.startswith("/access/users/"):
            return self.users[path.rsplit("/", 1)[1]]
        if path.startswith("/storage/"):
            return self.storages[path.rsplit("/", 1)[1]]
        if path.endswith("/storage/disks/content"):
            return []
        match = re.fullmatch(r"/nodes/pve/qemu/(\d+)/(config|status/current)", path)
        if match:
            number = int(match[1])
            return self.vms[number].copy() if match[2] == "config" else \
                {"status": self.states.get(number, "stopped")}
        raise AssertionError(("unhandled get", path, params))

    def node(self, command):
        args = shlex.split(command)
        self.calls.append(("root", *args))
        if args[0] == "pvesh":
            method, path = args[1:3]
            params = {args[i][2:].replace("-", "_"): args[i + 1]
                      for i in range(3, len(args), 2)}
            if method == "get":
                return json.dumps(self.data(path, params))
            if path == "/access/acl":
                item = params["path"], params["roles"]
                self.acls.remove(item) if "delete" in params else self.acls.append(item)
            elif method == "create":
                if path == "/access/roles":
                    self.roles[params["roleid"]] = set(params["privs"].split())
                elif path == "/access/users":
                    self.users[params["userid"]] = params
                elif path == "/pools":
                    self.pools[params["poolid"]] = params
                else:
                    raise AssertionError((method, path, params))
            elif method == "delete":
                if path == "/pools":
                    del self.pools[params["poolid"]]
                else:
                    table = self.users if path.startswith("/access/users/") else self.roles
                    del table[path.rsplit("/", 1)[1]]
            else:
                raise AssertionError((method, path, params))
        elif args[0] == "qm":
            action, number = args[1], int(args[2])
            begin = 4 if action == "clone" else 3
            params = {args[i][2:]: args[i + 1] for i in range(begin, len(args), 2)}
            if action == "clone":
                number = int(args[3])
                self.vms[number] = {"name": params["name"], "net0": "virtio", "scsi0":
                                    f"{params['storage']}:{number}/vm-{number}-disk-0.raw"}
            elif action == "create":
                self.vms[number] = params
            elif action == "set":
                self.vms[number].update(params)
            elif action in ("start", "stop"):
                self.states[number] = "running" if action == "start" else "stopped"
            elif action == "destroy":
                del self.vms[number]
                self.destroyed.append(number)
            else:
                raise AssertionError(args)
        elif args[:2] == ["pvesm", "add"]:
            self.storages[args[3]] = {"type": args[2], "path": args[5]}
        elif args[:2] == ["pvesm", "path"]:
            storage, rest = args[2].split(":", 1)
            return self.storages[storage]["path"] + "/images/" + rest
        elif args[:2] == ["pvesm", "remove"]:
            del self.storages[args[2]]
        elif args[:2] == ["pvesm", "alloc"] or args[0] == "mkdir":
            pass
        elif args[:2] == ["python3", "-c"]:
            if "f.seek(1048576)" in args[2]:
                self.markers[int(Path(args[3]).parent.name)] = args[4]
        else:
            raise AssertionError(args)
        return ""

    def api(self, method, path, params):
        if path == "/access/permissions":
            queried = params["path"]
            if queried.startswith("/storage/"):
                rights = set()
            else:
                number = int(queried.rsplit("/", 1)[1])
                rights = {"VM.Audit", "VM.Clone"} if self.vms[number]["name"].endswith(
                    "source") else self.make_rights()
            return 200, {queried: dict.fromkeys(rights, 1)}
        match = re.fullmatch(r"/nodes/pve/qemu/(\d+)/(config|termproxy)", path)
        if match:
            number = int(match[1])
            if match[2] == "config":
                self.vms[number].update(params)
                return 200, None
            self.active_helper = number
            return 200, {"user": "fixture", "ticket": "offline", "port": 1}
        raise AssertionError((method, path, params))

    def task(self, method, path, params):
        if path.endswith("/clone"):
            return "403 network permission denied"
        if path == "/nodes/pve/qemu":
            if "VM.Config.Disk" not in self.make_rights():
                return "403 disk permission denied"
            number = params["vmid"]
            self.vms[number] = {"ide0": f"disks:{number}/vm-{number}-disk-0.raw",
                                "pool": params.get("pool")}
            return "OK"
        number = int(path.split("/")[4])
        self.states[number] = "running" if path.endswith("/start") else "stopped"
        return "OK"

    def socket(self, *args, **kwargs):
        drives = [(key, value) for key, value in self.vms[self.active_helper].items()
                  if key in ("scsi1", "virtio1")]
        assert len(drives) == 1, drives
        slot, config = drives[0]
        assert ",ro=1" in config, config
        bus = "virtio" if slot == "virtio1" else "scsi"
        self.buses.append(bus)
        serial = re.search(r",serial=([^,]+)", config)
        tree = DiskTree(self.markers[self.active_helper], serial[1] if serial else "unlabelled",
                        bus=bus, **self.tree_options)
        console = DiskConsole(self, tree)
        self.trees.append(tree)
        self.consoles.append(console)
        return Socket(console)

    def run(self, scopes=("leaf", "global", "pool"), *, folder_variant=False):
        output = io.StringIO()
        self.error = None
        with contextlib.redirect_stdout(output), patch.object(time, "time", self.clock.read), \
                patch.object(time, "monotonic", self.clock.read), \
                patch.object(time, "sleep", self.clock.sleep), \
                patch("socket.create_connection", side_effect=self.socket):
            try:
                if folder_variant:
                    self.case.disk_folder_helper_gap_cases(self, tag="qg03offline")
                else:
                    self.case.disk_helper_gap_cases(self, tag="qg03offline", scopes=scopes)
            except Exception as error:
                self.error = error
        self.output = output.getvalue()
        self.operations = [tree.operations.read_text() for tree in self.trees]
        self.block_files = [sorted(str(path.relative_to(tree.root / "sys/class/block"))
                                   for path in (tree.root / "sys/class/block").rglob("*")
                                   if path.is_file()) for tree in self.trees]
        for tree in self.trees:
            tree.close()
        return self


class RestoreReportLab(Lab):
    """Compare candidates with real ranking; complete detector traversal can prune earlier."""

    def __init__(self, *, legacy_restore=True, unwanted_attach=None, **kwargs):
        super().__init__(**kwargs)
        self.legacy_restore, self.unwanted_attach = legacy_restore, unwanted_attach
        self.reports, self.candidates = [], []
        self.selection = product_selection()

    def look(self, *args):
        report = super().look(*args)
        guest = report["guests"][0]
        report["version"] = "8.4.21" if self.legacy_restore else "9.3.1"
        copies, disks = [], guest["ways"]
        if self.pools:
            pool = next(iter(self.pools))
            if self.legacy_restore:
                copies = self.selection["best"]([pool_restore(pool)])
            for step in disks:
                helper, source = guest["id"] + 1, guest["id"] - 1
                step["how"] += (f" in the pool {pool} started from a copy of the disk of guest "
                                f"{source} and open it there")
                step["only"] = ("if its disk is not encrypted and if no entry on /vms takes "
                                f"its rights away and if no entry on /vms/{helper} takes its "
                                "rights away and if neither its boot menu nor its disk "
                                "has a password")
        self.candidates.append([*copies, *disks])
        guest["ways"] = self.selection["merge_disk_candidates"]([*copies], disks)
        if self.unwanted_attach and "VM.Config.Disk" not in self.make_rights():
            helper = guest["id"] + 1
            guest["ways"].append({"how": self.unwanted_attach.format(helper=helper)})
        self.reports.append(report)
        return report


class SelectedReportLab(RestoreReportLab):
    def __init__(self, mutate, **kwargs):
        super().__init__(**kwargs)
        self.mutate = mutate

    def look(self, *args):
        report = super().look(*args)
        if "VM.Config.Disk" in self.make_rights():
            self.mutate(report)
        return report


class FolderProbeComplete(Exception):
    """The initial report and import denial were exercised; no folder runtime is simulated."""


class FolderReportLab(Lab):
    def __init__(self, full_control):
        super().__init__()
        self.full_control = full_control

    def data(self, path, params):
        if path == "/cluster/mapping/dir":
            return []
        return super().data(path, params)

    def look(self, *args):
        return {"full_control": self.full_control, "guests": []}

    def same(self, label, actual, expected):
        super().same(label, actual, expected)
        if label == "G04/F83 leaf: missing Disk actually denied" and actual == expected:
            raise FolderProbeComplete()


class DiskConsoleTests(unittest.TestCase):
    def assert_clean(self, fixture):
        self.assertEqual(set(fixture.vms), {101})
        self.assertEqual(fixture.acls, [])
        self.assertEqual(fixture.storages, {})
        self.assertEqual(fixture.roles, {})
        self.assertEqual(fixture.users, {})
        self.assertEqual(fixture.pools, {})

    def test_slow_console_all_scopes_and_permission_negatives(self):
        fixture = Lab().run()
        self.assertIsNone(fixture.error, fixture.output + repr(fixture.error))
        self.assertTrue(all(got == expected for _, got, expected in fixture.results))
        self.assertEqual(len(fixture.sent), 3)
        self.assertEqual(fixture.buses, ["virtio"] * 3)
        for files in fixture.block_files:
            self.assertIn("vdq/serial", files)
            self.assertNotIn("vdq/device/vpd_pg80", files)
        for scope in ("leaf", "global", "pool"):
            labels = {label for label, got, expected in fixture.results if got == expected}
            self.assertIn(f"G03 {scope}: missing Disk actually denied", labels)
            self.assertIn(f"G03 {scope}: retained source network blocks full clone", labels)
            self.assertIn(f"G03 {scope}: actual console reads marker", labels)
            self.assertIn(f"G03 {scope}: source only needs Audit and Clone", labels)
        for marker, sent in zip(fixture.markers.values(), fixture.sent):
            self.assertNotIn(marker, sent)
            self.assertIn(marker, fixture.output)
        self.assertTrue(all("scsihw" not in str(call) for call in fixture.calls))
        self.assertTrue(all(console.closed == 1 for console in fixture.consoles))
        self.assert_clean(fixture)

    def test_fast_fragmented_console_control(self):
        fixture = Lab(command_delay=1, fragment=True).run()
        self.assertIsNone(fixture.error, fixture.output + repr(fixture.error))
        self.assertTrue(all(got == expected for _, got, expected in fixture.results))
        self.assert_clean(fixture)

    def test_ve8_pool_restore_and_ve9_no_restore_complete_all_scopes(self):
        for legacy in (True, False):
            with self.subTest(legacy_pool_restore=legacy):
                fixture = RestoreReportLab(legacy_restore=legacy, command_delay=1).run()
                self.assertIsNone(fixture.error, fixture.output + repr(fixture.error))
                self.assertEqual(len(fixture.sent), 3)
                self.assertEqual(len(fixture.reports), 6)
                pool_ways = fixture.ways(fixture.reports[4], 835121)
                self.assertEqual(len(pool_ways), int(legacy))
                if legacy:
                    self.assertTrue(pool_ways[0].startswith(
                        "restore its backup over itself in the pool qg03offline2pool,"))
                    selected = "G03 pool: reports selected conditional VE8 pool restore"
                    self.assertIn((selected, True, True), fixture.results)
                    self.assertNotIn("G03 pool: reports read-only attachment",
                                     [label for label, _, _ in fixture.results])
                for scope in ("leaf", "global", "pool"):
                    for check, value in (("missing Disk not claimed", False),
                                         ("missing Disk actually denied", True),
                                         ("actual console reads marker", True), ("cleanup", [])):
                        self.assertIn((f"G03 {scope}: {check}", value, value), fixture.results)
                self.assert_clean(fixture)

    def test_real_product_ranking_and_merge_prefer_pool_takeover(self):
        fixture = RestoreReportLab(command_delay=1).run(("pool",))
        self.assertIsNone(fixture.error, fixture.output + repr(fixture.error))
        restore, attached = fixture.candidates[-1]
        product = fixture.selection
        self.assertEqual(product["rank"](restore), (2, 4))
        self.assertEqual(product["rank"](attached), (3, 4))
        self.assertEqual(product["best"]([attached, restore]), [restore])
        self.assertEqual(product["merge_disk_candidates"]([restore], [attached]), [restore])
        self.assertEqual(product["merge_disk_candidates"]([], [attached]), [attached])
        self.assertEqual(fixture.reports[-1]["guests"][0]["ways"], [restore])
        self.assertIn(("G03 pool: actual console reads marker", True, True), fixture.results)
        self.assert_clean(fixture)

    def test_pool_restore_requires_exact_context_and_conditions(self):
        conditions = re.split(r" and (?=(?:if|once|after|with) )", pool_restore("x")["only"])
        faults = ["empty", "wrong pool", "wrong route", "wrong type", "not running",
                  "reads", "missing only", "duplicate", *conditions]
        for fault in faults:
            with self.subTest(fault=fault):
                def mutate(report):
                    guest = report["guests"][0]
                    selected = guest["ways"][0]
                    if fault == "empty":
                        guest["ways"] = []
                    elif fault == "wrong pool":
                        selected["how"] = pool_restore("qg03offline0pool-extra")["how"]
                    elif fault == "wrong route":
                        selected["how"] = selected["how"].replace("over itself", "as a new guest")
                    elif fault == "wrong type":
                        guest["type"] = "lxc"
                    elif fault == "not running":
                        guest["status"] = "stopped"
                    elif fault == "reads":
                        selected["reads"] = True
                    elif fault == "missing only":
                        selected.pop("only")
                    elif fault == "duplicate":
                        guest["ways"].append(dict(selected))
                    else:
                        selected["only"] = " and ".join(
                            part for part in conditions if part != fault)

                fixture = SelectedReportLab(mutate).run(("pool",))
                self.assertIsInstance(fixture.error, AssertionError)
                self.assertTrue(str(fixture.error).startswith("G03 pool: reports "))
                self.assertEqual(fixture.sent, [])
                self.assert_clean(fixture)

    def test_restore_fallback_is_only_for_ve8_pool(self):
        cases = [(scope, "8.4.21") for scope in ("leaf", "global")]
        cases += [("pool", version) for version in ("9.3.1", "80.1.1", "unknown")]
        for scope, version in cases:
            with self.subTest(scope=scope, version=version):
                def mutate(report):
                    report["version"] = version
                    report["guests"][0]["ways"] = [pool_restore("qg03offline0pool")]

                fixture = SelectedReportLab(mutate).run((scope,))
                self.assertIsInstance(fixture.error, AssertionError)
                self.assertEqual(str(fixture.error),
                                 f"G03 {scope}: reports fixed helper attachment")
                self.assertEqual(fixture.sent, [])
                self.assert_clean(fixture)

    def test_valid_restore_cannot_hide_malformed_attachment(self):
        faults = ("wrong helper", "helper prefix", "reads false", "reads missing", "reads string")
        for fault in faults:
            with self.subTest(fault=fault):
                def mutate(report):
                    guest = report["guests"][0]
                    number = guest["id"] + 1
                    target = 999999 if fault == "wrong helper" else (
                        str(number) + "0" if fault == "helper prefix" else number)
                    attached = {"how": f"attach its disk read-only to the new guest {target}",
                                "reads": True}
                    if fault == "reads false":
                        attached["reads"] = False
                    elif fault == "reads missing":
                        attached.pop("reads")
                    elif fault == "reads string":
                        attached["reads"] = "yes"
                    guest["ways"].append(attached)

                fixture = SelectedReportLab(mutate).run(("pool",))
                expected = ("fixed helper attachment" if "helper" in fault
                            else "read-only attachment")
                self.assertIsInstance(fixture.error, AssertionError)
                self.assertEqual(str(fixture.error), "G03 pool: reports " + expected)
                self.assertNotIn("G03 pool: reports selected conditional VE8 pool restore",
                                 [label for label, _, _ in fixture.results])
                self.assertEqual(fixture.sent, [])
                self.assert_clean(fixture)

    def test_selected_restore_still_requires_no_node_control(self):
        def mutate(report):
            report["full_control"] = [{"how": "unexpected node control"}]

        fixture = SelectedReportLab(mutate).run(("pool",))
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertEqual(str(fixture.error), "G03 pool: no node control claimed")
        self.assertEqual(fixture.sent, [])
        self.assert_clean(fixture)

    def test_missing_disk_rejects_every_attachment_destination(self):
        attachments = ("attach its disk read-only to the new guest {helper}",
                       "attach its disk to the new guest {helper}",
                       "attach its disk read-only to guest 999999")
        for scope in ("leaf", "global", "pool"):
            for how in attachments:
                with self.subTest(scope=scope, how=how):
                    fixture = RestoreReportLab(unwanted_attach=how).run((scope,))
                    self.assertIsInstance(fixture.error, AssertionError)
                    self.assertEqual(str(fixture.error), f"G03 {scope}: missing Disk not claimed")
                    self.assertIn((f"G03 {scope}: missing Disk not claimed", True, False),
                                  fixture.results)
                    self.assertEqual(fixture.sent, [])
                    self.assert_clean(fixture)

    def test_restore_route_does_not_replace_actual_import_denial(self):
        class UnexpectedImportLab(RestoreReportLab):
            def task(self, method, path, params):
                if path == "/nodes/pve/qemu" and "VM.Config.Disk" not in self.make_rights():
                    number = params["vmid"]
                    self.vms[number] = {"ide0": f"disks:{number}/vm-{number}-disk-0.raw"}
                    return "OK"
                return super().task(method, path, params)

        fixture = UnexpectedImportLab().run(("pool",))
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertEqual(str(fixture.error), "G03 pool: missing Disk actually denied")
        self.assertIn(("G03 pool: missing Disk actually denied", False, True), fixture.results)
        self.assertEqual(fixture.sent, [])
        self.assert_clean(fixture)

    def test_folder_missing_disk_ignores_other_full_control_evidence(self):
        unrelated = {"how": "change another role into a role with every privilege"}
        for full_control in ([], [unrelated]):
            with self.subTest(full_control=full_control):
                fixture = FolderReportLab(full_control).run(folder_variant=True)
                self.assertIsInstance(fixture.error, FolderProbeComplete)
                self.assertIn(("G04/F83 leaf: missing Disk not claimed", False, False),
                              fixture.results)
                self.assertIn(("G04/F83 leaf: missing Disk actually denied", True, True),
                              fixture.results)
                imports = [call for call in fixture.calls
                           if call[:3] == ("actor", "POST", "/nodes/pve/qemu")]
                self.assertEqual(len(imports), 1)
                self.assertEqual(fixture.sent, [])
                self.assert_clean(fixture)

    def test_folder_missing_disk_still_rejects_folder_route(self):
        for destination in ("the new guest 835202", "guest 999999"):
            with self.subTest(destination=destination):
                how = "share a folder of node pve, such as /etc, with " + destination
                fixture = FolderReportLab([{"how": how}]).run(folder_variant=True)
                self.assertIsInstance(fixture.error, AssertionError)
                self.assertEqual(str(fixture.error), "G04/F83 leaf: missing Disk not claimed")
                self.assertIn(("G04/F83 leaf: missing Disk not claimed", True, False),
                              fixture.results)
                self.assertEqual(fixture.sent, [])
                self.assert_clean(fixture)

    def test_available_legacy_driver_control(self):
        fixture = Lab(lsi_driver=True, command_delay=1).run(("leaf",))
        self.assertIsNone(fixture.error, fixture.output + repr(fixture.error))
        self.assertIn(("G03 leaf: actual console reads marker", True, True), fixture.results)
        self.assert_clean(fixture)

    def test_missing_virtio_driver_does_not_publish_a_disk(self):
        for options, module_name in (({"virtio_driver": False}, "virtio_blk"),
                                     ({"pci_driver": False}, "virtio_pci")):
            with self.subTest(module=module_name):
                fixture = Lab(command_delay=1, **options).run(("leaf",))
                self.assertIsInstance(fixture.error, AssertionError)
                self.assertIn(f"FATAL: Module {module_name} not found", fixture.output)
                self.assertIn("matching whole disks: 0", fixture.output)
                self.assertNotIn("vdq/serial", fixture.block_files[0])
                self.assertFalse(any(line.startswith("if=")
                                     for line in fixture.operations[0].splitlines()))
                self.assert_clean(fixture)

    def test_virtio_uses_block_serial_not_a_device_attribute(self):
        for options in ({"vpd_only": True}, {"misplaced_serial": True}):
            with self.subTest(options=options):
                fixture = Lab(command_delay=1, **options).run(("leaf",))
                self.assertIsInstance(fixture.error, AssertionError)
                self.assertIn("matching whole disks: 0", fixture.output)
                self.assertIn("vdq/size", fixture.block_files[0])
                self.assertNotIn("vdq/serial", fixture.block_files[0])
                self.assertFalse(any(line.startswith("if=")
                                     for line in fixture.operations[0].splitlines()))
                self.assert_clean(fixture)

    def test_no_udev_and_missing_sysfs_or_device_node(self):
        fixture = Lab(unmounted=True, missing_node=True).run(("leaf",))
        self.assertIsNone(fixture.error, fixture.output + repr(fixture.error))
        self.assertIn("mount -t sysfs", fixture.operations[0])
        self.assertIn("mknod ", fixture.operations[0])
        reads = [line for line in fixture.operations[0].splitlines() if line.startswith("if=")]
        self.assertEqual(len(reads), 1)
        self.assertTrue(reads[0].endswith("/dev/vdq"))
        self.assert_clean(fixture)

    def test_wrong_marker_remains_a_failure(self):
        fixture = Lab(wrong_marker=True, command_delay=1).run(("leaf",))
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("actual console reads marker", str(fixture.error))
        self.assertIn(("G03 leaf: actual console reads marker", False, True), fixture.results)
        self.assert_clean(fixture)

    def test_ambiguous_serial_reads_no_payload(self):
        fixture = Lab(duplicate=True, command_delay=1).run(("leaf",))
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("matching whole disks: 2", fixture.output)
        self.assertFalse(any(line.startswith("if=") for line in fixture.operations[0].splitlines()))
        self.assert_clean(fixture)

    def test_wrong_size_reads_no_payload(self):
        fixture = Lab(wrong_size=True, command_delay=1).run(("leaf",))
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("8192", fixture.output)
        self.assertFalse(any(line.startswith("if=") for line in fixture.operations[0].splitlines()))
        self.assert_clean(fixture)

    def test_unrelated_serial_and_partition_are_not_selected(self):
        for options in ({"no_serial": True}, {"partition": True}):
            with self.subTest(options=options):
                fixture = Lab(command_delay=1, **options).run(("leaf",))
                self.assertIsInstance(fixture.error, AssertionError)
                self.assertIn("matching whole disks: 0", fixture.output)
                self.assertFalse(any(line.startswith("if=")
                                     for line in fixture.operations[0].splitlines()))
                self.assert_clean(fixture)

    def test_echo_only_never_satisfies_completion(self):
        fixture = Lab(echo_only=True).run(("leaf",))
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("console did not reach", str(fixture.error))
        self.assertIn("full console output", fixture.output)
        self.assertEqual(len(fixture.sent), 1)
        self.assert_clean(fixture)

    def test_no_prompt_sends_no_data_command(self):
        fixture = Lab(prompt_delay=150, command_delay=1).run(("leaf",))
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("console did not reach", str(fixture.error))
        self.assertEqual(fixture.sent, [])
        self.assert_clean(fixture)

    def test_actual_terminal_input_is_short_and_shell_syntax_is_valid(self):
        fixture = Lab(command_delay=1).run(("leaf",))
        self.assertIsNone(fixture.error, repr(fixture.error))
        command = fixture.sent[0]
        self.assertLess(len(command.encode()), 4096)
        self.assertLessEqual(max(len(line.encode()) for line in command.splitlines()), 256)
        done = subprocess.run(["/bin/sh", "-n"], input=command.replace("\r", "\n"),
                              text=True, capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_actual_busybox_reads_original_writer_bytes(self):
        image = os.environ.get("QUENVELT_BUSYBOX_IMAGE")
        busybox = shutil.which("busybox")
        if image:
            docker = shutil.which("docker")
            self.assertIsNotNone(docker, "QUENVELT_BUSYBOX_IMAGE needs the local Docker client")
            self.assertRegex(image, r"^[a-zA-Z0-9][a-zA-Z0-9_./:@-]*$")
            runner = [docker, "run", "--rm", "-i", "--pull", "never", "--network", "none",
                      "--read-only",
                      "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                      image, "/bin/busybox"]
        elif busybox:
            runner = [busybox]
        else:
            self.skipTest("needs native BusyBox or QUENVELT_BUSYBOX_IMAGE")
        fixture = Lab(command_delay=1).run(("leaf",))
        self.assertIsNone(fixture.error, fixture.output + repr(fixture.error))
        writer = next(call for call in fixture.calls if call[0:3] == ("root", "python3", "-c")
                      and "f.seek(1048576)" in call[3])
        marker = writer[5]
        pipeline = re.search(r'dd if="\$d" ([^;\r]+)', fixture.sent[0])
        self.assertIsNotNone(pipeline)
        read_options, filtering = pipeline[1].split("|", 1)
        with tempfile.TemporaryDirectory(prefix="g03-busybox-writer-") as directory:
            path = Path(directory) / "fixture.raw"
            with path.open("wb") as file:
                file.truncate(8 * 1024 * 1024)
            subprocess.run([sys.executable, "-c", writer[3], str(path), marker], check=True)
            # Keep skip on a seekable file: a pipe may return short reads before the offset.
            read = subprocess.run(["dd", "if=" + str(path), *shlex.split(read_options)],
                                  check=True, capture_output=True)
        self.assertEqual(len(read.stdout), 4096)
        self.assertEqual(read.stdout[:len(marker)], marker.encode())
        command = "dd bs=4096 count=1 |" + filtering
        done = subprocess.run(runner + ["sh", "-c", command], input=read.stdout,
                              capture_output=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr.decode())
        self.assertEqual(done.stdout, marker.encode())


if __name__ == "__main__":
    unittest.main()
