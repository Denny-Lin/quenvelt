"""Execute memory API fixtures and generated guest shell; no PVE or ZFS calls.

GAP_REASSIGNMENT_REVISION selects a git revision of the implementation for a before/after
check. The test definitions stay unchanged; only the loaded subject changes.
Guest shell uses temporary sysfs data and harmless stand-ins for block devices and tools.
"""
import ast
import contextlib
import copy
import io
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
REVISION = os.environ.get("GAP_REASSIGNMENT_REVISION")
SOURCE = (subprocess.check_output(
    ["git", "show", f"{REVISION}:lab/gap_reassignment.py"], cwd=HERE.parent, text=True)
    if REVISION else (HERE / "gap_reassignment.py").read_text())
SUBJECT = types.ModuleType("gap_reassignment_under_test")
exec(compile(SOURCE, "gap_reassignment.py", "exec"), SUBJECT.__dict__)
TREE = ast.parse(SOURCE)
NONCE = "0123456789abcdef"
STORAGE = "reassign" + NONCE
DIRECTORY = "/var/tmp/" + STORAGE
MOUNTPOINT = DIRECTORY + "/mount"
BACKING = DIRECTORY + "/pool.img"


class MemoryZfs:
    """Model mountpoint inheritance and exclusive cleanup, not PVE implementation details."""

    def __init__(self):
        self.directories = {"/var/tmp"}
        self.files = {}
        self.pools = {}
        self.events = []
        self.fail_after_pool_create = False
        self.remove_mountpoint_on_destroy = False

    def node(self, command):
        args = shlex.split(command)
        self.events.append(tuple(args))
        if args[0] == "mkdir":
            target = args[-1]
            if target in self.directories or target in self.files:
                raise FileExistsError(target)
            self.directories.add(target)
        elif args[0] == "truncate":
            self.files[args[-1]] = "owned backing file"
        elif args[:2] == ["modprobe", "zfs"]:
            pass
        elif args[:2] == ["zpool", "create"]:
            pool, backing = args[-2:]
            if pool in self.pools:
                raise RuntimeError("pool already exists")
            mountpoint = args[args.index("-m") + 1]
            self.pools[pool] = dict(mountpoint=mountpoint, backing=backing)
            if self.fail_after_pool_create:
                raise RuntimeError("failure after pool was created")
        elif args[:2] == ["zfs", "get"]:
            prop, pool = args[-2:]
            mountpoint = self.pools[pool]["mountpoint"]
            if prop == "mountpoint":
                return mountpoint + "\n"
            if prop == "mounted":
                return "yes\n" if mountpoint.startswith("/") else "no\n"
            raise AssertionError(("unexpected property", args))
        elif args[:2] == ["zpool", "status"]:
            pool = args[-1]
            return f"  {pool} ONLINE\n    {self.pools[pool]['backing']} ONLINE 0 0 0\n"
        elif args[:2] == ["zpool", "destroy"]:
            pool = self.pools.pop(args[-1])
            if self.remove_mountpoint_on_destroy:
                self.directories.discard(pool["mountpoint"])
        elif args[0] == "python3":
            # The only Python command in the wrapper removes an empty mount directory.
            # No command text is executed by this fake node.
            if "p.rmdir() if p.exists() else None" not in args[2]:
                raise AssertionError(("unexpected fixture command", args))
            if args[-1] in self.directories:
                self.rmdir(args[-1])
        elif args[:2] == ["rm", "-f"]:
            self.files.pop(args[-1], None)
        elif args[0] == "rmdir":
            self.rmdir(args[-1])
        else:
            raise AssertionError(("unexpected node command", args))
        return ""

    def rmdir(self, target):
        if target not in self.directories:
            raise FileNotFoundError(target)
        if any(path.startswith(target + "/") for path in set(self.files) | self.directories):
            raise OSError("directory not empty")
        self.directories.remove(target)


class MemoryPve:
    """A CT dataset inherits its ZFS parent mountpoint; PVE's path must agree with it."""

    def __init__(self, zfs):
        self.zfs = zfs
        self.storage = {}
        self.guests = {102: {"name": "existing-qemu"}, 200: {"hostname": "existing-container"}}
        self.original_guests = copy.deepcopy(self.guests)
        self.volumes = {}
        self.calls = []
        self.child_mountpoints = []

    def __call__(self, method, endpoint, /, **params):
        self.calls.append((method, endpoint, params))
        if endpoint == "/storage" and method == "GET":
            return 200, [{"storage": name, **cfg} for name, cfg in self.storage.items()]
        if endpoint == "/storage" and method == "POST":
            cfg = dict(params)
            name = cfg.pop("storage")
            cfg.setdefault("mountpoint", self.zfs.pools[name]["mountpoint"])
            self.storage[name] = cfg
            return 200, None
        if endpoint.startswith("/storage/"):
            name = endpoint.rsplit("/", 1)[1]
            if method == "DELETE":
                self.storage.pop(name)
                return 200, None
            return 200, dict(self.storage[name])
        if endpoint == "/cluster/resources":
            return 200, [{"vmid": number, "node": "pve", "status": "stopped", **cfg}
                         for number, cfg in self.guests.items()]
        if endpoint == "/cluster/nextid":
            if params["vmid"] in self.guests:
                return 400, "occupied"
            return 200, str(params["vmid"])
        if endpoint == "/nodes/pve/storage/local/content":
            return 200, [{"volid": "local:vztmpl/fixture-amd64.tar.gz"}]
        if endpoint.endswith("/status"):
            return 200, {"active": 1}
        if endpoint.endswith("/content"):
            return 200, list(self.volumes.values())
        if endpoint.endswith("/config"):
            return 200, dict(self.guests[int(endpoint.split("/")[-2])])
        raise AssertionError(("unexpected API", method, endpoint, params))

    def task(self, method, endpoint, /, **params):
        self.calls.append((method, endpoint, params))
        if method == "POST" and endpoint == "/nodes/pve/lxc":
            number = params["vmid"]
            self.guests[number] = {k: params[k] for k in ("hostname", "description")}
            # PVE writes the label as a config comment; parse_pct_config appends one LF.
            self.guests[number]["description"] += "\n"
            store = params["rootfs"].split(":")[0]
            parent = self.zfs.pools[store]["mountpoint"]
            self.volumes[number] = {"volid": f"{store}:subvol-{number}-disk-0"}
            self.guests[number]["rootfs"] = self.volumes[number]["volid"] + ",size=1G"
            # This independently represents OpenZFS inheritance: a child of 'none' has no
            # mountpoint. Merely setting PVE's storage mountpoint cannot mount that child.
            if parent in ("none", "legacy") or not parent.startswith("/"):
                return f"cannot mount '{store}/subvol-{number}-disk-0': no mountpoint set"
            actual = parent + f"/subvol-{number}-disk-0"
            expected = self.storage[store]["mountpoint"] + f"/subvol-{number}-disk-0"
            if actual != expected:
                return "PVE and ZFS dataset paths disagree"
            self.child_mountpoints.append(actual)
            return "OK"
        if method == "DELETE" and endpoint.startswith("/nodes/pve/lxc/"):
            number = int(endpoint.rsplit("/", 1)[1])
            if number in self.original_guests:
                raise AssertionError("attempt to delete an existing seed")
            self.guests.pop(number)
            self.volumes.pop(number, None)
            return "OK"
        raise AssertionError(("unexpected task", method, endpoint, params))


class StorageWrapperTests(unittest.TestCase):
    def setUp(self):
        self.node = MemoryZfs()
        self.api = MemoryPve(self.node)
        self.received = []

    def run_wrapper(self, change=None, **options):
        def core(lab, root, **given):
            self.received.append(given)
            if change:
                change(lab, root)
            return [{"case": "fixture reaches reassignment cases"}]
        with mock.patch.object(SUBJECT.secrets, "token_hex", return_value=NONCE), \
                mock.patch.object(SUBJECT, "disk_reassignment_gap_cases", side_effect=core), \
                contextlib.redirect_stdout(io.StringIO()):
            return SUBJECT.disk_reassignment_with_storage(
                self.node, self.api, qemu_seed=102, **options)

    def test_new_container_dataset_inherits_a_real_private_mountpoint(self):
        self.assertEqual(self.run_wrapper(), [{"case": "fixture reaches reassignment cases"}])
        self.assertEqual(self.api.child_mountpoints, [MOUNTPOINT + "/subvol-976-disk-0"])
        self.assertEqual(self.received[0]["lxc_seed"], 976)
        self.assertEqual(self.received[0]["lxc_storage"], STORAGE)
        self.assertEqual(self.api.guests, self.api.original_guests)
        self.assertFalse(self.api.storage or self.node.pools or self.node.files)
        self.assertEqual(self.node.directories, {"/var/tmp"})

    def test_zfs_may_already_remove_empty_mountpoint_on_destroy(self):
        self.node.remove_mountpoint_on_destroy = True
        self.run_wrapper()
        self.assertEqual(self.node.directories, {"/var/tmp"})

    def test_existing_seed_is_never_created_changed_or_destroyed(self):
        self.run_wrapper(lxc_seed=200)
        self.assertEqual(self.api.guests, self.api.original_guests)
        self.assertFalse(any(method in ("POST", "PUT", "DELETE") and "/lxc" in path
                             for method, path, _ in self.api.calls))

    def test_core_failure_still_cleans_only_new_fixture(self):
        def failure(*_):
            raise RuntimeError("core fixture failure")
        with self.assertRaisesRegex(RuntimeError, "core fixture failure"):
            self.run_wrapper(failure)
        self.assertEqual(self.api.guests, self.api.original_guests)
        self.assertFalse(self.api.storage or self.node.pools or self.node.files)

    def test_partial_pool_create_retains_its_backing_file(self):
        self.node.fail_after_pool_create = True
        with self.assertRaises(Exception):
            self.run_wrapper()
        self.assertIn(BACKING, self.node.files)
        self.assertIn(STORAGE, self.node.pools)
        self.assertFalse(any(cmd[:2] == ("zpool", "destroy") for cmd in self.node.events))

    def test_changed_mountpoint_is_not_destroyed(self):
        def changed(lab, _):
            lab.pools[STORAGE]["mountpoint"] = "/existing/foreign"
        with self.assertRaisesRegex(AssertionError, "mountpoint changed"):
            self.run_wrapper(changed)
        self.assertIn(BACKING, self.node.files)
        self.assertIn(STORAGE, self.api.storage)
        self.assertFalse(any(cmd[:2] == ("zpool", "destroy") for cmd in self.node.events))

    def test_changed_storage_mountpoint_is_not_removed(self):
        def changed(_, root):
            root.storage[STORAGE]["mountpoint"] = "/existing/foreign"
        with self.assertRaisesRegex(AssertionError, "storage ownership changed"):
            self.run_wrapper(changed)
        self.assertIn(BACKING, self.node.files)
        self.assertIn(STORAGE, self.api.storage)

    def test_changed_pool_vdev_is_not_destroyed(self):
        def changed(lab, _):
            lab.pools[STORAGE]["backing"] = "/existing/foreign.img"
        with self.assertRaisesRegex(AssertionError, "pool topology changed"):
            self.run_wrapper(changed)
        self.assertIn(BACKING, self.node.files)
        self.assertFalse(any(cmd[:2] == ("zpool", "destroy") for cmd in self.node.events))

    def test_existing_storage_blocks_before_any_node_write(self):
        self.api.storage[STORAGE] = {"type": "zfspool", "pool": "existing"}
        with self.assertRaisesRegex(AssertionError, "occupied"):
            self.run_wrapper()
        self.assertFalse(self.node.events)

    def test_existing_directory_is_left_untouched(self):
        self.node.directories.add(DIRECTORY)
        self.node.files[DIRECTORY + "/existing"] = "original"
        with self.assertRaises(FileExistsError):
            self.run_wrapper()
        self.assertEqual(self.node.files, {DIRECTORY + "/existing": "original"})

    def test_seed_description_accepts_only_original_or_single_trailing_lf(self):
        label = "reassignment-seed-" + NONCE
        for description in (label, label + "\n"):
            with self.subTest(description=description):
                self.setUp()
                self.run_wrapper(lambda _, root: root.guests[976].update(
                    description=description))
                self.assertEqual(self.api.guests, self.api.original_guests)

    def test_changed_seed_description_is_not_stripped_or_deleted(self):
        label = "reassignment-seed-" + NONCE
        for description in (" " + label, label + " ", label + "\n\n", label + "\r\n",
                            label + "\nforeign", "foreign", None):
            with self.subTest(description=description):
                self.setUp()
                with self.assertRaisesRegex(AssertionError, "seed ownership changed"):
                    self.run_wrapper(lambda _, root: root.guests[976].update(
                        description=description))
                self.assertIn(976, self.api.guests)
                self.assertIn(BACKING, self.node.files)

    def test_changed_seed_hostname_is_not_deleted_even_with_original_description(self):
        with self.assertRaisesRegex(AssertionError, "seed ownership changed"):
            self.run_wrapper(lambda _, root: root.guests[976].update(hostname="foreign"))
        self.assertIn(976, self.api.guests)
        self.assertIn(BACKING, self.node.files)

    def test_changed_seed_rootfs_is_not_deleted_even_with_original_labels(self):
        volumes = ("foreign:subvol-976-disk-0", f"{STORAGE}:subvol-975-disk-0",
                   f"{STORAGE}:subvol-9760-disk-0", f"{STORAGE}2:subvol-976-disk-0",
                   f"{STORAGE}:subvol-976-disk-0/foreign", "/existing/host-folder", "")
        for volume in volumes:
            with self.subTest(volume=volume):
                self.setUp()
                with self.assertRaisesRegex(AssertionError, "rootfs ownership changed"):
                    self.run_wrapper(lambda _, root: root.guests[976].update(
                        rootfs=volume, description="reassignment-seed-" + NONCE))
                self.assertIn(976, self.api.guests)
                self.assertIn(BACKING, self.node.files)


def actual_function(name, namespace):
    """Compile the actual nested helper, unchanged, to exercise Python argument binding."""
    definition = next(n for n in ast.walk(TREE)
                      if isinstance(n, ast.FunctionDef) and n.name == name)
    code = ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(definition)], type_ignores=[]))
    exec(compile(code, "gap_reassignment.py", "exec"), namespace)
    return namespace[name]


class ForwardingTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        def client(method, endpoint, /, **params):
            self.calls.append((method, endpoint, params))
            if endpoint.endswith("/status"):
                return 200, {"status": "stopped", "exitstatus": "OK"}
            if method == "POST" and endpoint.endswith("/move_disk"):
                return 200, "UPID:two:1:2:3:move:970:fixture:"
            return 200, {"accepted": True}
        self.client = client
        self.ns = {**SUBJECT.__dict__, "root": client, "actor": client, "username": "fixture@pve",
                   "roles": {"Source": "FixtureSource"}, "acl_paths": [], "cleanup_errors": [],
                   "storage": "fixture"}
        actual_function("call", self.ns)

    def test_actual_grant_forwards_acl_payload_path(self):
        actual_function("grant", self.ns)("/vms/970", "Source")
        self.assertEqual(self.calls[-1], ("PUT", "/access/acl", {
            "path": "/vms/970", "users": "fixture@pve", "roles": "FixtureSource", "propagate": 0}))
        self.assertEqual(self.ns["acl_paths"], [("/vms/970", "FixtureSource")])

    def test_actual_permission_query_forwards_path_filter(self):
        statement = next(n for n in ast.walk(TREE) if isinstance(n, ast.Assign)
                         and any(isinstance(t, ast.Name) and t.id == "storage_rights"
                                 for t in n.targets))
        code = ast.fix_missing_locations(ast.Module(
            body=[copy.deepcopy(statement)], type_ignores=[]))
        exec(compile(code, "gap_reassignment.py", "exec"), self.ns)
        self.assertEqual(self.calls[-1],
                         ("GET", "/access/permissions", {"path": "/storage/fixture"}))

    def test_actual_cleanup_forwards_delete_acl_path(self):
        self.ns["acl_paths"] = [("/vms/970", "FixtureSource")]
        loop = next(n for n in ast.walk(TREE) if isinstance(n, ast.For)
                    and isinstance(n.target, ast.Tuple)
                    and [t.id for t in n.target.elts if isinstance(t, ast.Name)]
                    == ["path", "role"])
        code = ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(loop)], type_ignores=[]))
        exec(compile(code, "gap_reassignment.py", "exec"), self.ns)
        self.assertEqual(self.ns["cleanup_errors"], [])
        self.assertEqual(self.calls[-1], ("PUT", "/access/acl", {
            "path": "/vms/970", "users": "fixture@pve", "roles": "FixtureSource", "delete": 1}))

    def test_wrapper_api_keeps_route_and_payload_path_distinct(self):
        actual_function("api", self.ns)("POST", "/storage", path="/private/fixture")
        self.assertEqual(self.calls[-1], ("POST", "/storage", {"path": "/private/fixture"}))

    def test_task_preserves_payload_path_and_polls_upid_node(self):
        actual_function("task", self.ns)(self.client, "POST", "/nodes/pve/qemu/970/move_disk",
                                        path="payload")
        self.assertEqual(self.calls[0][2], {"path": "payload"})
        self.assertTrue(self.calls[-1][1].startswith("/nodes/two/tasks/"))


@unittest.skipUnless(hasattr(SUBJECT, "guest_tools_preflight"),
                     "diagnostics are absent in baseline")
class GuestPrerequisiteTests(unittest.TestCase):
    def shell(self, tools, wanted, device=None):
        with tempfile.TemporaryDirectory() as directory:
            for tool in tools:
                path = Path(directory) / tool
                path.write_text("#!/bin/sh\nexit 99\n")  # discovery must not execute these tools
                path.chmod(0o700)
            script = SUBJECT.guest_tools_preflight(*wanted, device=device) + "printf ready"
            return subprocess.run(["/bin/sh"], input=script, text=True, capture_output=True,
                                  env={"PATH": directory}, timeout=5)

    def test_missing_tool_stops_before_any_format_or_mount(self):
        result = self.shell(["blkid"], ["blkid", "mkfs.ext4", "mount"])
        self.assertEqual(result.returncode, 78)
        self.assertIn("fixture prerequisite missing: guest tool mkfs.ext4", result.stderr)
        self.assertNotIn("ready", result.stdout)

    def test_missing_serialized_device_is_reported_without_guessing(self):
        result = self.shell(["sha256sum", "mount"], ["sha256sum", "mount"],
                            device="/no-such-fixture-device-528315")
        self.assertEqual(result.returncode, 78)
        self.assertIn("unique data block device /no-such-fixture-device-528315", result.stderr)
        self.assertIn("no other disk was selected", result.stderr)
        self.assertNotIn("ready", result.stdout)

    def test_present_tools_are_only_discovered_not_executed(self):
        result = self.shell(["sha256sum", "mount", "umount"], ["sha256sum", "mount", "umount"])
        self.assertEqual((result.returncode, result.stdout), (0, "ready"))


class GuestDiskScriptTests(unittest.TestCase):
    """Run the actual generated setup through format selection, with no real block writes."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.sysfs = self.directory / "sys" / "class" / "block"
        self.devices = self.directory / "dev"
        self.bin = self.directory / "bin"
        for path in (self.sysfs, self.devices, self.bin):
            path.mkdir(parents=True)
        self.serial = "data0123456789ab"
        self.format_log = self.directory / "format.log"
        self.mount_log = self.directory / "mount.log"
        # A format request is recorded then stops the shell. No format, mount, directory
        # creation, or marker write runs. Only the block-special-file test is substituted.
        commands = {
            "blkid": "exit 2\n",
            "mkfs.ext4": 'printf "%s\\n" "$@" > "$FIXTURE_FORMAT_LOG"\nexit 86\n',
            "mount": 'printf "%s\\n" "$@" > "$FIXTURE_MOUNT_LOG"\nexit 87\n',
            "sleep": "exit 0\n", "mkdir": "exit 0\n",
            "sha256sum": "exit 99\n", "umount": "exit 99\n", "sync": "exit 99\n",
        }
        for command, body in commands.items():
            path = self.bin / command
            path.write_text("#!/bin/sh\n" + body)
            path.chmod(0o700)
        self.prefix = '''
test() {
    if [ "$#" -eq 2 ] && [ "$1" = -b ]; then
        case "$2" in "$FIXTURE_DEVICES"/*) [ -f "$2" ] ;; *) return 1 ;; esac
    else
        command test "$@"
    fi
}
'''

    def disk(self, name, address="2:0:0:30", *, sectors=2097152, vendor="QEMU    ",
             model="QEMU HARDDISK   ", kind=0, serial=None, partition=False):
        scsi = self.directory / "sys" / "devices" / name / address
        block = scsi / "block" / name
        block.mkdir(parents=True)
        (block / "device").symlink_to(scsi, target_is_directory=True)
        (block / "size").write_text(str(sectors) + "\n")
        if partition:
            (block / "partition").write_text("1\n")
        for key, value in (("vendor", vendor), ("model", model), ("type", kind)):
            (scsi / key).write_text(str(value) + "\n")
        if serial is not None:
            (scsi / "serial").write_text(serial + "\n")
        (self.sysfs / name).symlink_to(block, target_is_directory=True)
        (self.devices / name).write_text("fake block device; never formatted")
        return block

    def generated(self, name):
        namespace = {**SUBJECT.__dict__, "serial": self.serial, "marker": "unused-marker",
                     "device": str(self.devices / "disk" / "by-id" / self.serial)}
        if hasattr(SUBJECT, "guest_fixture_disk"):
            namespace["guest_fixture_disk"] = lambda serial: SUBJECT.guest_fixture_disk(
                serial, sysfs=str(self.sysfs), devices=str(self.devices), attempts=2)
        statement = next(n for n in ast.walk(TREE) if isinstance(n, ast.Assign)
                         and any(isinstance(t, ast.Name) and t.id == name for t in n.targets))
        code = ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(statement)],
                                                   type_ignores=[]))
        exec(compile(code, "gap_reassignment.py", "exec"), namespace)
        return namespace[name]

    def run_script(self, name="setup"):
        return subprocess.run(["/bin/sh"], input=self.prefix + self.generated(name), text=True,
                              capture_output=True, timeout=5, env={
                                  "PATH": str(self.bin), "FIXTURE_DEVICES": str(self.devices),
                                  "FIXTURE_FORMAT_LOG": str(self.format_log),
                                  "FIXTURE_MOUNT_LOG": str(self.mount_log)})

    def assert_rejected(self, diagnostic):
        result = self.run_script()
        self.assertEqual(result.returncode, 78, result.stderr)
        self.assertIn(diagnostic, result.stderr)
        self.assertFalse(self.format_log.exists())
        self.assertFalse(self.mount_log.exists())

    def test_no_udev_selects_scsi30_and_never_root_disk(self):
        self.disk("sda", "2:0:0:0")
        self.disk("sdb")
        result = self.run_script()
        self.assertEqual(result.returncode, 86, result.stderr)
        self.assertEqual(self.format_log.read_text(), f"-q\n{self.devices}/sdb\n")
        self.assertFalse((self.devices / "disk" / "by-id").exists())

    def test_both_new_clones_get_the_expected_controller_before_start(self):
        branch = next(n for n in ast.walk(TREE) if isinstance(n, ast.If)
                      and any(isinstance(s, ast.Assign) and any(
                          isinstance(t, ast.Name) and t.id == "setup" for t in s.targets)
                              for s in n.body))
        calls = []
        def stop_before_start(*_):
            raise InterruptedError("captured pre-start configuration")
        namespace = {**SUBJECT.__dict__, "root": object(), "source_base": "/qemu/970",
                     "target_base": "/qemu/971", "storage": "private", "source_slot": "scsi30",
                     "serial": self.serial, "task": stop_before_start,
                     "call": lambda *args, **params: calls.append((args[2], params))}
        code = ast.fix_missing_locations(ast.Module(body=copy.deepcopy(branch.body),
                                                   type_ignores=[]))
        with self.assertRaises(InterruptedError):
            exec(compile(code, "gap_reassignment.py", "exec"), namespace)
        self.assertEqual([path for path, _ in calls], ["/qemu/970/config", "/qemu/971/config"])
        self.assertEqual([params.get("scsihw") for _, params in calls],
                         ["virtio-scsi-pci", "virtio-scsi-pci"])
        self.assertEqual(calls[0][1]["scsi30"],
                         "private:1,format=qcow2,serial=" + self.serial)

    def test_kernel_disk_name_and_host_number_are_not_assumed(self):
        self.disk("sda", "17:0:0:30")
        self.disk("sdb", "17:0:0:0")
        result = self.run_script()
        self.assertEqual(result.returncode, 86, result.stderr)
        self.assertEqual(self.format_log.read_text(), f"-q\n{self.devices}/sda\n")

    def test_post_move_read_resolves_target_names_again(self):
        self.disk("sda", "6:0:0:30", serial=self.serial)
        self.disk("sdb", "6:0:0:0")
        result = self.run_script("read")
        self.assertEqual(result.returncode, 87, result.stderr)
        self.assertEqual(self.mount_log.read_text(),
                         f"-o\nro\n{self.devices}/sda\n/reassign-read\n")
        self.assertFalse(self.format_log.exists())

    def test_ambiguous_lun_is_rejected_even_if_only_one_has_matching_serial(self):
        self.disk("sdb", "2:0:0:30", serial=self.serial)
        self.disk("sdc", "3:0:0:30", serial="foreign")
        self.assert_rejected("ambiguous SCSI address")

    def test_wrong_target_or_lun_or_malformed_host_is_not_selected(self):
        for index, address in enumerate(("2:0:1:30", "2:1:0:30", "2:0:0:3",
                                         "2:0:0:300", "bad:0:0:30", "2:1:0:0:30")):
            self.disk("sd" + chr(97 + index), address)
        self.assert_rejected("no unique block device")

    def test_partition_is_never_selected(self):
        self.disk("sdb1", partition=True)
        self.assert_rejected("no unique block device")

    def test_wrong_vendor_is_rejected(self):
        self.disk("sdb", vendor="foreign")
        self.assert_rejected("unexpected vendor")

    def test_wrong_model_is_rejected(self):
        self.disk("sdb", model="QEMU CD-ROM")
        self.assert_rejected("unexpected model")

    def test_not_a_direct_access_disk_is_rejected(self):
        self.disk("sdb", kind=5)
        self.assert_rejected("not a direct-access disk")

    def test_wrong_size_is_rejected(self):
        self.disk("sdb", sectors=4194304)
        self.assert_rejected("not the fresh 1 GiB disk")

    def test_optional_serial_mismatch_is_rejected(self):
        self.disk("sdb", serial="foreign")
        self.assert_rejected("serial does not match")

    def test_missing_sysfs_metadata_does_not_allow_format(self):
        block = self.disk("sdb")
        (block / "device" / "model").unlink()
        self.assert_rejected("missing model")

    def test_missing_device_node_does_not_allow_format(self):
        self.disk("sdb")
        (self.devices / "sdb").unlink()
        self.assert_rejected("no unique block device")

    def test_missing_required_tool_prevents_format(self):
        self.disk("sdb")
        (self.bin / "mkfs.ext4").unlink()
        self.assert_rejected("guest tool mkfs.ext4")

    def test_missing_wait_tool_is_reported_before_selection(self):
        self.disk("sdb")
        (self.bin / "sleep").unlink()
        self.assert_rejected("guest tool sleep")


class CloneCleanupDescriptionTests(unittest.TestCase):
    def test_actual_cleanup_loop_preserves_labels_and_accepts_pve_single_lf(self):
        label = "reassignment-fixture-owned"
        loop = next(n for n in ast.walk(TREE) if isinstance(n, ast.For)
                    and isinstance(n.target, ast.Tuple)
                    and [t.id for t in n.target.elts if isinstance(t, ast.Name)]
                    == ["kind", "number", "at", "expected_name"])
        code = ast.fix_missing_locations(ast.Module(body=[copy.deepcopy(loop)], type_ignores=[]))
        for kind in ("qemu", "lxc"):
            for description, passed in ((label, True), (label + "\n", True),
                                        (label + "\n\n", False), (label + " ", False),
                                        (label + "\nforeign", False)):
                with self.subTest(kind=kind, description=description):
                    calls = []
                    namespace = {**SUBJECT.__dict__, "label": label, "root": object(),
                                 "created": [(kind, 970, "pve", label + "-970")],
                                 "cleanup_errors": [], "rows": lambda: [{"vmid": 970}],
                                 "config": lambda *_: {
                                     "name" if kind == "qemu" else "hostname": label + "-970",
                                     "description": description},
                                 "task": lambda *args, **kwargs: calls.append((args, kwargs))}
                    exec(compile(code, "gap_reassignment.py", "exec"), namespace)
                    self.assertEqual(not namespace["cleanup_errors"], passed)
                    self.assertEqual(bool(calls), passed)


if __name__ == "__main__":
    unittest.main()
