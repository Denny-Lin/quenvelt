"""Offline console and status-cache regressions; never import the lab runner.

Run with python -m unittest discover -s lab -p test_gap_console_state.py -v.
QUENVELT_LAB_TEST_REF can select an older git revision for a before/after check.
Only selected definitions are loaded, and every API, socket and clock is simulated.
"""

import ast
import base64
import contextlib
import heapq
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import time
import unittest
from unittest.mock import patch
import urllib.parse


HERE = Path(__file__).resolve().parent


def definitions():
    reference = os.environ.get("QUENVELT_LAB_TEST_REF")
    source = subprocess.check_output(
        ["git", "show", f"{reference}:lab/check.py"], cwd=HERE, text=True
    ) if reference else (HERE / "check.py").read_text()
    wanted = {"Client", "settle", "ways", "_access_gap_stopped",
              "boot_an_already_attached_cd", "complementary_guest_permissions"}
    tree = ast.parse(source)
    tree.body = [item for item in tree.body
                 if isinstance(item, (ast.FunctionDef, ast.ClassDef)) and item.name in wanted]
    namespace = {"base64": base64, "json": json, "os": os, "re": re, "struct": struct,
                 "time": time, "urllib": urllib, "HOST": "offline.invalid", "PORT": 1,
                 "ROOT": ("root@pam!fixture", "unused")}
    exec(compile(tree, str(HERE / "check.py"), "exec"), namespace)
    return namespace


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def read(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class Fixture:
    def __init__(self):
        self.clock = Clock()
        self.ns = definitions()
        self.results, self.calls, self.looks = [], [], []
        self.cleaned = False
        shell_client = self.ns["Client"]
        fixture = self

        class Client(shell_client):
            def __init__(self, user, secret):
                self.user, self.secret, self.head = user, secret, {}

            def __call__(self, method, path, /, **params):
                fixture.calls.append((self.user, method, path, params))
                return fixture.api(self, method, path, params)

            def task(self, method, path, /, **params):
                fixture.calls.append((self.user, method, path, params))
                return fixture.task(self, method, path, params)

        self.ns.update(Client=Client, same=self.same, look=self.look)

    def same(self, label, actual, expected):
        self.results.append((label, actual, expected))

    @property
    def wrong(self):
        return [item for item in self.results if item[1] != item[2]]

    def run(self, name):
        output = io.StringIO()
        error = None
        with contextlib.redirect_stdout(output), \
                patch.object(time, "time", self.clock.read), \
                patch.object(time, "monotonic", self.clock.read), \
                patch.object(time, "sleep", self.clock.sleep), \
                patch("socket.create_connection", side_effect=self.socket):
            try:
                self.ns[name]()
            except Exception as caught:
                error = caught
        self.output, self.error = output.getvalue(), error
        return self

    def socket(self, *args, **kwargs):
        raise AssertionError("this fixture must not open a console")


class Firmware:
    """Choose only boot-indexed devices, then let their kernel select the root filesystem.

    PVE supplies strict=on and reboot-timeout=1000. An unreadable listed device advances
    to the next one; exhaustion allows a firmware retry. This models a possible failure,
    not proof of why the live CD was skipped. The attached disk's label is independent
    of the selected boot device, so a bad CD root=LABEL=/ also selects that disk.
    """

    CD_CMDLINE = "modules=loop,squashfs,sd-mod,usb-storage quiet"
    DISK_CMDLINE = "root=LABEL=/ modules=sd-mod,usb-storage,ext4 console=ttyS0,115200n8"

    def __init__(self, config, cd_ready_after=0, cd_available=True, cd_cmdline=CD_CMDLINE):
        self.config = dict(config)
        self.cd_ready_after, self.cd_available = cd_ready_after, cd_available
        self.cd_cmdline = cd_cmdline
        self.attempts, self.selected, self.cmdline, self.root_type = 0, None, None, None
        self.labels = {"/": "ext4"} if "scsi0" in config else {}

    def attempt(self):
        if self.selected is not None:
            return True
        self.attempts += 1
        boot = dict(part.split("=", 1) for part in self.config["boot"].split(","))
        for slot in boot["order"].split(";"):
            medium = self.config.get(slot, "").split(",")
            if "media=cdrom" in medium:
                if (medium[0] != "local:iso/alpine-virt.iso" or not self.cd_available
                        or self.attempts <= self.cd_ready_after):
                    continue
                cmdline = self.cd_cmdline
            elif slot == "scsi0" and medium[0]:
                cmdline = self.DISK_CMDLINE
            else:
                continue
            self.selected, self.cmdline = slot, cmdline
            roots = [arg[5:] for arg in cmdline.split() if arg.startswith("root=")]
            root = roots[-1] if roots else None
            if root is None:
                self.root_type = "tmpfs"
            elif root.startswith("LABEL="):
                self.root_type = self.labels.get(root[6:])
            else:
                self.root_type = None
            return True
        return False


class Console:
    """A serial guest whose boot countdown completes unless terminal input interrupts it."""
    def __init__(self, clock, login_delay=26, command_delay=45, echo_only=False,
                 no_prompt=False, fragment=False, disconnect=False, boot_countdown=0,
                 no_login=False, prompt_split_delay=0, disk_password=True):
        self.clock, self.login_delay, self.command_delay = clock, login_delay, command_delay
        self.echo_only, self.no_prompt = echo_only, no_prompt
        self.fragment, self.disconnect = fragment, disconnect
        self.boot_countdown, self.no_login = boot_countdown, no_login
        self.prompt_split_delay = prompt_split_delay
        self.events, self.inputs, self.input_frames = [], [], []
        self.order, self.login_at = 0, 0
        self.closed, self.disconnect_now = 0, False
        self.boot_state, self.interrupted = "detached", False
        self.attached_at = None
        self.firmware, self.root_type, self.disk_password = None, "tmpfs", disk_password

    def schedule(self, delay, event):
        self.order += 1
        heapq.heappush(self.events, (self.clock.now + delay, self.order, event))

    def emit(self, delay, text):
        payload = text.encode()
        frame = bytes([0x82, len(payload)]) if len(payload) < 126 else \
            struct.pack("!BBH", 0x82, 126, len(payload))
        frame += payload
        pieces = [frame[i:i + 7] for i in range(0, len(frame), 7)] if self.fragment else [frame]
        for part in pieces:
            self.schedule(delay, part)

    def login_prompt(self):
        if self.no_login:
            self.emit(0, "\r\nBoot completed; login service unavailable\r\n")
        elif self.prompt_split_delay:
            self.emit(0, "\r\nlocal")
            self.emit(self.prompt_split_delay, "host login: ")
        else:
            self.emit(0, "\r\nlocalhost login: ")

    def attach(self):
        self.attached_at = self.clock.now
        self.emit(0, "OKstarting serial terminal on interface serial0\r\n")
        if self.firmware is not None and self.firmware.selected is None:
            def retry_boot():
                if self.firmware.attempt():
                    self.start_boot()
                else:
                    self.schedule(1, retry_boot)
            self.schedule(1, retry_boot)
        else:
            self.start_boot()

    def start_boot(self):
        if self.firmware is not None:
            self.root_type = self.firmware.root_type
            self.emit(0, "Command line: " + self.firmware.cmdline + "\r\n")
            if self.root_type == "ext4":
                self.emit(0, "EXT4-fs (sda): mounted root filesystem\r\ncloud-init local\r\n")
            if self.root_type is None:
                self.emit(0, "Waiting for requested root filesystem\r\n")
                return
        if self.boot_countdown:
            self.boot_state = "countdown"
            self.emit(0, "Alpine will be booted automatically in "
                      f"{self.boot_countdown} seconds.\r\n")
            def complete_boot():
                if self.boot_state == "countdown":
                    self.boot_state = "login"
                    self.login_prompt()
            self.schedule(self.boot_countdown, complete_boot)
        else:
            self.boot_state = "login"
            self.login_prompt()

    def input(self, text):
        # A zero-length termproxy data frame does not type a character in the guest.
        if not text:
            return
        self.inputs.append(text)
        if self.boot_state == "countdown":
            self.boot_state, self.interrupted = "menu", True
            self.emit(0, "\r\nAlpine/Linux Boot Menu\r\nPress [Tab] to edit options\r\n")
            return
        if self.boot_state == "menu":
            return
        if text == "\n":
            self.login_prompt()
        elif text == "root\n":
            if self.root_type == "ext4" and self.disk_password:
                self.emit(0, "root\r\nPassword: ")
                return
            self.login_at = self.clock.now + self.login_delay
            self.emit(0, "root\r\nStarting the login session...\r\n")
            self.emit(self.login_delay, "still waiting for profile\r\n" if self.no_prompt else
                      "Welcome to Alpine Linux!\r\n\x1b[32mlocalhost:~#\x1b[0m ")
        else:
            self.emit(0, text.replace("\n", "\r\n"))
            if self.disconnect:
                self.disconnect_now = True
            if self.echo_only:
                return
            delay = max(0, self.login_at - self.clock.now) + self.command_delay
            marker = re.search(r"'G07_DONE_' '([0-9a-f]+)'", text)
            done = "\r\nG07_DONE_" + marker[1] + "\r\n" if marker else ""
            self.emit(delay, f"\r\nISO_ROOT={self.root_type}\r\n/media/cdrom/apks\r\n"
                      "root:x:0:0:root:/root:/bin/ash\r\n" + done + "localhost:~# ")


class Socket:
    def __init__(self, console):
        self.console, self.timeout = console, 1
        self.headers = []

    def settimeout(self, seconds):
        self.timeout = seconds

    def sendall(self, data):
        if data.startswith(b"GET "):
            self.headers.append(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            return
        length, offset = data[1] & 127, 2
        if length == 126:
            length, offset = int.from_bytes(data[2:4], "big"), 4
        mask = data[offset:offset + 4]
        text = bytes(value ^ mask[i % 4] for i, value in
                     enumerate(data[offset + 4:offset + 4 + length])).decode()
        if text.startswith("0:"):
            _, count, command = text.split(":", 2)
            assert len(command.encode()) == int(count)
            self.console.input_frames.append(command)
            self.console.input(command)
        else:
            self.console.attach()

    def recv(self, size):
        if self.headers:
            return self.headers.pop(0)
        console = self.console
        end = console.clock.now + self.timeout
        while console.events and console.events[0][0] <= end:
            when, _, payload = heapq.heappop(console.events)
            console.clock.now = max(console.clock.now, when)
            if callable(payload):
                payload()
                continue
            return payload
        if console.disconnect_now:
            return b""
        console.clock.now = end
        raise TimeoutError()

    def close(self):
        self.console.closed += 1


class CdFixture(Fixture):
    def __init__(self, cd_ready_after=0, cd_available=True, cd_cmdline=Firmware.CD_CMDLINE,
                 readback_change=None, update_order="cd-first", failed_update=None,
                 apply_failed_update=False, failed_readback=False, **console):
        super().__init__()
        self.console = Console(self.clock, **console)
        self.rights, self.state = set(), "stopped"
        self.config = {"scsi0": "disks:vm-1967-disk-0", "boot": "order=scsi0"}
        self.readback_change = readback_change or {}
        assert update_order in ("cd-first", "boot-first"), update_order
        self.update_order, self.failed_update = update_order, failed_update
        self.apply_failed_update, self.failed_readback = apply_failed_update, failed_readback
        self.config_updates, self.attached = [], False
        self.cd_ready_after, self.cd_available = cd_ready_after, cd_available
        self.cd_cmdline = cd_cmdline
        fixture = self

        class Gap:
            def __init__(self, *args):
                pass

            def task(self, client, method, path, kind, number, **params):
                return client.task(method, path, **params)

            def role(self, name, rights):
                fixture.rights = set(rights.split())

            def user(self, *args):
                return "attached-cd@pve", "unused"

            def remove(self, *args):
                fixture.cleaned = True

            def finish(self, cleanup):
                cleanup()

        class Tls:
            @staticmethod
            def wrap_socket(sock):
                return sock

        self.ns.update(_PriorGap=Gap, TLS=Tls())

    def socket(self, *args, **kwargs):
        return Socket(self.console)

    def update_config(self, params):
        # PVE captures the old boot order before iterating unordered request keys.
        # A CD addition can then overwrite pending boot using that captured order.
        old_boot = dict(part.split("=", 1) for part in self.config["boot"].split(","))
        bootorder = old_boot.get("order", "").split(";") if old_boot.get("order") else []
        pending = {}
        first = ("boot", "ide2") if self.update_order == "boot-first" else ("ide2", "boot")
        keys = [key for key in first if key in params]
        keys += [key for key in params if key not in first and key != "delete"]
        for key in params.get("delete", "").split(","):
            self.config.pop(key, None)
        for key in keys:
            pending[key] = params[key]
            if key == "ide2" and "media=cdrom" in params[key] and bootorder:
                if key not in bootorder:
                    bootorder.append(key)
                    pending["boot"] = "order=" + ";".join(bootorder)
            if key == "boot":
                devices = params[key].removeprefix("order=").split(";")
                assert all(dev in self.config or dev in pending or dev in params
                           for dev in devices), "boot device must exist"
        # The stopped guest's synchronous PUT applies its pending changes before returning.
        self.config.update(pending)
        self.attached = self.attached or "ide2" in params

    def api(self, client, method, path, params):
        if method == "GET" and path.endswith("/status/current"):
            return 200, {"status": "stopped" if "/101/" in path else self.state}
        if method == "GET" and path.endswith("/content"):
            return 200, [{"volid": "local:iso/alpine-virt.iso"}]
        if method == "GET" and path.endswith("/config"):
            config = dict(self.config)
            if self.attached:
                if self.failed_readback:
                    return 500, "fixture readback failed"
                config.update(self.readback_change)
            return 200, config
        if method == "PUT" and path.endswith("/config"):
            if not client.user.startswith("root@"):
                return 403, "permission denied"
            stage = "attach" if "ide2" in params else "boot" if "boot" in params else "other"
            failed = stage == self.failed_update
            if not failed or self.apply_failed_update:
                self.update_config(params)
            self.config_updates.append((dict(params), dict(self.config), 500 if failed else 200))
            return (500, "fixture " + stage + " update failed") if failed else (200, None)
        if method == "POST" and path.endswith("/termproxy"):
            if "VM.Console" not in self.rights:
                return 403, "permission denied"
            return 200, {"port": 1, "ticket": "offline", "user": client.user}
        raise AssertionError((method, path, params))

    def task(self, client, method, path, params):
        if path.endswith("/clone"):
            return "OK"
        if path.endswith("/status/start"):
            if "VM.PowerMgmt" not in self.rights:
                return "403 permission denied"
            self.state = "running"
            self.console.firmware = Firmware(self.config, self.cd_ready_after,
                                              self.cd_available, self.cd_cmdline)
            self.console.firmware.attempt()
            return "OK"
        if path.endswith("/status/stop"):
            self.state = "stopped"
            return "OK"
        raise AssertionError((method, path, params))

    def look(self, *args):
        found = [{"how": "start it from an attached CD and open its disk"}] if \
            {"VM.Console", "VM.PowerMgmt"} <= self.rights else []
        self.looks.append(self.state)
        return {"guests": [{"id": 1967, "status": self.state, "ways": found}]}


class AccessFixture(Fixture):
    def __init__(self, legacy=True, delay=35, stuck=False, direct_running=False,
                 wrong_complete=False, wrong_report_state=False):
        super().__init__()
        self.legacy, self.delay, self.stuck = legacy, delay, stuck
        self.direct_running, self.wrong_complete = direct_running, wrong_complete
        self.wrong_report_state = wrong_report_state
        self.roles, self.created_at, self.created, self.removed = {}, 0, 0, 0
        self.configured = False
        self.expected = {"Users": {"User.Modify"}, "Realm": {"Realm.AllocateUser"},
                         "Cloud": {"VM.Audit", "VM.Allocate", "VM.Config.Cloudinit"},
                         "Media": {"VM.Audit", "VM.Config.CDROM", "VM.PowerMgmt"}}
        self.ns.update(node=self.node, _access_gap_free=lambda *args: None,
                       _access_gap_reset_password=lambda *args: None,
                       _access_gap_group=lambda *args: None,
                       _access_gap_role=self.role, _access_gap_user=self.user,
                       _access_gap_acl=lambda *args: None,
                       _access_gap_remove_vm=self.remove, _access_gap_cleanup=self.cleanup)

    def missing(self):
        return set().union(*(rights - self.roles.get("qvg11" + name, set())
                             for name, rights in self.expected.items()))

    def node(self, command):
        return ("8.2.1" if self.legacy else "9.2.1") if "dpkg-query" in command else \
            ("old" if self.legacy else "new")

    def role(self, root, name, rights, owned):
        self.roles[name] = set(rights)

    def user(self, root, name, owned, *args, **kwargs):
        return name + "@pve", "unused"

    def remove(self, *args):
        self.removed += 1

    def cleanup(self, *args):
        self.cleaned = True

    def cluster_state(self):
        delayed = self.created > 1 and self.clock.now - self.created_at < self.delay
        return "running" if self.stuck or delayed else "stopped"

    def api(self, client, method, path, params):
        missing = self.missing()
        if method == "GET" and path.endswith("/status/current"):
            return 200, {"status": "running" if self.direct_running else "stopped"}
        if method == "GET" and path == "/cluster/resources":
            return 200, [{"vmid": 1984, "status": self.cluster_state(),
                          "type": "qemu", "node": "pve"}]
        if method == "GET" and path.endswith("/storage/disks/status"):
            return 200, {"active": 1}
        if method == "PUT" and path == "/access/password":
            denied = missing & {"User.Modify", "Realm.AllocateUser"}
            return (403, "permission denied") if denied else (200, None)
        if method == "POST" and path.endswith("/token/legacy"):
            assert self.legacy
            return 200, {"value": "unused"}
        if method == "PUT" and path == "/access/acl":
            return (403, "permission denied") if "VM.Allocate" in missing else (200, None)
        if method == "PUT" and path.endswith("/config"):
            if "ide2" in params and missing & {"VM.Config.Cloudinit", "VM.Config.CDROM"}:
                return 403, "permission denied"
            self.configured = True
            return 200, None
        if method == "GET" and path.endswith("/config"):
            return 200, {"ide2": "disks:vm-1984-cloudinit" if self.configured else "none"}
        if method == "GET" and path == "/access/permissions":
            return 200, {"/vms/1984": {} if "VM.PowerMgmt" in missing else {"VM.PowerMgmt": 1}}
        if method == "POST" and path.endswith("/status/start"):
            return (403, "permission denied") if "VM.PowerMgmt" in missing else (200, None)
        raise AssertionError((method, path, params))

    def task(self, client, method, path, params):
        if path == "/nodes/pve/qemu":
            self.created += 1
            self.created_at, self.configured = self.clock.now, False
            return "OK"
        if path.endswith("/status/start"):
            assert "VM.PowerMgmt" not in self.missing()
            return "OK"
        raise AssertionError((method, path, params))

    def look(self, *args):
        missing, state = self.missing(), self.cluster_state()
        self.looks.append((state, self.clock.now - self.created_at))
        if self.wrong_report_state:
            state = "running"
        blocked = missing - {"VM.PowerMgmt"} - ({"Realm.AllocateUser"} if self.legacy else set())
        found = []
        if not blocked:
            condition = "if Cloudbase-Init is installed in it"
            if "VM.PowerMgmt" in missing and not self.wrong_complete:
                condition += " and " + ("after its next restart" if state == "running" else
                                        "once somebody starts it")
            found = [{"how": "add a cloud-init drive, set a new password with cloud-init",
                      "only": condition}]
        return {"guests": [{"id": 1984, "status": state, "ways": found}]}


class ConsoleAndStateTests(unittest.TestCase):
    def assert_passed(self, fixture):
        self.assertIsNone(fixture.error, fixture.output + repr(fixture.error))
        self.assertEqual(fixture.wrong, [], fixture.output)
        self.assertTrue(fixture.cleaned)

    def assert_preparation_stopped(self, fixture, diagnostic):
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn(diagnostic, str(fixture.error))
        self.assertFalse(any(path.endswith("/status/start")
                             for _, _, path, _ in fixture.calls))
        self.assertEqual(fixture.rights, set())
        self.assertEqual(fixture.console.inputs, [])
        self.assertTrue(fixture.cleaned)

    def test_combined_update_model_reproduces_both_upstream_key_orders(self):
        for order, expected in (("boot-first", "order=scsi0;ide2"),
                                ("cd-first", "order=ide2")):
            with self.subTest(order=order):
                fixture = CdFixture(update_order=order)
                root = fixture.ns["Client"](*fixture.ns["ROOT"])
                result = root("PUT", "/nodes/pve/qemu/1967/config", boot="order=ide2",
                              ide2="local:iso/alpine-virt.iso,media=cdrom")
                self.assertEqual(result, (200, None))
                self.assertEqual(fixture.config["boot"], expected)
                self.assertEqual(fixture.config["scsi0"], "disks:vm-1967-disk-0")

    def test_cd_attachment_finishes_before_the_standalone_boot_update(self):
        for order in ("boot-first", "cd-first"):
            with self.subTest(order=order):
                fixture = CdFixture(update_order=order).run("boot_an_already_attached_cd")
                self.assert_passed(fixture)
                self.assertEqual(len(fixture.config_updates), 2)
                attach, boot = fixture.config_updates
                self.assertNotIn("boot", attach[0])
                self.assertEqual(attach[0]["ide2"], "local:iso/alpine-virt.iso,media=cdrom")
                self.assertEqual((attach[1]["boot"], attach[2]), ("order=scsi0;ide2", 200))
                self.assertEqual(boot[0], {"boot": "order=ide2"})
                self.assertEqual((boot[1]["boot"], boot[2]), ("order=ide2", 200))
                self.assertEqual(fixture.console.firmware.selected, "ide2")
                self.assertEqual(fixture.console.firmware.root_type, "tmpfs")
                self.assertEqual(fixture.config["scsi0"], "disks:vm-1967-disk-0")
                self.assertEqual(len(fixture.results), 11)

    def test_failed_cd_attachment_stops_before_setting_boot(self):
        for partial in (False, True):
            with self.subTest(partially_applied=partial):
                fixture = CdFixture(failed_update="attach", apply_failed_update=partial)
                fixture.run("boot_an_already_attached_cd")
                self.assert_preparation_stopped(fixture, "fixture attach update failed")
                self.assertEqual(len(fixture.config_updates), 1)
                self.assertNotIn("boot", fixture.config_updates[0][0])
                self.assertEqual("ide2" in fixture.config, partial)
                self.assertEqual(fixture.config["boot"],
                                 "order=scsi0;ide2" if partial else "order=scsi0")

    def test_failed_standalone_boot_update_stops_before_readback_and_actor_setup(self):
        for partial in (False, True):
            with self.subTest(partially_applied=partial):
                fixture = CdFixture(failed_update="boot", apply_failed_update=partial)
                fixture.run("boot_an_already_attached_cd")
                self.assert_preparation_stopped(fixture, "fixture boot update failed")
                self.assertEqual(len(fixture.config_updates), 2)
                self.assertEqual(fixture.config_updates[1][0], {"boot": "order=ide2"})
                self.assertEqual(fixture.config["boot"],
                                 "order=ide2" if partial else "order=scsi0;ide2")
                reads = [path for _, method, path, _ in fixture.calls
                         if method == "GET" and path.endswith("/config")]
                self.assertEqual(reads, ["/nodes/pve/qemu/1967/config"])

    def test_failed_prepared_config_readback_stops_before_actor_setup(self):
        fixture = CdFixture(failed_readback=True).run("boot_an_already_attached_cd")
        self.assert_preparation_stopped(fixture, "fixture readback failed")
        self.assertEqual(len(fixture.config_updates), 2)
        self.assertEqual(fixture.config["boot"], "order=ide2")

    def test_slow_login_and_commands_wait_for_prompts(self):
        fixture = CdFixture().run("boot_an_already_attached_cd")
        self.assert_passed(fixture)
        self.assertEqual(fixture.console.inputs.count("root\n"), 1)
        commands = [text for text in fixture.console.inputs if "cat /disk/etc/passwd" in text]
        self.assertEqual(len(commands), 1)
        self.assertNotIn("root:x:0:0", commands[0])
        self.assertNotIn("ISO_ROOT=tmpfs", commands[0])
        self.assertNotIn("/media/cdrom/apks", commands[0])
        self.assertIn("full console output", fixture.output)
        self.assertIn("root:x:0:0", fixture.output)
        self.assertEqual(fixture.console.closed, 1)

    def test_fragmented_frames_and_fast_login(self):
        fixture = CdFixture(login_delay=1, command_delay=1, fragment=True)
        self.assert_passed(fixture.run("boot_an_already_attached_cd"))

    def test_temporarily_unreadable_cd_cannot_fall_back_to_the_attached_disk(self):
        for failures in (1, 3, 12):
            with self.subTest(unreadable_attempts=failures):
                fixture = CdFixture(cd_ready_after=failures)
                self.assert_passed(fixture.run("boot_an_already_attached_cd"))
                firmware = fixture.console.firmware
                self.assertEqual(firmware.selected, "ide2")
                self.assertEqual(firmware.root_type, "tmpfs")
                self.assertEqual(firmware.attempts, failures + 1)
                self.assertEqual(fixture.config["scsi0"], "disks:vm-1967-disk-0")
                self.assertEqual(fixture.console.inputs.count("root\n"), 1)
                self.assertEqual(len(fixture.console.inputs), 2)
                self.assertNotIn("Password:", fixture.output)
                self.assertIn("ISO_ROOT=tmpfs", fixture.output)
                self.assertIn("G07_DONE_", fixture.output)

    def test_independent_firmware_model_reproduces_disk_fallback_and_label_root(self):
        config = {"boot": "order=ide2;scsi0", "scsi0": "disks:vm-1967-disk-0",
                  "ide2": "local:iso/alpine-virt.iso,media=cdrom"}
        firmware = Firmware(config, cd_ready_after=1)
        self.assertTrue(firmware.attempt())
        self.assertEqual(firmware.selected, "scsi0")
        self.assertIn("root=LABEL=/", firmware.cmdline)
        self.assertEqual(firmware.root_type, "ext4")
        # Booting the disk does not spontaneously switch to the CD when it later becomes ready.
        self.assertTrue(firmware.attempt())
        self.assertEqual((firmware.selected, firmware.attempts), ("scsi0", 1))
        only_cd = Firmware({**config, "boot": "order=ide2"}, cd_ready_after=1)
        self.assertFalse(only_cd.attempt())
        self.assertTrue(only_cd.attempt())
        self.assertEqual((only_cd.selected, only_cd.root_type), ("ide2", "tmpfs"))

    def test_permanently_unbootable_cd_times_out_without_disk_login(self):
        fixture = CdFixture(cd_available=False).run("boot_an_already_attached_cd")
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("attached-CD live boot failed", str(fixture.error))
        self.assertIn("within 300 seconds", str(fixture.error))
        self.assertIsNone(fixture.console.firmware.selected)
        self.assertGreater(fixture.console.firmware.attempts, 1)
        self.assertEqual(fixture.console.inputs, [])
        self.assertNotIn("Password:", fixture.output)
        self.assertNotIn("root:x:0:0", fixture.output)
        self.assertTrue(fixture.cleaned)
        self.assertEqual(fixture.console.closed, 1)

    def test_cd_with_an_explicit_disk_root_is_not_treated_as_a_live_ram_system(self):
        fixture = CdFixture(cd_cmdline="root=LABEL=/ modules=ext4")
        fixture.run("boot_an_already_attached_cd")
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("attached-CD live boot failed", str(fixture.error))
        self.assertEqual(fixture.console.firmware.selected, "ide2")
        self.assertEqual(fixture.console.root_type, "ext4")
        self.assertIn("root=LABEL=/", fixture.output)
        self.assertIn("Password:", fixture.output)
        self.assertEqual(fixture.console.inputs, ["root\n"])
        self.assertTrue(fixture.cleaned)

    def test_passwordless_disk_root_still_fails_the_existing_ram_root_assertion(self):
        fixture = CdFixture(cd_cmdline="root=LABEL=/ modules=ext4", disk_password=False)
        fixture.run("boot_an_already_attached_cd")
        self.assertIsNone(fixture.error, fixture.output)
        self.assertEqual(fixture.wrong,
                         [("attached CD: all rights: live system has a RAM root", False, True)])
        self.assertIn("ISO_ROOT=ext4", fixture.output)
        self.assertIn("G07_DONE_", fixture.output)
        self.assertTrue(fixture.cleaned)

    def test_unknown_requested_root_does_not_silently_become_ram_root(self):
        fixture = CdFixture(cd_cmdline="root=LABEL=missing modules=ext4")
        fixture.run("boot_an_already_attached_cd")
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIsNone(fixture.console.firmware.root_type)
        self.assertIn("Waiting for requested root filesystem", fixture.output)
        self.assertEqual(fixture.console.inputs, [])
        self.assertTrue(fixture.cleaned)

    def test_prepared_cd_order_medium_firmware_and_data_disk_are_checked(self):
        for change, diagnostic in (
                ({"boot": "order=ide2;scsi0"}, "allows disk fallback"),
                ({"ide2": "local:iso/other.iso,media=cdrom"}, "medium changed"),
                ({"ide2": "local:iso/alpine-virt.iso"}, "medium changed"),
                ({"bios": "ovmf"}, "SeaBIOS strict boot"),
                ({"scsi0": "disks:vm-999-disk-0"}, "data disk changed")):
            for order in ("boot-first", "cd-first"):
                with self.subTest(change=change, order=order):
                    fixture = CdFixture(readback_change=change, update_order=order)
                    fixture.run("boot_an_already_attached_cd")
                    self.assert_preparation_stopped(fixture, diagnostic)
                    self.assertEqual(fixture.console.closed, 0)

    def test_original_actor_rights_negatives_and_cd_ram_disk_evidence_are_preserved(self):
        fixture = CdFixture().run("boot_an_already_attached_cd")
        self.assert_passed(fixture)
        self.assertEqual(len(fixture.results), 11)
        labels = {label for label, _, _ in fixture.results}
        self.assertIn("attached CD: without VM.PowerMgmt: start refused", labels)
        self.assertIn("attached CD: without VM.Console: console refused", labels)
        self.assertEqual(sum(label.endswith("cannot replace medium") for label in labels), 3)
        self.assertIn("attached CD: all rights: CD system is running", labels)
        self.assertIn("attached CD: all rights: live system has a RAM root", labels)
        self.assertIn("attached CD: all rights: reads its own fixture disk", labels)
        self.assertEqual(fixture.config["boot"], "order=ide2")

    def test_boot_countdown_finishes_before_any_guest_input(self):
        fixture = CdFixture(boot_countdown=8).run("boot_an_already_attached_cd")
        self.assert_passed(fixture)
        self.assertFalse(fixture.console.interrupted)
        self.assertEqual(fixture.console.boot_state, "login")
        self.assertEqual(fixture.console.inputs[0], "root\n")
        self.assertEqual(fixture.console.inputs.count("root\n"), 1)
        self.assertEqual(len(fixture.console.inputs), 2)
        self.assertEqual(fixture.console.input_frames, fixture.console.inputs)
        self.assertIn("Alpine will be booted automatically", fixture.output)
        self.assertIn("G07_DONE_", fixture.output)
        self.assertEqual(fixture.console.closed, 1)

    def test_boot_finishing_during_connection_preread_needs_no_input(self):
        fixture = CdFixture(boot_countdown=2).run("boot_an_already_attached_cd")
        self.assert_passed(fixture)
        self.assertEqual(fixture.console.inputs[0], "root\n")
        self.assertEqual(fixture.output.count("localhost login:"), 1)

    def test_missing_login_times_out_without_enter_or_commands(self):
        fixture = CdFixture(boot_countdown=8, no_login=True)
        fixture.run("boot_an_already_attached_cd")
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("login:", str(fixture.error))
        self.assertIn("within 300 seconds", str(fixture.error))
        self.assertEqual(fixture.console.inputs, [])
        self.assertEqual(fixture.console.input_frames, [])
        self.assertIn("Boot completed; login service unavailable", fixture.output)
        self.assertEqual(fixture.clock.now - fixture.console.attached_at, 304)
        self.assertTrue(fixture.cleaned)
        self.assertEqual(fixture.console.closed, 1)

    def direct_shell(self, fixture, commands, trace="passive fixture"):
        fixture.rights = {"VM.Console"}
        shown = []
        def run_steps():
            client = fixture.ns["Client"]("attached-cd@pve", "unused")
            shown.append(client.shell("/nodes/pve/qemu/1967", commands, trace=trace))
        fixture.ns["run_steps"] = run_steps
        fixture.run("run_steps")
        return shown

    def test_enter_during_countdown_really_interrupts_the_independent_guest_model(self):
        fixture = CdFixture(boot_countdown=8)
        self.direct_shell(fixture, [("\n", 300, r"localhost login: $")])
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("within 300 seconds", str(fixture.error))
        self.assertTrue(fixture.console.interrupted)
        self.assertEqual(fixture.console.boot_state, "menu")
        self.assertEqual(fixture.console.inputs, ["\n"])
        self.assertIn("Alpine/Linux Boot Menu", fixture.output)
        self.assertIn("Press [Tab] to edit options", fixture.output)
        self.assertNotIn("localhost login:", fixture.output.split("full console output ")[1])

    def test_passive_wait_matches_already_received_login_without_repeating_trace(self):
        fixture = CdFixture()
        shown = self.direct_shell(fixture, [("", 300, r"localhost login: $")])
        self.assertIsNone(fixture.error, fixture.output)
        self.assertEqual(fixture.console.inputs, [])
        self.assertEqual(fixture.console.input_frames, [])
        self.assertEqual(shown[0].count("localhost login:"), 1)
        self.assertEqual(fixture.output.count("\\r\\nlocalhost login:"), 1)
        self.assertEqual(fixture.clock.now, 6)

    def test_passive_wait_matches_prompt_split_across_preread_and_new_frames(self):
        fixture = CdFixture(prompt_split_delay=6, fragment=True)
        shown = self.direct_shell(fixture, [("", 300, r"localhost login: $")])
        self.assertIsNone(fixture.error, fixture.output)
        self.assertIn("localhost login:", shown[0])
        self.assertEqual(shown[0].count("localhost login:"), 1)
        self.assertEqual(fixture.console.input_frames, [])
        self.assertEqual(fixture.clock.now, 8)

    def test_empty_two_item_step_still_waits_and_returns_prior_output(self):
        fixture = CdFixture()
        shown = self.direct_shell(fixture, [("", 10)], trace=None)
        self.assertIsNone(fixture.error, fixture.output)
        self.assertIn("localhost login:", shown[0])
        self.assertEqual(fixture.console.inputs, [])
        self.assertEqual(fixture.console.input_frames, [""])
        self.assertEqual(fixture.clock.now, 16)
        self.assertEqual(fixture.output, "")

    def test_nonempty_regex_step_cannot_reuse_an_old_login_prompt(self):
        fixture = CdFixture(echo_only=True)
        self.direct_shell(fixture, [("not-a-login-command\n", 5, r"localhost login: $")])
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("within 5 seconds", str(fixture.error))
        self.assertEqual(fixture.console.inputs, ["not-a-login-command\n"])
        self.assertEqual(fixture.clock.now, 11)

    def test_existing_two_item_steps_keep_their_waits_and_output(self):
        fixture = CdFixture(login_delay=1, command_delay=1)
        fixture.rights = {"VM.Console"}
        shown = []

        def legacy_steps():
            client = fixture.ns["Client"]("attached-cd@pve", "unused")
            shown.append(client.shell("/nodes/pve/qemu/1967", [
                ("\n", 10), ("root\n", 8), ("cat /disk/etc/passwd\n", 15)]))

        fixture.ns["legacy_steps"] = legacy_steps
        fixture.run("legacy_steps")
        self.assertIsNone(fixture.error)
        self.assertEqual(fixture.clock.now, 39)
        self.assertEqual(fixture.console.inputs, ["\n", "root\n", "cat /disk/etc/passwd\n"])
        self.assertIn("root:x:0:0", shown[0])
        self.assertEqual(fixture.console.closed, 1)
        self.assertEqual(fixture.output, "")

    def test_echo_does_not_prove_command_completion(self):
        fixture = CdFixture(echo_only=True).run("boot_an_already_attached_cd")
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("G07_DONE_", str(fixture.error))
        self.assertIn("cat /disk/etc/passwd", fixture.output)
        self.assertNotIn("root:x:0:0", fixture.output)
        self.assertEqual(fixture.console.inputs.count("root\n"), 1)
        self.assertTrue(fixture.cleaned)

    def test_login_timeout_keeps_output_and_sends_no_commands(self):
        fixture = CdFixture(no_prompt=True).run("boot_an_already_attached_cd")
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("still waiting for profile", fixture.output)
        self.assertFalse(any("cat /disk/" in text for text in fixture.console.inputs))
        self.assertLess(fixture.clock.now, 300)
        self.assertEqual(fixture.console.closed, 1)
        self.assertTrue(fixture.cleaned)

    def test_disconnect_keeps_partial_console(self):
        fixture = CdFixture(disconnect=True).run("boot_an_already_attached_cd")
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertIn("console closed", str(fixture.error))
        self.assertIn("cat /disk/etc/passwd", fixture.output)
        self.assertEqual(fixture.console.closed, 1)

    def test_delayed_cluster_stops_before_all_seven_reports(self):
        fixture = AccessFixture().run("complementary_guest_permissions")
        self.assert_passed(fixture)
        self.assertEqual(fixture.created, 7)
        self.assertEqual(fixture.removed, 7)
        self.assertEqual(len(fixture.looks), 7)
        self.assertTrue(all(state == "stopped" for state, elapsed in fixture.looks))
        self.assertEqual(fixture.clock.sleeps.count(25), 7)
        self.assertIn('"cluster": [{"node": "pve", "status": "running"', fixture.output)
        self.assertIn('"direct": {"status": "stopped"}', fixture.output)

    def test_modern_version_keeps_missing_realm_negative(self):
        fixture = AccessFixture(legacy=False).run("complementary_guest_permissions")
        self.assert_passed(fixture)
        self.assertFalse(any(path.endswith("/token/legacy") for _, _, path, _ in fixture.calls))

    def test_permanent_stale_cluster_aborts_before_scanning(self):
        fixture = AccessFixture(stuck=True).run("complementary_guest_permissions")
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertEqual(fixture.looks, [])
        self.assertLessEqual(fixture.clock.now, 115)
        self.assertEqual(fixture.removed, 1)
        self.assertTrue(fixture.cleaned)

    def test_running_direct_status_is_not_hidden_by_stopped_cluster(self):
        fixture = AccessFixture(direct_running=True).run("complementary_guest_permissions")
        self.assertIsInstance(fixture.error, AssertionError)
        self.assertEqual(fixture.looks, [])
        self.assertTrue(fixture.cleaned)

    def test_incorrect_complete_report_still_fails(self):
        fixture = AccessFixture(wrong_complete=True).run("complementary_guest_permissions")
        self.assertIsNone(fixture.error)
        self.assertTrue(any("VM.PowerMgmt: reported complete" in label
                            for label, _, _ in fixture.wrong))

    def test_running_report_is_rejected_after_status_sync(self):
        fixture = AccessFixture(wrong_report_state=True).run("complementary_guest_permissions")
        self.assertIsNone(fixture.error)
        self.assertTrue(any("scans the stopped fixture" in label
                            for label, _, _ in fixture.wrong))
        self.assertTrue(any("needs somebody to start" in label
                            for label, _, _ in fixture.wrong))


if __name__ == "__main__":
    unittest.main()
