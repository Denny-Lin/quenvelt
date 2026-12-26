# Copyright (C) 2026 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests without a server. Fake holds the answers a Proxmox VE node would give."""

import contextlib
import http.client
import http.server
import io
import json
import threading
import unittest
from unittest import mock

import latchwend

ADMIN = "Permissions.Modify"
USER_ROLE = ["User.Modify", "Realm.AllocateUser", "Group.Allocate"]


class Fake:
    """Answers GET requests from a dictionary. A missing path is refused with 403."""

    host = "pve.example.com"

    def __init__(self, rights, inherited=None, **answers):
        self.rights = {path: dict.fromkeys(privs, 1) for path, privs in rights.items()}
        self.inherited = inherited or {}
        self.asked = []
        self.answers = {
            "/version": {"version": "9.3.1"},
            "/access/groups": [],
            "/access/domains": [{"realm": "pam", "type": "pam"}, {"realm": "pve", "type": "pve"}],
            "/nodes": [{"node": "one"}],
            "/nodes/one/storage": [],
            "/cluster/resources": [],
        }
        self.answers.update(answers.pop("answers", {}))

    def get(self, url, **params):
        self.asked.append((url, params))
        if url == "/access/permissions":
            if "userid" in params:
                return {params["path"]: dict.fromkeys(self.answers["rights of"][params["userid"]], 1)}
            if not params:
                return self.rights
            where = params["path"]
            if where in self.rights:
                return {where: self.rights[where]}
            parent = where.rpartition("/")[0]
            privs = self.inherited.get(parent, [])
            return {where: dict.fromkeys(privs, 1)} if privs else {}
        key = url + "?" + params["content"] if "content" in params else url
        if key not in self.answers:
            raise latchwend.Refused(403, "Permission check failed")
        return self.answers[key]


def guest(number, kind="qemu", **more):
    return {"vmid": number, "name": f"g{number}", "type": kind, "node": "one", "status": "running", **more}


def how(ways):
    return [step["how"] for step in ways]


class FullControl(unittest.TestCase):
    def check(self, fake, user="bob@pve"):
        found, unknown = latchwend.full_control(fake, user, latchwend.Rights(fake))
        return how(found), unknown

    def test_root(self):
        self.assertEqual(len(self.check(Fake({}), "root@pam")[0]), 1)

    def test_a_token_of_root_is_not_root(self):
        self.assertEqual(self.check(Fake({}), "root@pam!backup"), ([], []))

    def test_permissions_modify(self):
        self.assertEqual(len(self.check(Fake({"/": [ADMIN]}))[0]), 1)
        self.assertEqual(self.check(Fake({"/vms": [ADMIN]})), ([], []))

    def test_groups_with_unknown_rights(self):
        fake = Fake(
            {"/access/groups": USER_ROLE},
            {"/access/groups": USER_ROLE},
            answers={"/access/groups": [{"groupid": "ops", "users": ""}, {"groupid": "admins"}]},
        )
        self.assertEqual(self.check(fake), ([], ["admins", "ops"]))

    def everything_visible(self, **more):
        privs = USER_ROLE + ["Sys.Audit"]
        return Fake(
            {"/access": privs, "/access/groups": privs},
            {"/access/groups": privs, "/access/realm": privs},
            answers={
                "/access/groups": [{"groupid": "admins", "users": "eve@pve"}, {"groupid": "ops"}],
                "/access/roles": [
                    {"roleid": "Administrator", "privs": ADMIN + ",VM.Audit"},
                    {"roleid": "PVEAuditor", "privs": "VM.Audit"},
                ],
                "/access/acl": [
                    {"type": "group", "ugid": "admins", "path": "/", "roleid": "Administrator"},
                    {"type": "group", "ugid": "ops", "path": "/", "roleid": "PVEAuditor"},
                ],
                "/access/users": [
                    {"userid": "root@pam"},
                    {"userid": "bob@pve"},
                    {"userid": "eve@pve", "enable": 1},
                    {"userid": "old@pve", "enable": 0},
                    {"userid": "amy@pam"},
                    {"userid": "low@pve"},
                ],
                "rights of": {"eve@pve": [ADMIN], "low@pve": ["VM.Audit"]},
                **more,
            },
        )

    def test_join_a_group_or_set_a_password(self):
        self.assertEqual(
            self.check(self.everything_visible()),
            (
                [
                    'add bob@pve to the group "admins", which can do everything',
                    "set a new password for eve@pve, who can do everything",
                ],
                [],
            ),
        )

    def test_tokens(self):
        path = "/access/users/bob%40pve/token/t"
        joins = self.check(self.everything_visible(**{path: {"privsep": 0}}), "bob@pve!t")
        self.assertEqual(joins[0], ['add bob@pve to the group "admins", which can do everything'])
        makes = self.check(self.everything_visible(**{path: {"privsep": 1}}), "bob@pve!t")
        self.assertEqual(
            makes[0], ['create a new user in the group "admins", which can do everything']
        )

    def test_limited_to_one_group(self):
        groups = [{"groupid": "staff", "users": "bob@pve,amy@pve"}, {"groupid": "admins"}]
        fake = Fake({"/access/groups/staff": ["User.Modify"]}, answers={"/access/groups": groups})
        self.assertEqual(self.check(fake), ([], ["staff"]))
        groups[0]["users"] = "amy@pve"  # bob is no member, so bob may not edit bob
        self.assertEqual(self.check(fake), ([], []))


class Guests(unittest.TestCase):
    def ways(self, privs, config, kind="qemu", new=(), storages=None, paths=None):
        fake = Fake(
            {"/vms/100": ["VM.Audit", *privs], **(paths or {})},
            {"/vms": new},
            answers={
                "/cluster/resources": [guest(100, kind)],
                f"/nodes/one/{kind}/100/config": config,
            },
        )
        rights = latchwend.Rights(fake)
        return how(latchwend.guest_ways(fake, rights, storages or {})[0]["ways"])

    def test_agent(self):
        on = {"agent": "1"}
        run = ["run commands as root or SYSTEM with the guest agent"]
        self.assertEqual(self.ways(["VM.GuestAgent.Unrestricted"], on), run)
        self.assertEqual(self.ways(["VM.Monitor"], on), run)
        self.assertEqual(self.ways([ADMIN], on), ["give itself every right on it"])
        self.assertEqual(self.ways(["VM.GuestAgent.Unrestricted"], {}), [])
        self.assertEqual(len(self.ways(["VM.GuestAgent.FileWrite", "VM.GuestAgent.FileRead"], on)), 2)
        self.assertEqual(self.ways(["VM.GuestAgent.Audit"], on), [])

    def test_a_template_never_runs(self):
        config = {"agent": 1, "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        privs = ["VM.Audit", "VM.GuestAgent.Unrestricted", "VM.Config.Cloudinit", "VM.PowerMgmt"]
        fake = Fake(
            {"/vms/100": privs},
            answers={
                "/cluster/resources": [guest(100, template=1)],
                "/nodes/one/qemu/100/config": config,
            },
        )
        self.assertEqual(latchwend.guest_ways(fake, latchwend.Rights(fake), {})[0]["ways"], [])

    def test_a_guest_that_cannot_be_read(self):
        fake = Fake({"/vms/100": ["VM.GuestAgent.Unrestricted"]})
        found = latchwend.guest_ways(fake, latchwend.Rights(fake), {})
        self.assertEqual((found[0]["id"], len(found[0]["ways"])), (100, 1))

    def test_settings(self):
        for text in ("1", "enabled=1", "1,type=virtio", "type=virtio,enabled=1"):
            self.assertTrue(latchwend.is_on(text), text)
        for text in ("0", None, "enabled=0,type=virtio", "type=virtio"):
            self.assertFalse(latchwend.is_on(text), text)

    def test_cloud_init(self):
        config = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        self.assertEqual(len(self.ways(["VM.Config.Cloudinit", "VM.PowerMgmt"], config)), 1)
        self.assertEqual(self.ways(["VM.Config.Cloudinit"], config), [])
        self.assertEqual(self.ways(["VM.Config.Cloudinit", "VM.PowerMgmt"], {"name": "cloudinit"}), [])

    def test_other_cd(self):
        privs = ["VM.Config.CDROM", "VM.PowerMgmt", "VM.Console"]
        storage = {"cds": {"content": ["iso"], "cds": 0, "backups": [], "type": "dir"}}
        self.assertEqual(self.ways(privs, {}, storages=storage), [])
        storage["cds"]["cds"] = 1
        self.assertEqual(len(self.ways(privs, {}, storages=storage)), 1)
        self.assertEqual(self.ways(privs[:2], {}, storages=storage), [])

    def test_container(self):
        self.assertEqual(self.ways(["VM.Console"], {}, "lxc"), [])
        self.assertEqual(len(self.ways(["VM.Console"], {"cmode": "shell"}, "lxc")), 1)
        self.assertEqual(len(self.ways(["VM.Console", "VM.Config.Options"], {}, "lxc")), 1)
        for value, risk in ((1, False), (0, True)):
            found = latchwend.container_ways({"VM.Console"}, {"cmode": "shell", "unprivileged": value})
            self.assertEqual("only" in found[0], risk)

    def test_copy(self):
        storages = {
            "bk": {"content": ["backup"], "cds": 0, "backups": [], "type": "dir"},
            "disks": {"content": ["images", "rootdir"], "cds": 0, "backups": [], "type": "dir"},
        }
        paths = {"/storage/bk": ["Datastore.AllocateSpace"], "/storage/disks": ["Datastore.AllocateSpace"]}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        box = {"unprivileged": 1, "net0": "name=eth0,bridge=vmbr0,tag=5"}
        given = {"kind": "lxc", "storages": storages, "paths": paths}
        self.assertEqual(self.ways(["VM.Backup"], box, new=new, **given), [])  # no network right
        self.assertEqual(
            len(self.ways(["VM.Backup"], box, new=new + ["VM.Config.Network"], **given)), 1
        )
        paths["/sdn/zones/localnetwork/vmbr0/5"] = ["SDN.Use"]
        self.assertEqual(len(self.ways(["VM.Backup"], box, new=new, **given)), 1)
        self.assertEqual(self.ways([], box, new=new, **given), [])
        self.assertEqual(self.ways(["VM.Backup"], {**box, "unprivileged": 0}, new=new, **given), [])
        self.assertEqual(self.ways(["VM.Backup"], box, new=new[1:], **given), [])
        given["kind"] = "qemu"
        disk = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        opens = new + ["VM.Config.Cloudinit"]
        self.assertEqual(self.ways(["VM.Clone"], disk, new=opens, **given), ["clone it and open the clone"])
        self.assertEqual(self.ways(["VM.Clone"], disk, new=new, **given), [])
        self.assertEqual(self.ways(["VM.Clone"], {**disk, "hostpci0": "x"}, new=opens, **given), [])

    def test_one_question_for_all_guests_without_an_entry(self):
        fake = Fake({"/vms": ["VM.Audit"]}, {"/vms": ["VM.Audit"]})
        rights = latchwend.Rights(fake)
        for number in range(100, 200):
            self.assertEqual(rights.on("/vms", number), {"VM.Audit"})
        self.assertEqual(len(fake.asked), 2)


class Backups(unittest.TestCase):
    def test_count(self):
        backups = [{"vmid": 100, "protected": 1}, {"vmid": 101}, {"volid": "no owner"}]
        storages = {"bk": {"content": ["backup"], "type": "dir", "backups": backups, "cds": 0}}
        fake = Fake({"/storage/bk": ["Datastore.AllocateSpace"], "/vms/100": ["VM.Backup"]})
        entry = latchwend.backup_reach(latchwend.Rights(fake), storages)[0]
        self.assertEqual((entry["seen"], entry["deletable"], entry["protected"]), (3, 1, 1))
        fake = Fake({"/storage/bk": ["Datastore.Allocate"], "/vms/100": ["VM.Backup"]})
        entry = latchwend.backup_reach(latchwend.Rights(fake), storages)[0]
        self.assertEqual((entry["deletable"], entry["guests"]), (1, []))

    def test_shared_storage_is_read_once(self):
        entry = {"storage": "nas", "type": "nfs", "content": "backup,iso", "shared": 1}
        answers = {"/nodes": [{"node": "one"}, {"node": "two"}, {"node": "off"}]}
        for name in ("one", "two"):
            answers[f"/nodes/{name}/storage"] = [entry, {**entry, "storage": "own", "shared": 0}]
            for storage in ("nas", "own"):
                answers[f"/nodes/{name}/storage/{storage}/content?backup"] = [{"vmid": 1}]
                answers[f"/nodes/{name}/storage/{storage}/content?iso"] = []
        notes = []
        found = latchwend.read_storages(Fake({}, answers=answers), notes)
        self.assertEqual({name: len(s["backups"]) for name, s in found.items()}, {"nas": 1, "own": 2})
        self.assertEqual(len(notes), 1)


class Report(unittest.TestCase):
    def test_text(self):
        fake = Fake(
            {"/vms/100": ["VM.Audit", "VM.GuestAgent.Unrestricted"], "/vms/7000": ["VM.Backup"]},
            answers={
                "/cluster/resources": [guest(100, name="files\x1b[31m")],
                "/nodes/one/qemu/100/config": {"agent": 1},
            },
        )
        text = latchwend.show(latchwend.examine(fake, "bob@pve"))
        self.assertIn("Full control of Proxmox: no", text)
        self.assertIn("Guests it can take over: 1 of 2", text)
        self.assertIn("100 files?[31m", text)


class Target(unittest.TestCase):
    def test_forms(self):
        for text, want in {
            "pve": ("pve", 8006),
            "10.0.0.1:443": ("10.0.0.1", 443),
            "https://pve.example.com:8006/#v1:0": ("pve.example.com", 8006),
            "2001:db8::1": ("2001:db8::1", 8006),
            "[2001:db8::1]:9000": ("2001:db8::1", 9000),
        }.items():
            self.assertEqual(latchwend.parse_target(text, None), want)
        self.assertEqual(latchwend.parse_target("pve:1", 2), ("pve", 2))
        for text in ("", "http://pve", "pve:port", "https://"):
            with self.assertRaises(latchwend.Failure):
                latchwend.parse_target(text, None)


class Server(http.server.BaseHTTPRequestHandler):
    seen = []

    def answer(self, body=""):
        self.seen.append((self.command, self.path, dict(self.headers), body))
        status, data = 200, {}
        if self.path.endswith("/access/ticket"):
            status = 401 if "wrong" in body else 200
            data = {"ticket": "PVE:x:y", "CSRFPreventionToken": "z"}
            if "second" in body and "tfa-challenge" not in body:
                data = {"ticket": "PVE:!tfa!", "NeedTFA": 1}
        text = json.dumps({"data": data}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    def do_GET(self):
        self.answer()

    def do_POST(self):
        self.answer(self.rfile.read(int(self.headers["Content-Length"])).decode())

    def log_message(self, *args):
        pass


class Login(unittest.TestCase):
    def setUp(self):
        Server.seen = []
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

        def plain(host, port, timeout, context):
            return http.client.HTTPConnection(host, port, timeout=timeout)

        patch = mock.patch.object(latchwend.http.client, "HTTPSConnection", plain)
        patch.start()
        self.addCleanup(patch.stop)
        self.api = latchwend.Api("127.0.0.1", self.server.server_port)

    def test_password(self):
        self.api.login("bob@pve", "a&b=c", None)
        self.api.get("/version", path="/vms/1")
        (method, path, _, body), (_, asked, headers, _) = Server.seen
        self.assertEqual((method, path), ("POST", "/api2/json/access/ticket"))
        self.assertEqual(body, "username=bob%40pve&password=a%26b%3Dc")
        self.assertEqual(asked, "/api2/json/version?path=%2Fvms%2F1")
        self.assertEqual(headers["Cookie"], "PVEAuthCookie=PVE%3Ax%3Ay")

    def test_second_factor(self):
        self.api.login("second@pve", "x", lambda: "123456")
        self.assertIn("tfa-challenge=PVE%3A%21tfa%21&password=totp%3A123456", Server.seen[1][3])

    def test_token(self):
        self.api.login("bob@pve!t", "secret", None)
        self.api.get("/version")
        self.assertEqual(Server.seen[0][2]["Authorization"], "PVEAPIToken=bob@pve!t=secret")

    def test_wrong_password(self):
        with self.assertRaisesRegex(latchwend.Failure, "refused the login of bob@pve"):
            self.api.login("bob@pve", "wrong", None)

    def test_only_the_login_is_no_get(self):
        self.api.login("bob@pve", "x", None)
        latchwend.examine(self.api, "bob@pve")
        self.assertGreater(len(Server.seen), 5)
        self.assertEqual({entry[0] for entry in Server.seen[1:]}, {"GET"})

    def test_user_without_realm(self):
        with contextlib.redirect_stderr(io.StringIO()) as text, self.assertRaises(SystemExit):
            latchwend.main(["pve", "-u", "bob"])
        self.assertIn("bob@pve or bob@pam", text.getvalue())


if __name__ == "__main__":
    unittest.main()
