# Copyright (C) 2026 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests without a server. Fake holds the answers a Proxmox VE node would give."""

import argparse
import contextlib
import http.client
import http.server
import io
import json
import os
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import quenvelt

ADMIN = "Permissions.Modify"
AGENT_RIGHT = "VM.GuestAgent.Unrestricted"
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
                privs = self.answers["rights of"][params["userid"]]
                return {params["path"]: dict.fromkeys(privs, 1)}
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
            raise quenvelt.Refused(403, "Permission check failed")
        return self.answers[key]


def guest(number, kind="qemu", **more):
    about = {"vmid": number, "name": f"g{number}", "type": kind, "node": "one"}
    return {**about, "status": "running", **more}


def how(ways):
    return [step["how"] for step in ways]


class FullControl(unittest.TestCase):
    def check(self, fake, user="bob@pve", major=9):
        found, groups, users = quenvelt.full_control(fake, user, quenvelt.Rights(fake), major)
        return how(found), groups, users

    def test_root(self):
        self.assertEqual(len(self.check(Fake({}), "root@pam")[0]), 1)

    def test_a_token_of_root_is_not_root(self):
        self.assertEqual(self.check(Fake({}), "root@pam!backup"), ([], [], []))

    def test_permissions_modify(self):
        self.assertEqual(len(self.check(Fake({"/": [ADMIN]}))[0]), 1)
        self.assertEqual(self.check(Fake({"/vms": [ADMIN]})), ([], [], []))

    def blind(self, **more):
        """May change users, but may not see what they are allowed to do."""
        return Fake(
            {"/access/groups": USER_ROLE},
            {"/access/groups": USER_ROLE, "/access/realm": USER_ROLE},
            answers={
                "/access/groups": [{"groupid": "ops", "users": ""}, {"groupid": "admins"}],
                "/access/users": [
                    {"userid": "root@pam"},
                    {"userid": "bob@pve"},
                    {"userid": "eve@pve", "enable": 0},
                    {"userid": "amy@pam"},
                ],
                **more,
            },
        )

    def test_rights_of_others_unknown(self):
        self.assertEqual(self.check(self.blind()), ([], ["admins", "ops"], ["eve@pve"]))

    def test_users_without_any_group(self):
        fake = self.blind(**{"/access/groups": []})
        self.assertEqual(self.check(fake), ([], [], ["eve@pve"]))

    def test_version_8_makes_a_token_for_root(self):
        path = "/access/users/bob%40pve/token/t"
        for user in ("bob@pve", "bob@pve!t"):
            fake = self.blind(**{path: {"privsep": 1}})
            self.assertEqual(self.check(fake, user, 8)[0], ["make an API token for root@pam"])

    def test_version_8_makes_a_token_for_a_member(self):
        groups = [{"groupid": "staff", "users": "amy@ldap"}, {"groupid": "x", "users": "root@pam"}]
        users = [{"userid": "amy@ldap"}, {"userid": "root@pam"}]
        fake = Fake(
            {"/access/groups/staff": ["User.Modify"]},
            answers={"/access/groups": groups, "/access/users": users},
        )
        self.assertEqual(self.check(fake, major=8), ([], [], ["amy@ldap"]))
        self.assertEqual(self.check(fake, major=9), ([], [], []))

    def seeing(self, acl=(), **more):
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
                    {"type": "group", "ugid": "ops", "path": "/vms", "roleid": "Administrator"},
                    *acl,
                ],
                "/access/users": [
                    {"userid": "root@pam"},
                    {"userid": "bob@pve"},
                    {"userid": "eve@pve", "enable": 1},
                    {"userid": "amy@pam"},
                    {"userid": "low@pve"},
                ],
                "rights of": {"eve@pve": [ADMIN], "low@pve": ["VM.Audit"], "amy@pam": [ADMIN]},
                **more,
            },
        )

    def test_join_a_group_or_set_a_password(self):
        want = [
            'add bob@pve to the group "admins", which can do everything',
            "set a new password for eve@pve, who can do everything",
        ]
        self.assertEqual(self.check(self.seeing()), (want, [], []))

    def test_an_entry_of_its_own_beats_the_group(self):
        own = {"type": "user", "ugid": "bob@pve", "path": "/", "roleid": "PVEAuditor"}
        found = self.check(self.seeing(acl=[own]))[0]
        self.assertEqual(
            found[0], 'create a new user in the group "admins", which can do everything'
        )
        own["path"] = "/vms"
        self.assertIn("add bob@pve", self.check(self.seeing(acl=[own]))[0][0])

    def test_entries_of_others_do_not_matter(self):
        others = [
            {"type": "user", "ugid": "eve@pve", "path": "/", "roleid": "Administrator"},
            {"type": "group", "ugid": "bob@pve", "path": "/", "roleid": "PVEAuditor"},
            {"type": "user", "ugid": "ops", "path": "/", "roleid": "Administrator"},
        ]
        found = self.check(self.seeing(acl=others))[0]
        self.assertEqual(len(found), 2)
        self.assertIn('add bob@pve to the group "admins"', found[0])

    def test_named_privileges(self):
        fake = self.seeing()
        found = quenvelt.full_control(fake, "bob@pve", quenvelt.Rights(fake), 9)[0]
        realm = "Realm.AllocateUser on /access/realm/pve"
        self.assertEqual(found[0]["needs"], ["User.Modify on /access/groups"])
        self.assertEqual(found[1]["needs"], ["User.Modify on /access/groups", realm])
        groups = [{"groupid": "leads", "users": "eve@pve"}, {"groupid": "x", "users": "bob@pve"}]
        rights = {
            "/access": ["Sys.Audit"],
            "/access/groups/leads": ["User.Modify"],
            "/access/groups/x": ["User.Modify"],
            "/access/realm/pve": ["Realm.AllocateUser"],
        }
        fake = Fake(rights, answers={**self.seeing().answers, "/access/groups": groups})
        fake.answers["/access/acl"][0]["ugid"] = "leads"
        found = quenvelt.full_control(fake, "bob@pve", quenvelt.Rights(fake), 9)[0]
        one, two = "User.Modify on /access/groups/leads", "User.Modify on /access/groups/x"
        self.assertEqual([step["needs"] for step in found], [[one, two], [one, realm]])

    def test_a_limited_token_makes_a_full_one_for_its_own_user(self):
        users = [{"userid": "bob@pve"}, {"userid": "root@pam"}]
        groups = [{"groupid": "x", "users": "bob@pve"}]
        more = {"/access/users": users, "/access/groups": groups, "rights of": {"bob@pve": [ADMIN]}}
        rights = {"/access": ["Sys.Audit"], "/access/groups/x": ["User.Modify"]}
        fake = Fake(rights, answers={**self.seeing().answers, **more})
        want = ["make an API token for bob@pve, who can do everything"]
        self.assertEqual(self.check(fake, "bob@pve!t", 8)[0], want)
        self.assertEqual(self.check(fake, "bob@pve!t", 9)[0], [])

    def test_a_user_that_is_switched_off(self):
        for state in ({"enable": 0}, {"expire": 5}):
            fake = self.seeing(**{"/access/users": [{"userid": "eve@pve", **state}]})
            found = quenvelt.full_control(fake, "bob@pve", quenvelt.Rights(fake), 9)[0]
            self.assertIn("switched off", found[1]["only"])
        fake = self.seeing(**{"/access/users": [{"userid": "eve@pve", "expire": 1 << 40}]})
        found = quenvelt.full_control(fake, "bob@pve", quenvelt.Rights(fake), 9)[0]
        self.assertNotIn("only", found[1])

    def test_tokens(self):
        path = "/access/users/bob%40pve/token/t"
        joins = self.check(self.seeing(**{path: {"privsep": 0}}), "bob@pve!t")
        self.assertEqual(joins[0], ['add bob@pve to the group "admins", which can do everything'])
        makes = ['create a new user in the group "admins", which can do everything']
        self.assertEqual(self.check(self.seeing(**{path: {}}), "bob@pve!t")[0], makes)
        self.assertEqual(self.check(self.seeing(), "bob@pve!t")[0], makes)

    def test_limited_to_one_group(self):
        groups = [{"groupid": "staff", "users": "bob@pve,amy@pve"}, {"groupid": "admins"}]
        users = [{"userid": "amy@pve"}, {"userid": "eve@pve"}]  # eve is in no group
        answers = {"/access/groups": groups, "/access/users": users}
        fake = Fake({"/access/groups/staff": ["User.Modify"]}, answers=answers)
        self.assertEqual(self.check(fake), ([], ["staff"], []))
        self.assertEqual(self.check(fake, major=8), ([], ["staff"], ["amy@pve"]))
        groups[0]["users"] = "amy@pve"  # bob is no member, so bob may not edit bob
        self.assertEqual(self.check(fake), ([], [], []))


DISKS = {"storage": "disks", "type": "dir", "content": "images,rootdir"}
BACKUPS = {"storage": "bk", "type": "dir", "content": "backup"}
ISOS = {"storage": "cds", "type": "dir", "content": "iso"}
SPACE = ["Datastore.AllocateSpace"]


class Guests(unittest.TestCase):
    def examine(self, rights, config, kind="qemu", new=(), stores=(), version="9.3.1", **more):
        """Everything about guest 100, on a node with these storages."""
        rights = {**rights, "/vms/100": ["VM.Audit", *rights.get("/vms/100", [])]}
        answers = {
            "/version": {"version": version},
            "/cluster/resources": [guest(100, kind, **more.pop("guest", {}))],
            f"/nodes/one/{kind}/100/config": config,
            "/nodes/one/storage": list(stores),
        }
        for store in stores:
            for content in store["content"].split(","):
                answers[f"/nodes/one/storage/{store['storage']}/content?{content}"] = []
        fake = Fake(rights, {"/vms": new}, answers={**answers, **more})
        return quenvelt.examine(fake, "bob@pve")

    def ways(self, privs, config, kind="qemu", paths=None, **more):
        return self.examine({"/vms/100": privs, **(paths or {})}, config, kind, **more)["guests"][
            0
        ]["ways"]

    def test_agent(self):
        on = {"agent": "1"}
        run = ["run commands or set a password as root or SYSTEM with the guest agent"]
        self.assertEqual(how(self.ways(["VM.GuestAgent.Unrestricted"], on)), run)
        self.assertEqual(how(self.ways(["VM.Monitor"], on, version="8.4.1")), run)
        self.assertEqual(how(self.ways([ADMIN], on)), ["give itself every right on it"])
        self.assertEqual(self.ways(["VM.GuestAgent.Unrestricted"], {}), [])
        files = self.ways(["VM.GuestAgent.FileWrite", "VM.GuestAgent.FileRead"], on)
        self.assertEqual([step.get("reads", False) for step in files], [False, True])
        self.assertEqual(self.ways(["VM.GuestAgent.Audit"], on), [])

    def test_a_guest_that_does_not_run(self):
        stopped = {"guest": {"status": "stopped"}}
        found = self.ways([AGENT_RIGHT], {"agent": 1}, **stopped)
        self.assertTrue(found[0]["only"].endswith(" and once somebody starts it"))
        found = self.ways([AGENT_RIGHT, "VM.PowerMgmt"], {"agent": 1}, **stopped)
        self.assertNotIn("starts it", found[0]["only"])
        found = self.ways(["VM.Console"], {"cmode": "shell"}, "lxc", **stopped)
        self.assertEqual(found[0]["only"], "once somebody starts it")

    def test_agent_that_is_off(self):
        privs = ["VM.GuestAgent.Unrestricted", "VM.Config.Options", "VM.PowerMgmt"]
        found = self.ways(privs, {"agent": 0})
        self.assertIn("switch on the guest agent", found[0]["how"])
        self.assertEqual(found[0]["needs"], privs)
        self.assertEqual(self.ways(privs[:2], {"agent": 0}), [])

    def test_a_template_never_runs(self):
        config = {"agent": 1, "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        privs = ["VM.GuestAgent.Unrestricted", "VM.Config.Cloudinit", "VM.PowerMgmt"]
        self.assertEqual(self.ways(privs, config, guest={"template": 1}), [])

    def test_a_guest_that_is_not_listed(self):
        fake = Fake({"/vms/100": ["VM.GuestAgent.Unrestricted", "VM.Console", "VM.Config.Options"]})
        found = quenvelt.examine(fake, "bob@pve")["guests"]
        self.assertEqual((found[0]["id"], found[0]["visible"]), (100, False))
        self.assertEqual(
            [step["only"].partition(" and ")[0] for step in found[0]["ways"]],
            ["if it is a virtual machine", "if it is a container"],
        )
        text = quenvelt.show(quenvelt.examine(fake, "bob@pve"))
        self.assertIn("(if it is a virtual machine and if the agent runs in the guest", text)

    def test_settings_that_cannot_be_read(self):
        fake = Fake({"/vms/100": ["VM.Audit"]}, answers={"/cluster/resources": [guest(100)]})
        notes = quenvelt.examine(fake, "bob@pve")["notes"]
        self.assertIn("the settings of 100 were not read", notes[0])

    def test_settings(self):
        for text in ("1", 1, "enabled=1", "1,type=virtio", "type=virtio,enabled=1"):
            self.assertTrue(quenvelt.is_on(text), text)
        for text in ("0", None, "enabled=0,type=virtio", "type=virtio"):
            self.assertFalse(quenvelt.is_on(text), text)

    def test_cloud_init(self):
        config = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        power = "VM.PowerMgmt"
        self.assertEqual(len(self.ways(["VM.Config.Cloudinit", power], config)), 1)
        self.assertEqual(self.ways(["VM.Config.Cloudinit"], config), [])
        self.assertEqual(self.ways(["VM.Config.Cloudinit", power], {"name": "cloudinit"}), [])
        old = self.ways(["VM.Config.Network", power], config, version="8.4.1")
        self.assertNotIn("only", old[0])
        new = self.ways(["VM.Config.Network", power], config)
        self.assertIn("older than 9.2.11", new[0]["only"])

    def test_other_cd(self):
        privs = ["VM.Config.CDROM", "VM.PowerMgmt", "VM.Console"]
        given = {"stores": [ISOS], "paths": {"/storage/cds": ["Datastore.Audit"]}}
        listed = "/nodes/one/storage/cds/content?iso"
        self.assertEqual(self.ways(privs, {}, **given), [])
        drivers = [{"volid": "cds:iso/virtio-win-0.1.iso"}]
        self.assertEqual(self.ways(privs, {}, **given, **{listed: drivers}), [])
        found = self.ways(privs, {}, **given, **{listed: [{"volid": "cds:iso/debian.iso"}]})
        self.assertIn("one of the CD images", found[0]["only"])
        self.assertEqual(self.ways(privs[:2], {}, **given, **{listed: [{"volid": "x"}]}), [])
        given["paths"]["/storage/cds"] = ["Datastore.AllocateTemplate"]
        found = self.ways(privs, {}, **given)
        self.assertEqual(found[0]["needs"][-1], "Datastore.AllocateTemplate on /storage/cds")
        self.assertEqual(found[0]["only"], "if its disk is not encrypted")

    def test_cd_of_another_node(self):
        store = {"content": {"iso"}, "rights": set(), "nodes": {"one"}, "cds": {"one"}}
        self.assertEqual(quenvelt.cd_for({"cds": store}, "one"), [])
        self.assertEqual(quenvelt.cd_for({"cds": store}, None), [])
        self.assertIsNone(quenvelt.cd_for({"cds": store}, "two"))
        store["cds"] = {None}
        self.assertEqual(quenvelt.cd_for({"cds": store}, "two"), [])
        store.update(cds=set(), rights={"Datastore.AllocateTemplate"})
        self.assertIsNone(quenvelt.cd_for({"cds": store}, "two"))
        self.assertEqual(len(quenvelt.cd_for({"cds": store}, None)), 1)
        store["content"] = {"backup"}
        self.assertIsNone(quenvelt.cd_for({"cds": store}, "one"))
        self.assertIsNone(quenvelt.cd_for({}, None))

    def test_networks(self):
        config = {
            "net0": "virtio=AA:BB,bridge=vmbr0",
            "net1": "name=eth1,bridge=office,tag=7",
            "net2": "virtio=AA:BB,bridge=vmbr2,tag=3,trunks=5;6",
            "net3": "virtio=AA:BB",
            "netmask": "bridge=no",
        }
        zone = "/sdn/zones/localnetwork"
        want = {f"{zone}/vmbr0", "/sdn/zones/campus/office/7", f"{zone}/vmbr2"}
        self.assertEqual(quenvelt.networks(config, {"office": "campus"}), want)

    def test_kind_of_a_backup(self):
        for want, item in (
            ("lxc", {"subtype": "lxc", "volid": "x"}),
            ("qemu", {"subtype": "qemu", "volid": "bk:backup/vzdump-lxc-1.tar"}),
            ("lxc", {"subtype": "unknown", "volid": "bk:backup/vzdump-lxc-1.tar"}),
            ("lxc", {"volid": "vault:backup/ct/200/2026-01-01T00:00:00Z"}),
            ("qemu", {"volid": "vault:backup/vm/100/2026-01-01T00:00:00Z"}),
        ):
            self.assertEqual(quenvelt.backup_kind(item), want)

    def test_container_console(self):
        console, options, power = "VM.Console", "VM.Config.Options", "VM.PowerMgmt"
        self.assertEqual(self.ways([console], {}, "lxc"), [])
        self.assertEqual(len(self.ways([console], {"cmode": "shell"}, "lxc")), 1)
        self.assertNotIn("only", self.ways([console, options, power], {}, "lxc")[0])
        self.assertIn("restart", self.ways([console, options], {}, "lxc")[0]["only"])
        self.assertEqual(self.ways([options, power], {}, "lxc"), [])
        needs = [step["needs"] for step in self.ways([console, options, power], {}, "lxc")]
        self.assertEqual(needs, [[console, options, power]])

    PATHS = {"/storage/bk": SPACE, "/storage/disks": SPACE}
    BOX = {"unprivileged": 1, "net0": "name=eth0,bridge=vmbr0,tag=5"}

    def copy(self, privs, config, kind="lxc", stores=(BACKUPS, DISKS), **more):
        paths = {**self.PATHS, **more.pop("paths", {})}
        return self.ways(privs, config, kind, paths, stores=stores, **more)

    def test_back_up_and_restore_a_container(self):
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, new=new), [])  # no network right
        found = self.copy(["VM.Backup"], self.BOX, new=[*new, "VM.Config.Network"])
        self.assertEqual(
            found[0]["needs"],
            [
                "VM.Backup",
                "Datastore.AllocateSpace on /storage/bk",
                "Datastore.AllocateSpace on /storage/disks",
                "VM.Allocate, VM.PowerMgmt, VM.Config.Network, VM.Console on a new guest",
            ],
        )
        self.assertIn("6.1.16", found[0]["only"])
        # Version 8 wants a network on every restore, so it takes another one.
        old = {"new": [*new, "VM.Config.Network", "VM.Config.Options"], "version": "8.4.1"}
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, **old), [])
        other = {"/sdn/zones/localnetwork/vmbr7": ["SDN.Use"]}
        found = self.copy(["VM.Backup"], self.BOX, paths=other, **old)
        self.assertIn("SDN.Use on /sdn/zones/localnetwork/vmbr7", found[0]["needs"])
        use = {"/sdn/zones/localnetwork/vmbr0/5": ["SDN.Use"]}
        given = {"new": new, "paths": use}
        found = self.copy(["VM.Backup"], self.BOX, **given)
        self.assertIn("SDN.Use on /sdn/zones/localnetwork/vmbr0/5", found[0]["needs"])
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, version="8.4.1", **given), [])
        given["new"] = [*new, "VM.Config.Options"]
        found = self.copy(["VM.Backup"], self.BOX, version="8.4.1", **given)
        self.assertNotIn("only", found[0])
        self.assertEqual(self.copy([], self.BOX, **given), [])
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, paths=use, new=new[1:]), [])
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, stores=[BACKUPS], **given), [])
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, stores=[DISKS], **given), [])

    def test_containers_that_only_root_may_restore(self):
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        self.assertEqual(self.copy(["VM.Backup"], {"unprivileged": 0}, new=new), [])
        root = {"/": ["Sys.Modify"]}
        found = self.copy(["VM.Backup"], {}, new=new, paths=root)
        self.assertIn("Sys.Modify on /", found[0]["needs"])
        volume = {"unprivileged": 1, "mp0": "disks:vm-100-disk-1,mp=/data", "hookscript": "/x"}
        self.assertEqual(len(self.copy(["VM.Backup"], volume, new=new, paths=root)), 1)
        folder = {"unprivileged": 1, "mp0": "/srv/data,mp=/data"}
        self.assertEqual(self.copy(["VM.Backup"], folder, new=new, paths=root), [])

    def test_restore_a_container_over_itself(self):
        privs = ["VM.Backup", "VM.PowerMgmt", "VM.Console"]
        box = {"unprivileged": 1}
        self.assertIn("over itself", self.copy(privs, box)[0]["how"])
        self.assertEqual(self.copy(privs, box, version="8.4.1"), [])
        self.assertEqual(self.copy(privs, {**box, "protection": 1}), [])
        self.assertEqual(self.copy(privs, self.BOX), [])
        self.assertEqual(self.copy(privs, {}), [])
        self.assertEqual(self.copy(privs, {**box, "mp0": "/srv,mp=/srv"}), [])
        self.assertEqual(self.copy(privs[:2], box), [])

    def test_clone(self):
        disk = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit"]
        found = self.copy(["VM.Clone"], disk, "qemu", new=new)
        self.assertEqual(how(found), ["clone it to a new guest and open that"])
        self.assertEqual(self.copy(["VM.Clone"], disk, "qemu", new=new[:2]), [])
        self.assertEqual(self.copy(["VM.Clone"], {**disk, "hostpci0": "x"}, "qemu", new=new), [])
        disk_of_node = {**disk, "sata0": "/dev/sdb"}
        self.assertEqual(self.copy(["VM.Clone"], disk_of_node, "qemu", new=new), [])
        net = {**disk, "net0": "virtio=AA:BB,bridge=vmbr0"}
        self.assertEqual(self.copy(["VM.Clone"], net, "qemu", new=new), [])
        given = {"new": new, "guest": {"template": 1}}
        self.assertEqual(len(self.copy(["VM.Clone"], disk, "qemu", **given)), 1)
        self.assertEqual(self.copy(["VM.Backup"], disk, "qemu", **given), [])

    def test_clone_a_container(self):
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        self.assertEqual(self.copy(["VM.Clone"], {}, new=new), [])  # nobody knows its password
        new.append("VM.Config.Options")
        self.assertIn("stops it", self.copy(["VM.Clone"], {}, new=new)[0]["only"])
        for more in ({"status": "stopped"}, {"template": 1}):
            self.assertNotIn("only", self.copy(["VM.Clone"], {}, new=new, guest=more)[0])
        for more in ("VM.Snapshot", "VM.PowerMgmt"):
            self.assertNotIn("only", self.copy(["VM.Clone", more], {}, new=new)[0])
        net = {"net0": "name=eth0,bridge=vmbr0"}  # a clone keeps its network
        found = self.copy(["VM.Clone"], net, new=[*new, "VM.Config.Network"])
        self.assertEqual(found, [])
        folder = {"mp0": "volume=/srv,mp=/srv"}
        self.assertEqual(self.copy(["VM.Clone"], folder, new=new), [])
        self.assertEqual(len(self.copy(["VM.Clone"], {"description": "/srv"}, new=new)), 1)

    def test_a_copy_has_to_be_opened(self):
        """Reading files is not enough, and disks for one kind do not hold the other."""
        on, new = {"agent": 1}, ["VM.Allocate", "VM.PowerMgmt", "VM.GuestAgent.FileRead"]
        self.assertEqual(self.copy(["VM.Clone"], on, "qemu", new=new), [])
        new.append("VM.GuestAgent.FileWrite")
        self.assertEqual(len(self.copy(["VM.Clone"], on, "qemu", new=new)), 1)
        for content, count in (("rootdir", 0), ("images", 1)):
            stores = [{**DISKS, "content": content}]
            found = self.copy(["VM.Clone"], on, "qemu", new=new, stores=stores)
            self.assertEqual(len(found), count)
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        for content, count in (("rootdir", 1), ("images", 0)):
            stores = [{**DISKS, "content": content}]
            found = self.copy(["VM.Clone"], {}, new=new, stores=stores)
            self.assertEqual(len(found), count)

    def test_a_running_machine_can_be_cloned(self):
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        found = self.copy(["VM.Clone"], {"agent": 1}, "qemu", new=new)
        self.assertEqual(found[0]["only"], "if the agent runs in the guest and allows it")

    def test_storage_of_another_node(self):
        store = {"content": {"images"}, "rights": set(SPACE), "nodes": {"one"}}
        self.assertTrue(quenvelt.storage_for({"d": store}, "one", "images"))
        self.assertTrue(quenvelt.storage_for({"d": store}, None, "images"))
        self.assertIsNone(quenvelt.storage_for({"d": store}, "two", "images"))
        store["rights"] = set()
        self.assertIsNone(quenvelt.storage_for({"d": store}, "one", "images"))

    def test_copy_of_an_open_shell(self):
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        found = self.copy(["VM.Clone"], {"cmode": "shell"}, new=new)
        self.assertEqual(found[0]["needs"][0], "VM.Clone")

    def test_a_pool_gives_rights_on_the_copy(self):
        pool = {"/pool/lab": ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]}
        found = self.copy(["VM.Backup"], {"unprivileged": 1}, paths=pool)
        self.assertEqual(
            how(found), ["back it up, restore it as a new guest in the pool lab and open that"]
        )

    def test_every_right_on_the_copy(self):
        found = self.copy(["VM.Backup"], self.BOX, new=[ADMIN])
        self.assertEqual(found[0]["needs"][-1], "Permissions.Modify on a new guest")

    def test_network_of_another_zone(self):
        net = {"unprivileged": 1, "net0": "name=eth0,bridge=office"}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        paths = {"/sdn/zones/campus/office": ["SDN.Use"]}
        given = {"/cluster/sdn/vnets": [{"vnet": "office", "zone": "campus"}]}
        self.assertEqual(len(self.copy(["VM.Clone"], net, new=new, paths=paths, **given)), 1)
        self.assertEqual(self.copy(["VM.Clone"], net, new=new, paths=paths), [])

    def test_new_names_of_storage_contents(self):
        stores = (BACKUPS, {**DISKS, "content": "vm-vol,ct-vol"})
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        found = self.copy(["VM.Backup"], {"unprivileged": 1}, new=new, stores=stores)
        self.assertEqual(len(found), 1)

    def test_somebody_elses_backup(self):
        privs = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        pool = {"/pool/p": [*privs, "VM.Config.Network"]}
        listed = "/nodes/one/storage/bk/content?backup"
        backups = [{"volid": "bk:backup/vzdump-lxc-300-x.tar", "vmid": 300, "subtype": "lxc"}]
        paths = {"/storage/bk": ["Datastore.Allocate"], "/storage/disks": SPACE, **pool}
        for others, status in (([], None), (["VM.Audit"], "deleted")):
            report = self.examine(
                paths, {}, new=others, stores=[BACKUPS, DISKS], **{listed: backups}
            )
            other = report["guests"][1]
            self.assertEqual((other["id"], other["type"], other["status"]), (300, "lxc", status))
            want = ["restore its backup as a new guest in the pool p and open that"]
            self.assertEqual(how(other["ways"]), want)
            self.assertEqual(other["ways"][0]["only"], "if it is unprivileged")
        orphan = {"volid": "bk:backup/old.tar"}
        given = {"stores": [BACKUPS, DISKS], listed: [*backups, orphan]}
        config = {"cmode": "shell"}  # 100 would be easy to open, but this is not its backup
        report = self.examine({**paths, "/": ["Sys.Modify"]}, config, "lxc", **given)
        self.assertEqual(report["guests"][0]["ways"], [])
        self.assertEqual(len(report["guests"][1]["ways"]), 1)
        self.assertEqual(len(self.examine(paths, {}, **given)["guests"]), 2)
        paths["/storage/bk"] = SPACE
        report = self.examine(paths, {}, stores=[BACKUPS, DISKS], **{listed: backups})
        self.assertEqual([found["id"] for found in report["guests"]], [100])
        paths["/storage/bk"] = [ADMIN]
        report = self.examine(paths, {}, stores=[BACKUPS, DISKS], **{listed: backups})
        self.assertIn("Permissions.Modify on /storage/bk", report["guests"][1]["ways"][0]["needs"])

    def test_one_question_for_all_guests_without_an_entry(self):
        fake = Fake({"/vms": ["VM.Audit"]}, {"/vms": ["VM.Audit"]})
        rights = quenvelt.Rights(fake)
        for number in range(100, 200):
            self.assertEqual(rights.on("/vms", number), {"VM.Audit"})
        self.assertEqual(len(fake.asked), 2)


def backup(number, when, **more):
    name = f"bk:backup/vzdump-qemu-{number}-2026_01_{when:02}-01_00_00.vma"
    return {"volid": name, "vmid": number, "ctime": when, "node": "one", **more}


class Backups(unittest.TestCase):
    def reach(self, rights, backups, seen=(), kind="dir"):
        fake = Fake(rights)
        found = quenvelt.Rights(fake)
        store = {"content": {"backup"}, "type": kind, "backups": backups}
        store["rights"] = found.on("/storage", "bk")
        return quenvelt.backup_reach(found, {"bk": store}, seen)[0]

    def test_guests_it_may_back_up(self):
        backups = [backup(100, 1, protected=1), backup(101, 1), {"volid": "bk:backup/old.vma"}]
        rights = {"/storage/bk": SPACE, "/vms/100": ["VM.Backup"]}
        entry = self.reach(rights, backups)
        self.assertEqual((entry["seen"], entry["deletable"], entry["protected"]), (3, 1, 1))
        self.assertEqual(entry["guests"], [100])
        needs = [["VM.Backup", "Datastore.AllocateSpace on /storage/bk"]]
        self.assertEqual([step["needs"] for step in entry["ways"]], needs)

    def test_whole_storage(self):
        odd = {**backup(100, 3), "volid": "bk:backup/vzdump-qemu-100-mine.vma"}
        backups = [backup(100, 1), backup(100, 2, protected=1), backup(101, 1), odd]
        backups += [{"volid": "bk:backup/old.vma"}]
        entry = self.reach({"/storage/bk": ["Datastore.Allocate"]}, backups)
        # the older one of 100 and the one without a guest
        self.assertEqual((entry["deletable"], entry["guests"], entry["protected"]), (2, [100], 0))
        self.assertEqual(len(entry["ways"]), 2)

    def test_whole_storage_and_the_guest(self):
        """VM.Backup on the guest needs another right on the storage."""
        rights = {"/storage/bk": ["Datastore.Allocate"], "/vms/100": ["VM.Backup"]}
        self.assertEqual(self.reach(rights, [backup(100, 1)])["deletable"], 0)
        rights["/storage/bk"] = ["Datastore.Audit"]
        entry = self.reach(rights, [backup(100, 1), backup(100, 2)])
        self.assertEqual(entry["deletable"], 0)

    def test_backup_server(self):
        """Its backups have other names, and the newest of each kind stays."""
        names = ("vm/100/2026-01-01", "vm/100/2026-01-02", "ct/100/2026-01-01")
        backups = [
            {"volid": f"vault:backup/{name}T00:00:00Z", "vmid": 100, "ctime": when}
            for when, name in enumerate(names)
        ]
        rights = {"/storage/bk": ["Datastore.Allocate"]}
        self.assertEqual(self.reach(rights, backups, kind="pbs")["deletable"], 1)
        self.assertEqual(self.reach(rights, backups)["deletable"], 0)

    def test_storage_without_backups(self):
        fake = Fake({"/storage/x": ["Datastore.Allocate"]})
        rights = quenvelt.Rights(fake)
        store = {"content": {"iso"}, "type": "dir", "backups": [], "rights": set()}
        self.assertEqual(quenvelt.backup_reach(rights, {"x": store}), [])

    def test_a_guest_without_rights(self):
        """NoAccess on one guest is not in the first answer of the server."""
        entry = self.reach({"/storage/bk": SPACE, "/vms": ["VM.Backup"]}, [backup(100, 1)])
        self.assertEqual(entry["deletable"], 0)

    def test_storages(self):
        entry = {"storage": "nas", "type": "nfs", "content": "backup,iso", "shared": 1}
        own = {**entry, "storage": "own", "shared": 0}
        off = {"node": "off", "status": "offline"}
        answers = {"/nodes": [{"node": "one"}, {"node": "two"}, off]}
        for name in ("one", "two"):
            answers[f"/nodes/{name}/storage"] = [entry, own, {**own, "storage": "z", "active": 0}]
            answers[f"/nodes/{name}/storage/nas/content?backup"] = [{"vmid": 1}]
            answers[f"/nodes/{name}/storage/own/content?backup"] = [{"vmid": 1}]
            answers[f"/nodes/{name}/storage/own/content?iso"] = [{"volid": "own:iso/x.iso"}]
        notes, fake = [], Fake({}, answers=answers)
        found = quenvelt.read_storages(fake, quenvelt.Rights(fake), notes)
        count = {name: len(storage["backups"]) for name, storage in found.items()}
        self.assertEqual(count, {"nas": 1, "own": 2, "z": 0})
        self.assertEqual(found["own"]["cds"], {"one", "two"})
        text = " ".join(notes)
        for part in ("node off is offline", "storage z does not work on one", "nas on one was not"):
            self.assertIn(part, text)


WHOLE = """\
bob@pve on pve (Proxmox VE 9.3.1)

Full control of Proxmox: MAYBE
  - can put a user into these groups: ops
  - can log in as these users: eve@pve
      but may not see what they are allowed to do

Guests it can take over: 2 of 4
  100 web, 101 (deleted)
    - open it (on Mondays)
        with VM.Console, SDN.Use
  102 (name not visible)
    - read it

Backups it can delete: 4 of 7
  a: 3, of guests 100, 101
    - open it (on Mondays)
        with VM.Console, SDN.Use
    1 protected, but it can remove the protection
  b: 1
    the Proxmox Backup Server has its own rules and may refuse
  b: can read the files inside 2 backups

Note: something"""


class Report(unittest.TestCase):
    def test_text(self):
        fake = Fake(
            {"/vms/100": ["VM.Audit", "VM.GuestAgent.Unrestricted"], "/vms/7000": ["VM.Backup"]},
            answers={
                "/cluster/resources": [guest(100, name="files\x1b[31m")],
                "/nodes/one/qemu/100/config": {"agent": 1},
            },
        )
        text = quenvelt.show(quenvelt.examine(fake, "bob@pve"))
        self.assertIn("Full control of Proxmox: no", text)
        self.assertIn("Guests it can take over: 1 of 2", text)
        self.assertIn("100 files?[31m", text)
        self.assertNotIn("Note", text)

    def test_whole_text(self):
        """Every kind of line once."""
        ways = [quenvelt.way("open it", "VM.Console", "SDN.Use", only="on Mondays")]
        entry = {"name": None, "type": "lxc", "status": None, "visible": False, "template": False}
        report = {
            "host": "pve",
            "user": "bob@pve",
            "version": "9.3.1",
            "full_control": [],
            "groups_with_unknown_rights": ["ops"],
            "users_with_unknown_rights": ["eve@pve"],
            "guests": [
                {**entry, "id": 100, "name": "web", "ways": ways},
                {**entry, "id": 101, "status": "deleted", "ways": ways},
                {**entry, "id": 102, "ways": [quenvelt.way("read it", reads=True)]},
                {**entry, "id": 103, "ways": []},
            ],
            "backups": [
                {"storage": "a", "type": "dir", "seen": 5, "deletable": 3, "protected": 1,
                 "guests": [100, 101], "ways": ways},
                {"storage": "b", "type": "pbs", "seen": 2, "deletable": 1, "protected": 0,
                 "guests": [], "ways": []},
                {"storage": "c", "type": "pbs", "seen": 0, "deletable": 0, "protected": 0,
                 "guests": [], "ways": []},
            ],
            "notes": ["something"],
        }
        self.assertEqual(quenvelt.show(report), WHOLE)
        report["full_control"] = [quenvelt.way("this is root@pam")]
        text = quenvelt.show(report)
        self.assertIn("Full control of Proxmox: YES\n  - this is root@pam\n", text)
        self.assertIn("Guests and backups: all of them", text)
        report.update(full_control=[], groups_with_unknown_rights=[])
        self.assertIn("MAYBE\n  - can log in as these users: eve@pve\n", quenvelt.show(report))
        report.update(users_with_unknown_rights=[], groups_with_unknown_rights=["ops"])
        text = quenvelt.show(report)
        self.assertIn("MAYBE\n  - can put a user into these groups: ops\n", text)
        self.assertNotIn("log in as", text)

    def test_note_about_older_packages(self):
        fake = Fake({"/access/groups": ["User.Modify"]}, answers={"/access/users": []})
        self.assertIn("older than 9.2.4", quenvelt.show(quenvelt.examine(fake, "bob@pve")))
        fake.rights["/"] = {ADMIN: 1}
        self.assertEqual(quenvelt.examine(fake, "bob@pve")["notes"], [])
        del fake.rights["/"]
        fake.answers["/version"] = {"version": "8.4.1"}
        self.assertEqual(quenvelt.examine(fake, "bob@pve")["notes"], [])

    def test_note_about_guests_that_are_not_listed(self):
        for privs, notes in ((["VM.Backup"], 1), (["Datastore.Audit"], 0), (["VM.Audit"], 0)):
            fake = Fake({}, {"/vms": privs})
            self.assertEqual(len(quenvelt.examine(fake, "bob@pve")["notes"]), notes)


class Target(unittest.TestCase):
    def test_forms(self):
        for text, want in {
            "pve": ("pve", 8006),
            "10.0.0.1:443": ("10.0.0.1", 443),
            "https://pve.example.com:8006/#v1:0": ("pve.example.com", 8006),
            "2001:db8::1": ("2001:db8::1", 8006),
            "[2001:db8::1]:9000": ("2001:db8::1", 9000),
        }.items():
            self.assertEqual(quenvelt.parse_target(text, None), want)
        self.assertEqual(quenvelt.parse_target("pve:1", 2), ("pve", 2))
        for text in ("", "http://pve", "pve:port", "https://", "pve:0", "pve:70000"):
            with self.assertRaises(ValueError):
                quenvelt.parse_target(text, None)

    def test_fingerprint(self):
        want = ":".join(["AB"] * 32)
        for text in (want, want.lower(), "ab" * 32):
            self.assertEqual(quenvelt.parse_fingerprint(text), want)
        for text in ("ab" * 20, "xy" * 32, ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                quenvelt.parse_fingerprint(text)


class Server(http.server.BaseHTTPRequestHandler):
    seen = []
    text = None
    status = 200

    def answer(self, body=""):
        self.seen.append((self.command, self.path, dict(self.headers), body))
        status, data = self.status, {}
        if self.path.endswith("/access/ticket"):
            status = 401 if "wrong" in body else status
            data = {"ticket": "PVE:x:y", "CSRFPreventionToken": "z"}
            if "Bob" in body:
                data["username"] = "bob@corp"
            if "second" in body and "tfa-challenge" not in body:
                data = {"ticket": "PVE:!tfa!", "NeedTFA": 1}
        if self.path.endswith(("/domains", "/groups", "/nodes", "/users", "/resources")):
            data = []
        text = (json.dumps({"data": data}) if self.text is None else self.text).encode()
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
        self.server.handle_error = lambda *_: None  # clients that hang up
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

        def plain(host, port, timeout, context):
            return http.client.HTTPConnection(host, port, timeout=timeout)

        patch = mock.patch.object(quenvelt, "Connection", plain)
        patch.start()
        self.addCleanup(patch.stop)
        self.api = quenvelt.Api("127.0.0.1", self.server.server_port)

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
        with self.assertRaisesRegex(quenvelt.Failure, "refused the login of bob@pve"):
            self.api.login("bob@pve", "wrong", None)

    def test_only_the_login_is_no_get(self):
        self.api.login("bob@pve", "x", None)
        quenvelt.examine(self.api, "bob@pve")
        self.assertGreater(len(Server.seen), 5)
        self.assertEqual({entry[0] for entry in Server.seen[1:]}, {"GET"})

    def run_main(self, *arguments):
        """What the program prints, or the error it ends with."""
        out, err = io.StringIO(), io.StringIO()
        target = f"127.0.0.1:{self.server.server_port}"
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with mock.patch("sys.argv", ["x", target, *arguments]):
                try:
                    quenvelt._run()
                except SystemExit as end:
                    return str(end.code) + err.getvalue()
        return out.getvalue()

    def test_program(self):
        self.assertIn("Full control of Proxmox: no", self.run_main("-u", "bob@pve", "-p", "x"))
        report = json.loads(self.run_main("-u", "bob@pve", "-p", "x", "--json"))
        self.assertEqual(report["full_control"], [])

    def test_name_as_the_server_writes_it(self):
        self.assertEqual(self.api.login("Bob@corp", "x", None), "bob@corp")

    def test_secret_that_no_token_has(self):
        for secret in ("caf\u00e9-abcxyz", "two\r\nabcxyz"):
            text = self.run_main("-u", "bob@pve!t", "-p", secret)
            self.assertIn("a letter that no token has", text)
            self.assertNotIn("abcxyz", text)
        self.assertEqual(Server.seen, [])
        self.api.login("bob@pve!t", " secret\n", None)
        self.assertEqual(self.api.headers["Authorization"], "PVEAPIToken=bob@pve!t=secret")

    def test_password_in_any_language(self):
        self.api.login("bob@pve", "p\u00e4ss", None)
        self.assertTrue(Server.seen[0][3].endswith("password=p%C3%A4ss"))

    def test_answers_that_make_no_sense(self):
        for text in ("null", "[]", "3", '{"data": null}', "<html>", ""):
            with mock.patch.object(Server, "text", text):
                printed = self.run_main("-u", "a@pve", "-p", "x")
                self.assertIn("did not answer like Proxmox", printed)
        with mock.patch.object(Server, "text", '{"data": []}'):
            self.assertIn("does not understand", self.run_main("-u", "a@pve", "-p", "x"))

    def test_a_connection_that_the_server_has_closed(self):
        self.api.login("bob@pve", "x", None)
        for error in (http.client.RemoteDisconnected("closed"), ConnectionResetError()):
            old = self.api.connection
            with mock.patch.object(old, "getresponse", side_effect=error):
                self.api.get("/version")
            self.assertIsNot(self.api.connection, old)

    def test_a_server_that_does_not_answer(self):
        old = self.api.connection = mock.Mock()
        old.getresponse.side_effect = TimeoutError()
        with self.assertRaisesRegex(quenvelt.Failure, "no answer from .*: TimeoutError"):
            self.api.get("/version")
        self.server.shutdown()
        self.server.server_close()
        with self.assertRaisesRegex(quenvelt.Failure, "no answer from .*refused"):
            self.api.get("/version")

    def test_other_errors_of_the_login(self):
        with mock.patch.object(Server, "status", 500):
            with self.assertRaisesRegex(quenvelt.Refused, "500"):
                self.api.login("bob@pve", "x", None)
            self.assertIn("500", self.run_main("-u", "bob@pve", "-p", "x"))

    def test_a_token_is_refused_at_the_first_question(self):
        with mock.patch.object(Server, "status", 401):
            text = self.run_main("-u", "bob@pve!t", "-p", "x")
        self.assertIn("refused the login of bob@pve!t", text)

    def test_what_it_asks_for(self):
        for user, want in (("bob@pve", "Password bob"), ("bob@pve!t", "Secret of the token bob")):
            with mock.patch.object(quenvelt.getpass, "getpass", return_value="x") as asked:
                self.run_main("-u", user)
            self.assertIn(want, asked.call_args[0][0])

    def test_nobody_types_the_password(self):
        with mock.patch.object(quenvelt.getpass, "getpass", side_effect=EOFError):
            self.assertIn("nothing was typed in", self.run_main("-u", "bob@pve"))

    def test_bad_target(self):
        with contextlib.redirect_stderr(io.StringIO()) as text:
            with self.assertRaises(SystemExit) as end:
                quenvelt.main(["http://pve", "-u", "bob@pve"])
        self.assertEqual(end.exception.code, 2)
        self.assertIn("not a host name or address", text.getvalue())

    def test_user_without_realm(self):
        with contextlib.redirect_stderr(io.StringIO()) as text, self.assertRaises(SystemExit):
            quenvelt.main(["pve", "-u", "bob"])
        self.assertIn("bob@pve or bob@pam", text.getvalue())


@unittest.skipUnless(shutil.which("openssl"), "needs openssl to make a certificate")
class Certificate(unittest.TestCase):
    """Nothing may be sent to a server whose certificate was not accepted."""

    @classmethod
    def certificate(cls, name):
        """Make a new certificate, use it from now on and return its fingerprint."""
        path = os.path.join(cls.folder, name + ".pem")
        command = "openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=pve".split()
        subprocess.run(
            [*command, "-keyout", path, "-out", path + ".crt"],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        cls.context.load_cert_chain(path + ".crt", path)
        command = "openssl x509 -noout -fingerprint -sha256 -in".split()
        shown = subprocess.run([*command, path + ".crt"], check=True, stdout=subprocess.PIPE)
        return shown.stdout.decode().strip().partition("=")[2]

    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.folder)
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.fingerprint = cls.certificate("first")
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        cls.server.handle_error = lambda *_: None  # clients that hang up
        cls.server.socket = cls.context.wrap_socket(
            cls.server.socket, server_side=True, do_handshake_on_connect=False
        )
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)

    def login(self, **given):
        Server.seen = []
        api = quenvelt.Api("127.0.0.1", self.server.server_port, timeout=5, **given)
        api.login("bob@pve", "x", None)
        return api

    def test_not_trusted(self):
        with self.assertRaisesRegex(quenvelt.Failure, "--fingerprint " + self.fingerprint):
            self.login()
        self.assertEqual(Server.seen, [])

    def test_fingerprint(self):
        self.login(pin=self.fingerprint)
        self.assertEqual(len(Server.seen), 1)

    def test_another_fingerprint(self):
        with self.assertRaisesRegex(quenvelt.Failure, "another fingerprint"):
            self.login(pin=":".join(["AB"] * 32))
        self.assertEqual(Server.seen, [])

    def test_any_certificate(self):
        self.login(insecure=True)
        self.assertEqual(len(Server.seen), 1)

    def test_another_certificate_after_the_login(self):
        """The server closes the connection after every answer, so this is a new one."""
        api = self.login(pin=self.fingerprint)
        type(self).fingerprint = self.certificate("second")
        with self.assertRaisesRegex(quenvelt.Failure, "another fingerprint"):
            api.get("/version")
        self.assertEqual(len(Server.seen), 1)


if __name__ == "__main__":
    unittest.main()
