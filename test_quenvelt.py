# Copyright (C) 2026 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests without a server. Fake holds the answers a Proxmox VE node would give."""

import argparse
import collections
import contextlib
import copy
import errno
import http.client
import http.server
import io
import itertools
import json
import os
import random
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import quenvelt

ADMIN = "Permissions.Modify"
REALMS = "/access/realm"
AGENT_RIGHT = "VM.GuestAgent.Unrestricted"
CLOUD = "if cloud-init is installed in it"
USER_ROLE = ["User.Modify", "Realm.AllocateUser", "Group.Allocate"]
OLD = (8, 4, 1)


AUDIT = "Datastore.Audit"
WHOLE_STORAGE = ["Datastore.Allocate", AUDIT]


ROLES = [  # as every account sees them, but shorter
    {"roleid": "Administrator", "privs": f"{ADMIN},Sys.Modify,Sys.Audit,VM.Audit", "special": 1},
    {"roleid": "PVEAuditor", "privs": "Sys.Audit,VM.Audit", "special": 1},
    {"roleid": "PVEVMUser", "privs": "VM.Audit,VM.Console", "special": 1},
    {"roleid": "NoAccess", "privs": "", "special": 1},
    {"roleid": "Deploy", "privs": "Sys.Modify,VM.Audit", "special": 0},
    {"roleid": "Watch", "privs": "Sys.Audit", "special": 0},
]


class Fake:
    """Answers GET requests from a dictionary. A missing path is refused with 403.

    Like a real node, it leaves out what the account may not see.
    """

    host = "pve.example.com"

    def __init__(self, rights, inherited=None, **answers):
        self.inherited = inherited or {}
        self.rights = {
            path: {name: int(name in self.inherited.get(path, ())) for name in privs}
            for path, privs in rights.items()
        }
        self.asked = []
        self.answers = {
            "/version": {"version": "9.3.1"},
            "/access/groups": [],
            "/access/users": [],
            "/access/domains": [{"realm": "pam", "type": "pam"}, {"realm": "pve", "type": "pve"}],
            "/access/roles": ROLES,
            "/nodes": [{"node": "one"}],
            "/nodes/one/storage": [],
            "/nodes/one/network": [{"iface": "vmbr0", "type": "bridge"}],
            "/cluster/resources": [],
            "/cluster/sdn/vnets": [],
            "/cluster/replication": [],
            "/access/tfa": [],
            "/cluster/nextid": quenvelt.Refused(400, "x", "VM already exists"),
        }
        self.answers.update(answers.pop("answers", {}))

    def get(self, url, **params):
        self.asked.append((url, params))
        if url == "/access/permissions":
            if "userid" in params:
                privs = self.answers["rights of"][params["userid"]]
                if isinstance(privs, dict):
                    privs = privs.get(params["path"])
                return {params["path"]: dict.fromkeys(privs, 1)} if privs else {}
            if not params:  # paths without any right, as with NoAccess, are left out
                return {path: privs for path, privs in self.rights.items() if privs}
            privs = self.on(params["path"])
            return {params["path"]: privs} if privs else {}
        key = url + "?" + params["content"] if "content" in params else url
        if "running" in params and url + "?running" in self.answers:  # by default, nothing waits
            key = url + "?running"
        if f"{url}?{params.get('vmid')}" in self.answers:
            key = f"{url}?{params['vmid']}"
        if url.endswith("/pending") and url not in self.answers:
            config = self.get(url[: -len("pending")] + "config")
            return [{"key": name, "value": value} for name, value in config.items()]
        base, middle, name = url.partition("/snapshot")
        if middle and url not in self.answers:  # by default, it has the settings of now
            config = dict(self.get(f"{base}/config"))
            parent = config.pop("parent", None)
            if name:
                return config
            return [{"name": "current"}, *([{"name": parent, "snaptime": 1}] if parent else [])]
        if url.startswith("/nodes/") and url.endswith("/version"):
            key = url if url in self.answers else "/version"
        if key not in self.answers:
            raise quenvelt.Refused(403, "Permission check failed")
        answer = self.answers[key]
        if isinstance(answer, Exception):
            raise answer
        if "content" in params and not self.may_read(url.split("/")[4]):
            raise quenvelt.Refused(403, "Permission check failed")
        if isinstance(answer, list):
            return [entry for entry in answer if self.shows(url, params, entry)]
        return answer

    def on(self, path):
        """The rights on a path, from the nearest one above it if it has no entry."""
        if path in self.rights:
            return self.rights[path]
        while path:
            path = path.rpartition("/")[0]
            if path in self.inherited:
                return dict.fromkeys(self.inherited[path], 1)
        return {}

    def may_read(self, storage):
        return self.on(f"/storage/{storage}").keys() & {AUDIT, "Datastore.AllocateSpace"}

    def shows(self, url, params, entry):
        if url == "/access/groups":
            sees = {"User.Modify", "Sys.Audit", "Group.Allocate"}
            return self.on(f"{url}/{entry['groupid']}").keys() & sees
        if url == "/cluster/sdn/vnets":
            path = f"/sdn/zones/{entry['zone']}/{entry['vnet']}"
            return self.on(path).keys() & {"SDN.Audit", "SDN.Allocate"}
        if url.endswith("/network"):
            path = f"/sdn/zones/{entry.get('zone', 'localnetwork')}/{entry['iface']}"
            paths = [path] + [name for name in self.rights if name.startswith(path + "/")]
            return any(self.on(name).keys() & {"SDN.Audit", "SDN.Use"} for name in paths)
        if url.endswith("/storage"):
            return self.may_read(entry["storage"])
        if params.get("content") == "backup":
            mine = self.on(f"/storage/{url.split('/')[4]}")
            whole = "Datastore.Allocate" in mine
            owner = entry.get("vmid")
            return whole or (owner and "VM.Backup" in self.on(f"/vms/{owner}") and
                             "Datastore.AllocateSpace" in mine)
        return True


def guest(number, kind="qemu", **more):
    about = {"vmid": number, "name": f"g{number}", "type": kind, "node": "one"}
    return {**about, "status": "running", **more}


def how(ways):
    return [step["how"] for step in ways]


class FullControl(unittest.TestCase):
    def find(self, fake, user="bob@pve", version=(9, 3, 1)):
        release = quenvelt.Release(".".join(map(str, version)))
        return quenvelt.full_control(fake, user, quenvelt.Rights(fake), release)

    def check(self, fake, user="bob@pve", version=(9, 3, 1)):
        found, maybe = self.find(fake, user, version)
        self.assertEqual(maybe["tokens"], [])
        return how(found), maybe["groups"], maybe["users"]

    def test_root(self):
        self.assertEqual(len(self.check(Fake({}), "root@pam")[0]), 1)

    def test_a_token_of_root_is_not_root(self):
        self.assertEqual(self.check(Fake({}), "root@pam!backup"), ([], [], []))

    def test_permissions_modify(self):
        self.assertEqual(len(self.check(Fake({"/": [ADMIN]}))[0]), 1)
        self.assertEqual(self.check(Fake({"/vms": [ADMIN]})), ([], [], []))

    def test_a_role_that_it_can_change(self):
        """Who has Sys.Modify on /access can put every right into any role that is not built in."""
        own, edits = "put every right into its own role on /, which is not built in", "Sys.Modify"
        for there in ([edits], [edits, "VM.Audit"]):
            for user in ("bob@pve", "bob@pve!t"):
                found = self.find(Fake({"/": there, "/access": there}), user)[0]
                self.assertEqual(how(found), [own])
                self.assertEqual(found[0]["needs"], ["Sys.Modify on /access"])
        # A role on / that is not built in, but does not have Sys.Modify itself
        for right in (edits, ADMIN):
            for mine, want in ((["Sys.Audit"], [own]), (["VM.Audit", "VM.Console", "x"], [own]),
                               (["Sys.Audit", "VM.Audit"], []), (["VM.Audit", "VM.Console"], []),
                               ([], [])):
                fake = Fake({"/": mine, "/access": [right]})
                self.assertEqual(self.check(fake)[0], want)
                self.assertEqual(self.check(fake, "bob@pve!t")[0], [])  # it may have another role
                free = {"/access/users/bob%40pve/token/t": {"privsep": 0}}
                fake.answers.update(free)
                self.assertEqual(self.check(fake, "bob@pve!t")[0], want)
        self.assertEqual(self.check(Fake({"/": [edits], "/access": ["VM.Audit"]}))[0], [])

    def roles_of_others(self):
        """What it reads about others, some of them with a role on / that is not built in."""
        entries = [{"type": "group", "ugid": "ops", "path": "/", "roleid": "Deploy"},
                   {"type": "group", "ugid": "old", "path": "/", "roleid": "Deleted"},
                   {"type": "group", "ugid": "off", "path": "/", "roleid": "Watch"},
                   {"type": "group", "ugid": "off", "path": "/", "roleid": "NoAccess"},
                   {"type": "group", "ugid": "far", "path": "/vms", "roleid": "Deploy"},
                   {"type": "user", "ugid": "far", "path": "/", "roleid": "Deploy"},
                   {"type": "group", "ugid": "weak", "path": "/", "roleid": "PVEAuditor"},
                   {"type": "group", "ugid": "both", "path": "/", "roleid": "Deploy"},
                   {"type": "group", "ugid": "both", "path": "/", "roleid": "Administrator"}]
        groups = [{"groupid": name} for name in ("both", "far", "off", "old", "ops", "weak")]
        rights = {"eve@pve": ["VM.Audit", "VM.Clone"], "low@pve": ["VM.Audit", "Sys.Audit"]}
        return {"/access/acl": entries, "/access/groups": groups, "rights of": rights,
                "/access/users": [{"userid": name} for name in ("bob@pve", *rights)]}

    def test_a_role_of_others_that_it_can_change(self):
        """Its role on /access can have every right there, but on / it has no such role."""
        answers = self.roles_of_others()
        for spread in (True, False):  # an entry that is not propagated is as good
            mine = ["Sys.Modify", "Sys.Audit"]
            fake = Fake({"/access": mine}, {"/access": mine} if spread else {}, answers=answers)
            rights = quenvelt.Rights(fake)
            release = quenvelt.Release("9.3.1")
            found, maybe = quenvelt.in_control(fake, "bob@pve", rights, release)
            only = "if it and its groups have no entry "
            one, both = f"{only}on /access/groups", f"{only}under /access"
            for step, only in zip(found, [None] * 3 if spread else [one, one, both]):
                self.assertEqual(step.get("only", "").partition(" and if ")[0], only or "")
            put, right = "put every right into ", "Sys.Modify on /access"
            # If it does not go down to the groups, the role is the one on the path above them.
            own = f"its own role on /access{'/groups' if spread else ''}"
            too = " and on /access/realm/pve" if spread else ""
            self.assertEqual(how(found), [
                f'{put}{own} and add bob@pve to the group "both", which can do everything',
                f'{put}the role Deploy and {own} and add bob@pve to the group "ops"',
                f"{put}{own}{too} and set a new password for eve@pve and "
                f"{put}the role of this user on /",
            ])
            self.assertEqual([step["needs"] for step in found], [[right]] * 3)

    def test_a_role_of_others_and_its_own_rights_on_users(self):
        """These do not come from a role that it can change."""
        users, right = ["User.Modify", "Realm.AllocateUser"], "Sys.Modify on /access"
        special = {"roleid": "PVEUserAdmin", "privs": ",".join(users), "special": 1}
        answers = {**self.roles_of_others(), "/access/roles": [*ROLES, special]}
        rights = {"/access/groups": users, "/access/realm": users}
        fake = Fake({"/access": ["Sys.Modify", "Sys.Audit"], **rights}, rights, answers=answers)
        found = self.find(fake)[0]
        change, realm = "User.Modify on /access/groups", "Realm.AllocateUser on /access/realm/pve"
        self.assertEqual([step["needs"] for step in found],
                         [[change], [change, right], [change, realm, right]])
        # A role on /access/groups that is not built in, one that is, and no right there
        for there, count in ((["Sys.Audit"], 3), (["VM.Audit", "VM.Console"], 0), ([], 0)):
            other = {**rights, "/access/groups": there, "/access": ["Sys.Modify", "Sys.Audit"]}
            fake = Fake(other, other, answers=answers)
            self.assertEqual(len(self.find(fake)[0]), count)
        # Without Sys.Modify itself, only users and groups count that can change their own role.
        fake = Fake({"/access": ["Sys.Audit"], **rights}, rights, answers=answers)
        both = 'add bob@pve to the group "both", which can do everything'
        grows = "set a new password for eve@pve and put every right into the role of this user on /"
        full = "set a new password for eve@pve, who can do everything"
        own, small, special = ["VM.Audit", "VM.Clone"], ["VM.Audit"], ["VM.Audit", "Sys.Audit"]
        for top, access, want in ((own, own, []), (own, ["Sys.Modify"], [grows]),
                                  (own, ["Permissions.Modify"], [grows]), (own, [], []),
                                  (special, ["Sys.Modify"], []), ([], ["Sys.Modify"], []),
                                  ([ADMIN], [], [full]), ([ADMIN, *small], small, [full])):
            answers["rights of"]["eve@pve"] = {"/": top, "/access": access}
            found = self.find(fake)[0]
            self.assertEqual(how(found), [both, *want])
            if want:
                self.assertEqual(found[1]["needs"], [change, realm])

    def test_a_group_that_can_change_its_own_role(self):
        """Such as one for a tool that sets up guests, which often has Sys.Modify on /."""
        put = " and put every right into the role {}"
        joins = 'add bob@pve to the group "{}"' + put
        moves = 'move bob@pve from its groups to the group "{}"' + put
        makes = 'create a new user in the group "{}"' + put
        roles = [*ROLES, {"roleid": "Tool", "privs": "Sys.Modify,VM.Audit"},
                 {"roleid": "Small", "privs": "VM.Audit"},
                 {"roleid": "Rights", "privs": "Permissions.Modify"},
                 {"roleid": "Like", "privs": "Sys.Audit,VM.Audit"}]  # the same as PVEAuditor

        def entry(name, role, path="/", propagate=1, kind="group"):
            return {"type": kind, "ugid": name, "path": path, "roleid": role,
                    "propagate": propagate}

        def look(*entries, member="", more=()):
            names = [{"groupid": "tools", "users": member}, {"groupid": "keep", "users": "bob@pve"}]
            fake = self.seeing(**{"/access/roles": roles, "/access/groups": names,
                                  "/access/users": [], "/access/acl": entries})
            fake.rights["/access"].update(dict.fromkeys(more, 1))
            return self.find(fake)[0]

        def answer(*entries, **more):
            return how(look(*entries, **more))

        tool = entry("tools", "Tool")
        self.assertEqual(answer(tool), [joins.format("tools", "Tool")])
        change, realm = "User.Modify on /access/groups", "Realm.AllocateUser on /access/realm/pve"
        self.assertEqual(look(tool)[0]["needs"], [change])
        self.assertEqual(answer(entry("tools", "Tool", propagate=0)), [])
        self.assertEqual(answer(entry("tools", "Small")), [])
        # The entry of the group on /access beats the one on /.
        small = entry("tools", "Small")
        self.assertEqual(answer(tool, entry("tools", "PVEAuditor", "/access")), [])
        for role in ("Tool", "Rights"):
            for propagate in (0, 1):
                there = entry("tools", role, "/access", propagate)
                self.assertEqual(answer(small, there), [joins.format("tools", "Small")])
        self.assertEqual(answer(small, entry("tools", "Tool", "/vms")), [])
        self.assertEqual(answer(small, entry("tools", "Tool", "/access", kind="user")), [])
        # So do entries of the account and of its groups. It can leave these, and a new user has
        # none of them.
        for mine, want in ((entry("keep", "PVEAuditor", "/access"), moves),
                           (entry("bob@pve", "PVEAuditor", "/access", kind="user"), makes)):
            for member in ("", "bob@pve"):
                self.assertEqual(answer(tool, mine, member=member), [want.format("tools", "Tool")])
        self.assertEqual(look(tool, mine)[0]["needs"], [change, realm])
        # It does not matter if the account can change roles, or if the group can do everything.
        want = 'put every right into the role Tool and add bob@pve to the group "tools"'
        self.assertEqual(answer(tool, mine, more=["Sys.Modify"]), [want])
        admins = [entry("tools", "Administrator"), entry("bob@pve", "PVEAuditor", kind="user")]
        full = 'the group "tools", which can do everything'
        self.assertEqual(answer(admins[0], mine), [f"add bob@pve to {full}"])
        # An entry of its own on / beats those of the group, even if it is in it already.
        for member in ("", "bob@pve"):
            self.assertEqual(answer(*admins, member=member), [f"create a new user in {full}"])
        for other in (entry("eve@pve", "PVEUserAdmin", "/access", kind="user"),
                      entry("ops", "PVEUserAdmin", "/access"),
                      entry("bob@pve", "PVEUserAdmin", "/access/realm", kind="user")):
            self.assertEqual(answer(tool, other), [joins.format("tools", "Tool")])
        # The roles of all its groups on the same path count, unless one of them is NoAccess.
        edits, watch = entry("tools", "Tool", "/access"), entry("keep", "Watch", "/access")
        self.assertEqual(answer(small, edits, watch), [joins.format("tools", "Small")])
        closed = entry("keep", "NoAccess", "/access")
        self.assertEqual(answer(small, edits, closed), [moves.format("tools", "Small")])
        for closed in (entry("tools", "NoAccess", "/access"), entry("tools", "NoAccess")):
            self.assertEqual(answer(small, edits, closed), [])
        # The role that it changes can come from another group, and may be like a built-in one.
        for role in ("Small", "Like"):
            mine = entry("keep", role)
            self.assertEqual(answer(mine, edits), [joins.format("tools", role)])
        self.assertEqual(answer(entry("keep", "PVEAuditor"), edits), [])
        itself = ["put every right into its own role on /, which is not built in"]
        self.assertEqual(answer(mine, more=["Sys.Modify"]), itself)
        self.assertEqual(answer(mine, watch, member="bob@pve"), [])

    def test_a_role_that_looks_like_a_built_in_one(self):
        """The rights are the same then, but the entries say which role it is."""
        roles = [*ROLES, {"roleid": "Like", "privs": "Sys.Audit,VM.Audit"}]

        def entry(name, role, path, kind="user"):
            return {"type": kind, "ugid": name, "path": path, "roleid": role, "propagate": 1}

        def look(*entries, **more):
            audit = ["Sys.Audit", "VM.Audit"]
            rights = {"/access": ["Sys.Audit", "Sys.Modify"], "/access/groups": audit}
            answers = {"/access/roles": roles, "/access/acl": entries, "/access/domains": [],
                       "/access/groups": [{"groupid": "tools", "users": "eve@pve"}],
                       "/access/users": [{"userid": "bob@pve"}, {"userid": "eve@pve"}],
                       "rights of": {"eve@pve": audit}, **more}
            return how(self.find(Fake(rights, {"/access/groups": audit}, answers=answers))[0])

        there = entry("bob@pve", "Like", "/access/groups")
        tools = entry("tools", "Like", "/", "group")
        put = 'put every right into the role Like and {} the group "tools"'
        self.assertEqual(look(there), [])
        self.assertEqual(look(tools), [])
        self.assertEqual(look(there, tools), [put.format("add bob@pve to")])
        self.assertEqual(look(entry("bob@pve", "PVEAuditor", "/access/groups"), tools), [])
        self.assertEqual(look(entry("bob@pve", "Like", "/access/realm"), tools), [])
        # Of two groups with a role on this path, one can be NoAccess.
        one, two = (entry(name, "Like", "/access/groups", "group") for name in ("tools", "keep"))
        for names, count in ((("tools",), 1), (("tools", "keep"), 0), ((), 0)):
            groups = [{"groupid": "tools", "users": "bob@pve" if "tools" in names else ""},
                      {"groupid": "keep", "users": "bob@pve" if "keep" in names else ""},
                      {"groupid": "admins"}]
            two["roleid"] = "NoAccess"
            found = look(one, two, entry("admins", "Administrator", "/", "group"),
                         **{"/access/groups": groups})
            self.assertEqual(len(found), count)

    def test_another_account_with_a_role_that_looks_like_a_built_in_one(self):
        entries = [{"type": "group", "ugid": "ops", "path": "/", "roleid": "Like"},
                   {"type": "group", "ugid": "off", "path": "/", "roleid": "NoAccess"}]
        roles = [*ROLES, {"roleid": "Like", "privs": "Sys.Audit,VM.Audit"}]
        rights = ["Sys.Modify", "Sys.Audit", *USER_ROLE]
        for users, count in (("", 0), ("eve@pve", 1)):
            groups = [{"groupid": "ops", "users": users}, {"groupid": "off", "users": "bob@pve"}]
            fake = Fake({"/access": rights}, {"/access": rights}, answers={
                "/access/roles": roles, "/access/acl": entries, "/access/groups": groups,
                "/access/users": [{"userid": "eve@pve"}],
                "rights of": {"eve@pve": ["Sys.Audit", "VM.Audit"]},
            })
            found = [step for step in how(self.find(fake)[0]) if "eve@pve" in step]
            self.assertEqual(len(found), count)

    def test_a_token_and_a_role_that_it_can_change(self):
        """It does not see the members of a hidden group, and its user may be one of them."""
        change = {f"/access/groups/{name}": ["User.Modify"] for name in ("ops", "weak")}
        change["/access/groups/hidden"] = [ADMIN]
        for path in ("/access/groups", "/access/realm"):  # here it can change nothing
            change[path] = ["VM.Audit", "VM.Console"]
        answers = {**self.roles_of_others(), "/access/users/bob%40pve/token/t": {"privsep": 0},
                   "/access/groups": [{"groupid": "ops"}, {"groupid": "weak"}]}
        for mine, want in ((["Sys.Audit", "Sys.Modify"], ["ops"]), (["Sys.Audit"], [])):
            fake = Fake({"/access": mine, **change}, change, answers=answers)
            self.assertEqual(self.find(fake, "bob@pve!t")[1]["groups"], want)

    def test_version_8_and_a_role_that_it_can_change(self):
        found = self.find(Fake({"/access": ["Sys.Modify"]}, {"/access": ["Sys.Modify"]}),
                          version=OLD)[0]
        self.assertEqual(how(found), [
            "put every right into its own role on /access/groups and make an API token for root@pam"
        ])
        self.assertEqual(found[0]["needs"], ["Sys.Modify on /access"])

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
            self.assertEqual(self.check(fake, user, OLD)[0], ["make an API token for root@pam"])

    def test_version_8_makes_a_token_for_a_member(self):
        groups = [{"groupid": "staff", "users": "amy@ldap"}, {"groupid": "x", "users": "root@pam"}]
        users = [{"userid": "amy@ldap"}, {"userid": "root@pam"}]
        fake = Fake(
            {"/access/groups/staff": ["User.Modify"]},
            answers={"/access/groups": groups, "/access/users": users},
        )
        self.assertEqual(self.check(fake, version=OLD), ([], [], ["amy@ldap"]))
        self.assertEqual(self.check(fake), ([], [], []))

    def seeing(self, acl=(), **more):
        privs = USER_ROLE + ["Sys.Audit"]
        return Fake(
            {"/access": privs, "/access/groups": privs},
            {"/access/groups": privs, "/access/realm": privs},
            answers={
                "/access/groups": [{"groupid": "admins", "users": "eve@pve"}, {"groupid": "ops"}],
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
                    {"userid": "new@pve"},
                ],
                "rights of": {"eve@pve": [ADMIN], "low@pve": ["VM.Audit"], "amy@pam": [ADMIN],
                              "new@pve": []},
                **more,
            },
        )

    def test_second_factor(self):
        """Whoever may set the password of a user may remove the second factor as well."""
        fine = "set a new password for ann@pve, who can do everything"
        removes = ("remove the second factor of ann@pve and set a new password for this user, "
                   "who can do everything")
        strict = [{"realm": "pve", "type": "pve", "tfa": "oath"}]
        adds = ("add a second factor to ann@pve and set a new password for this user, "
                "who can do everything")

        def found(factors=None, realms=None, broken=None):
            answers = {"/access/users": [{"userid": "ann@pve"}, {"userid": "bob@pve"}],
                       "rights of": {"ann@pve": ["Permissions.Modify"]},
                       "/access/acl": [entry("ann@pve", "Administrator")]}
            if factors is not None:
                answers["/access/tfa"] = [{"userid": "bob@pve", "entries": [{"id": "y"}]},
                                          {"userid": "ann@pve", "entries": factors}]
            if realms:
                answers["/access/domains"] = realms
            if broken:
                answers["/access/tfa"] = broken
            rights = {"/access": ["Sys.Audit"], "/access/groups": ["User.Modify"],
                      "/access/realm/pve": ["Realm.AllocateUser"]}
            report = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")
            return [(w["how"], w.get("only")) for w in report["full_control"]]

        self.assertIn((fine, None), found())
        self.assertIn((fine, None), found([]))
        self.assertIn((fine, "if ann@pve has no second factor"),
                      found(broken=quenvelt.Refused(500, "broken")))
        self.assertIn((removes, None), found([{"id": "x", "type": "totp"}]))
        # One that is switched off does not count.
        on, off = {"id": "x", "enable": True}, {"id": "y", "enable": False}
        for factors in ([off], [{"id": "y", "enable": 0}, off]):
            self.assertIn((fine, None), found(factors))
        for factors in ([on], [off, on], [off, {"id": "recovery", "type": "recovery"}]):
            self.assertIn((removes, None), found(factors))
        # If the realm asks for one, this account can give the user one that it knows.
        self.assertIn((adds, None), found([], strict))
        self.assertIn((adds, None), found([off], strict))
        self.assertIn((removes.replace("remove", "replace"), None), found([on], strict))
        self.assertIn((adds, "if ann@pve has no second factor"),
                      found(None, strict, quenvelt.Refused(500, "broken")))

    def test_a_new_user_with_a_second_factor(self):
        """The realm may ask for one, and whoever creates a user can give it one."""
        acl = [entry("bob@pve", "PVEAuditor", "/access"), entry("admins", "Administrator"),
               entry("bob@pve", "PVEUserAdmin", "/access/groups/admins"),
               entry("bob@pve", "PVEUserAdmin", "/access/realm/pve")]
        for tfa, words in ({}, ""), ({"tfa": "yubico"}, "with a second factor "):
            for more in ([], [entry("bob@pve", "PVEAuditor")]):
                fake = Cluster("bob@pve", [*acl, *more], groups={"admins": set()}, **{
                    "/access/users": [{"userid": "bob@pve"}],
                    "/access/domains": [{"realm": "pve", "type": "pve", **tfa}]})
                self.assertIn(f'create a new user {words}in the group "admins", which can do '
                              "everything", how(fake.examine()["full_control"]))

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

    def test_a_group_that_may_be_stronger_than_its_own_entry(self):
        """Without Sys.Audit it cannot see why it has less than a group that it is in."""
        groups = {"/access/groups": [{"groupid": "admins", "users": "bob@pve,eve@pve"}],
                  "/access/users": [{"userid": "root@pam"}, {"userid": "bob@pve"}]}
        fake = self.blind(**groups)
        self.assertEqual(self.check(fake), ([], [], []))
        fake.rights["/"] = {"User.Modify": 1}
        self.assertEqual(self.check(fake), ([], ["admins"], []))
        fake.inherited["/access/realm"] = []  # then it cannot create a user
        self.assertEqual(self.check(fake), ([], [], []))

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
        found = self.find(fake)[0]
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
        found = self.find(fake)[0]
        one, two = "User.Modify on /access/groups/leads", "User.Modify on /access/groups/x"
        self.assertEqual([step["needs"] for step in found], [[one, two], [one, realm]])

    def test_an_entry_between_two_paths(self):
        """It may take away what comes from above, if nobody knows for whom it is."""
        for path, want in ((None, True), ("/", True), ("/vms", True), ("/vms/1000", True),
                           ("/storage/vms", True), ("/vms/100", False)):
            for privs in (["VM.Audit"], []):
                # The server lists this path, with an entry for this account or for another one.
                listed = {path: ["VM.Audit"]} if path else {}
                rights = quenvelt.Rights(Fake(listed, {"/vms": privs}))
                # Without any right there, something may take away all of them.
                unsure = privs == [] and path != "/vms/100" or privs and not want
                self.assertIs(rights.goes_down("/vms", "/vms/100"), want and not unsure, path)
                self.assertEqual(rights.vague, {"/vms/100": "/vms"} if unsure else {})
                self.assertEqual(rights.may_deny("/vms/100"), privs == [] and path != "/vms/100")
        # All that it has there can come from a pool.
        for lab, want in ((["VM.Audit"], {"/vms/100": "/vms"}), (["VM.Clone"], {})):
            fake = Fake({"/vms": [ADMIN], "/vms/100": ["VM.Audit"], "/pool/lab": lab})
            rights = quenvelt.Rights(fake)
            self.assertIs(rights.goes_down("/vms", "/vms/100"), False)
            self.assertEqual(rights.vague, want)

    def test_an_entry_on_the_groups(self):
        """The server always lists this path, so this does not say if somebody has an entry."""
        make, top = "make an API token for root@pam", "/access/groups"
        only = f"if it and its groups have no entry on {top}"
        note = f"every right on {top} with {ADMIN}"
        see = ["VM.Audit", "VM.Console"]  # a role that is built in, so it cannot change this one
        for there, access, version, want in (
            (see, see, "8.4.1", only),  # it can have one with the same rights
            ([], [], "8.4.1", only),  # or one that takes all rights away
            (see, [], "8.4.1", False),
            ([ADMIN], see, "8.4.1", None), (see, see, "9.3.1", False),
        ):
            fake = Fake({"/access": [ADMIN], top: there}, {"/access": access}, answers={
                "/version": {"version": version},
                "/nodes/one/version": {"version": version}})
            report = quenvelt.examine(fake, "bob@pve")
            found = report["full_control"]
            self.assertEqual(how(found), [] if want is False else [make], (there, version))
            for step in found:
                self.assertEqual(step.get("only"), want)
                path = top if ADMIN in there else "/access"
                self.assertEqual(step["needs"], [f"{ADMIN} on {path}"])
            told = [text for text in report["unknown"] if note in text]
            self.assertEqual(len(told), int(there == access != []), (there, version))

    def test_leads_and_an_entry_on_the_groups(self):
        """A lead is only one if it has the right for it now, or the right to give itself that."""
        see, top = ["Sys.Audit", "VM.Audit"], "/access/groups"
        note = f"it can give itself every right on {top} with {ADMIN} on /access, if it and its "
        note += f"groups have no entry on {top}"
        users = [{"userid": "bob@pve"}, {"userid": "eve@pve", "groups": "ops"}]
        for version in "8.4.1", "9.1.9", "9.3.1":
            for there, right, want in (
                (see, [], []), (see, ["User.Modify"], ["ops"]),
                ([ADMIN], [], ["*"]),  # it may not list them
            ):
                own = {f"{top}/ops": right} if right else {}
                fake = Fake({"/access": [ADMIN], top: there, **own},
                            {"/access": see, **({top: [ADMIN]} if there != see else {})}, answers={
                    "/version": {"version": version}, "/nodes/one/version": {"version": version},
                    "/access/groups": [{"groupid": "ops", "users": "eve@pve"}],
                    "/access/users": users})
                report = quenvelt.examine(fake, "bob@pve")
                if any("only" not in step for step in report["full_control"]):
                    continue
                self.assertEqual(report["maybe"]["groups"], want, (version, there, right))
                self.assertEqual(note in report["unknown"], there == see, (version, there, right))
                self.assertNotIn(note, report["notes"])
                # On 9.1.9, nobody sees the version of the package.
                tokens = ["root@pam"] if version == "9.1.9" and there != see else []
                self.assertEqual("root@pam" in report["maybe"]["tokens"], bool(tokens))

    def test_paths_where_it_may_have_an_entry(self):
        """If nobody can tell, it says so for guests, storages and all others."""
        up = {path: [ADMIN] for path in ("/vms", "/storage", "/pool", "/sdn")}
        see = ["VM.Audit", AUDIT]
        text = "it can give itself every right on {} with {} on {}, if it and its groups have no "
        text += "entry on {}"
        for count, more in ((quenvelt.SHOWN, ""), (quenvelt.SHOWN + 2, " and 2 more")):
            pools = [f"p{n}" for n in range(count)]
            names = {"/vms": ["100"], "/storage": ["bk"], "/pool": pools, "/sdn": ["zones"]}
            listed = {f"{path}/{name}": see for path in names for name in names[path]}
            fake = Fake({**up, **listed}, dict.fromkeys(up, see), answers={
                "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {},
                "/nodes/one/storage": [BACKUPS]})
            report = quenvelt.examine(fake, "bob@pve")
            self.assertEqual(report["guests"][0]["ways"], [{
                "how": "give itself every right on it", "needs": [f"{ADMIN} on /vms"],
                "only": "if it and its groups have no entry on /vms/100"}])
            self.assertEqual(report["guests"][0]["unknown"], [])
            self.assertIn(text.format("/storage/bk", ADMIN, "/storage", "/storage/bk"),
                          report["backups"][0]["unknown"])
            some = ", ".join(f"/pool/{name}" for name in pools[:quenvelt.SHOWN])
            self.assertIn(text.format(some + more, ADMIN, "/pool", "these paths"),
                          report["unknown"])
            self.assertIn(text.format("/sdn/zones", ADMIN, "/sdn", "/sdn/zones"), report["notes"])
        # An entry on a path in between takes these rights away as well.
        deep = "/sdn/zones/z"
        fake = Fake({"/sdn": [ADMIN], "/sdn/zones": see, deep: see}, {"/sdn": see})
        notes = quenvelt.examine(fake, "bob@pve")["notes"]
        self.assertIn(text.format(f"/sdn/zones, {deep}", ADMIN, "/sdn", "these paths"), notes)
        rights = quenvelt.Rights(fake)
        self.assertEqual(rights.ask(deep), set(see))
        self.assertEqual(list(rights.may_give(deep)),
                         [text.format(deep, ADMIN, "/sdn", f"/sdn/zones or {deep}")])
        self.assertEqual(rights.may_get(deep)[1],
                         f"if it and its groups have no entry on /sdn/zones or {deep}")
        # On /access, one of two rights is enough.
        for mine in ([ADMIN], ["Sys.Modify"], ["Sys.Modify", ADMIN]):
            fake = Fake({"/access": mine, "/access/groups/x": see}, {"/access": see})
            rights = quenvelt.Rights(fake)
            self.assertEqual(rights.ask("/access/groups/x"), set(see))
            self.assertEqual(list(rights.may_give("/access/groups/x", "/access/groups/y")),
                             [text.format("/access/groups/x", min(mine), "/access",
                                          "/access/groups/x")])

    def test_the_path_of_a_right_on_a_new_guest_in_a_pool(self):
        """It can come from the pool, from above all pools or from above all guests."""
        there = f"{ADMIN} on a new guest in "
        for own, names in (
            (["/pool"], {"the pool x": "/pool", "a new pool": "/pool", "a pool": "/pool"}),
            (["/pool/x"], {"the pool x": None, "a new pool": None}),
            (["/pool", "/pool/x"], {"the pool x": None, "a new pool": "/pool"}),
            (["/vms"], {"the pool x": "/vms", "a new pool": "/vms"}),
        ):
            # It has another right on all of them, so nobody has to guess.
            see = {path: ["Pool.Audit"] for path in ("/pool", "/vms")}
            fake = Fake({**see, **{path: ["Pool.Audit", ADMIN] for path in own}}, see)
            rights = quenvelt.Rights(fake)
            finder = quenvelt.Guests(fake, quenvelt.Nodes(fake, rights), rights, {}, [])
            for name, path in names.items():
                want = f"{ADMIN} on {path}" if path else there + name
                self.assertEqual(finder.placed({"needs": [there + name]}), {"needs": [want]})

    def test_the_path_of_a_right_on_another_guest(self):
        """It may have it only above the guests, and then it is one privilege for all of them."""
        step = {"how": "x", "needs": [ADMIN, f"{ADMIN} on guest 101", "VM.Config.Disk",
                                      f"{ADMIN} on a new guest", f"{ADMIN} on /pool/x"]}
        for own in ([], [f"{ADMIN} on guest 101"]):
            up = {"/vms": ["VM.Audit"]}
            fake = Fake({"/vms": [ADMIN], **({"/vms/101": [ADMIN]} if own else {})}, up)
            rights = quenvelt.Rights(fake)
            finder = quenvelt.Guests(fake, quenvelt.Nodes(fake, rights), rights, {}, [])
            self.assertEqual(finder.placed(step, 102), {"how": "x", "needs": [
                f"{ADMIN} on /vms", *own, "VM.Config.Disk", f"{ADMIN} on /pool/x"]})

    def test_a_limited_token_makes_a_full_one_for_its_own_user(self):
        users = [{"userid": "bob@pve"}, {"userid": "root@pam"}]
        groups = [{"groupid": "x", "users": "bob@pve"}]
        more = {"/access/users": users, "/access/groups": groups, "rights of": {"bob@pve": [ADMIN]}}
        rights = {"/access": ["Sys.Audit"], "/access/groups/x": ["User.Modify"]}
        entry = {"type": "token", "ugid": "bob@pve!t", "path": "/access", "roleid": "PVEAuditor"}
        fake = Fake(rights, answers={**self.seeing(acl=[entry]).answers, **more})
        want = ["make an API token for bob@pve, who can do everything"]
        self.assertEqual(self.check(fake, "bob@pve!t", OLD)[0], want)
        self.assertEqual(self.check(fake, "bob@pve!t")[0], [])

    def test_a_limited_token_of_root_with_a_role_that_it_can_change(self):
        """root@pam has every right without an entry, so only the role of the token counts."""
        entries = [{"type": "token", "ugid": "root@pam!t", "path": "/access",
                    "roleid": "Administrator"}]
        for role, count in (("Watch", 1), ("PVEAuditor", 0)):
            own = {"type": "token", "ugid": "root@pam!t", "path": "/", "roleid": role}
            answers = {"/access/acl": [*entries, own],
                       "/access/users/root%40pam/token/t": {"privsep": 1}}
            there = ["Sys.Audit"] if role == "Watch" else ["Sys.Audit", "VM.Audit"]
            rights = {"/access": ["Sys.Audit", "Sys.Modify"], "/": there}
            found = self.find(Fake(rights, answers=answers), "root@pam!t")[0]
            self.assertEqual(len(found), count, role)
        rights["/"] = ["Sys.Audit"]  # all that both of the following have
        # A user needs a role that it can change as well.
        entries.append({**own, "roleid": "Watch"})
        entries = [{**entry, "ugid": "bob@pve!t"} for entry in entries]
        for role, count in (("Watch", 1), ("Administrator", 1), ("PVEAuditor", 0)):
            user = {"type": "user", "ugid": "bob@pve", "path": "/", "roleid": role}
            answers = {"/access/acl": [*entries, user],
                       "/access/users/bob%40pve/token/t": {"privsep": 1}}
            found = self.find(Fake(rights, answers=answers), "bob@pve!t")[0]
            self.assertEqual(len(found), count, role)
        # If the server says less, a group that it does not see takes these rights away.
        rights["/"] = []
        self.assertEqual(self.find(Fake(rights, answers=answers), "bob@pve!t")[0], [])

    def test_a_user_that_is_switched_off(self):
        for state in ({"enable": 0}, {"expire": 5}):
            fake = self.seeing(**{"/access/users": [{"userid": "eve@pve", **state}]})
            found = self.find(fake)[0]
            self.assertIn("switched off", found[1]["only"])
        fake = self.seeing(**{"/access/users": [{"userid": "eve@pve", "expire": 1 << 40}]})
        found = self.find(fake)[0]
        self.assertNotIn("only", found[1])
        for state in (0, 1):
            fake = self.seeing(**{"/access/users": [{"userid": "root@pam", "enable": state}]})
            self.assertEqual("only" in self.find(fake, version=OLD)[0][0], not state)

    def test_tokens(self):
        path = "/access/users/bob%40pve/token/t"
        joins = self.check(self.seeing(**{path: {"privsep": 0}}), "bob@pve!t")
        self.assertEqual(joins[0], ['add bob@pve to the group "admins", which can do everything'])
        makes = ['create a new user in the group "admins", which can do everything']
        self.assertEqual(self.check(self.seeing(**{path: {}}), "bob@pve!t")[0], makes)
        # It may not look at itself. A limited one has no right that is not in its own entries.
        self.assertEqual(self.check(self.seeing(), "bob@pve!t")[0], joins[0])
        entry = {"type": "token", "ugid": "bob@pve!t", "path": "/access", "roleid": "Whole",
                 "propagate": 1}
        whole = {"roleid": "Whole", "privs": ",".join(["Sys.Audit", "VM.Audit", *USER_ROLE])}
        for other, want in (({}, makes), ({"path": "/"}, makes), ({"propagate": 0}, makes),
                            ({"path": "/", "propagate": 0}, joins[0]),
                            ({"roleid": "PVEAuditor"}, joins[0]), ({"path": "/vms"}, joins[0]),
                            ({"ugid": "bob@pve!x"}, joins[0]), ({"type": "user"}, joins[0])):
            answers = {"/access/roles": [*ROLES, whole]}
            fake = self.seeing(acl=[{**entry, **other}], **answers)
            self.assertEqual(self.check(fake, "bob@pve!t")[0], want)
        fake = self.seeing(acl=[entry], **answers)
        fake.rights["/"] = {"VM.Audit": 1}  # it has this from its user
        self.assertEqual(self.check(fake, "bob@pve!t")[0], joins[0])
        maybe = self.check(self.blind(), "bob@pve!t")  # it does not see any entry
        self.assertEqual(maybe, ([], ["admins", "ops"], []))

    def test_limited_to_some_groups(self):
        groups = [{"groupid": "staff", "users": "bob@pve,amy@pve"}, {"groupid": "admins"}]
        users = [{"userid": "amy@pve"}, {"userid": "eve@pve"}]  # eve is in no group
        rights = {"/access/groups/staff": ["User.Modify"]}
        fake = Fake(rights, answers={"/access/groups": groups, "/access/users": users})
        self.assertEqual(self.check(fake), ([], [], []))  # bob is in this group already
        realm = {"/access/realm/pve": ["Realm.AllocateUser"]}
        fake = Fake({**rights, **realm}, answers=fake.answers)
        self.assertEqual(self.check(fake), ([], [], ["amy@pve"]))
        # A new user has the rights of the group, but not the limits of the token.
        self.assertEqual(self.check(fake, "bob@pve!t"), ([], ["staff"], []))
        fake = Fake(rights, answers=fake.answers)
        self.assertEqual(self.check(fake, version=OLD), ([], [], ["amy@pve"]))
        rights["/access/groups/admins"] = ["User.Modify"]
        fake = Fake(rights, answers=fake.answers)
        self.assertEqual(self.check(fake), ([], ["admins"], []))
        groups[0]["users"] = "amy@pve"  # bob is no member, so bob may not edit bob
        self.assertEqual(self.check(fake), ([], [], []))

    def test_older_packages_make_tokens_for_others(self):
        groups = [{"groupid": "staff", "users": "amy@ldap"}, {"groupid": "x", "users": "root@pam"}]
        users = [{"userid": "amy@ldap"}, {"userid": "root@pam"}, {"userid": "eve@ldap"}]
        answers = {"/access/groups": groups, "/access/users": users}
        fake = Fake({"/access/groups/staff": ["User.Modify"]}, answers=answers)
        for version, want in (((9, 2, 30), ["amy@ldap"]), ((9, 2, 31), [])):
            found, maybe = self.find(fake, version=version)
            self.assertEqual((found, maybe["tokens"], maybe["users"]), ([], want, []))
        fake = Fake({"/access/groups": ["User.Modify"]}, answers=answers)
        maybe = self.find(fake, version=(9, 1, 0))[1]
        self.assertEqual(maybe["tokens"], ["root@pam", "amy@ldap", "eve@ldap"])

    def test_older_packages_and_the_rights_of_others(self):
        more = {"/access/domains": [{"realm": "pve", "type": "ldap"}]}
        maybe = self.find(self.seeing(**more), version=(9, 2, 0))[1]
        self.assertEqual(maybe["tokens"], ["root@pam", "eve@pve", "amy@pam"])

    def test_it_may_give_itself_the_right_to_change_users(self):
        """Permissions.Modify below /access does not show the names of users and groups."""
        fake = Fake({"/access": [ADMIN]}, {"/access/groups": [ADMIN], "/access/realm": [ADMIN]},
                    answers={"/access/users": [{"userid": "bob@pve"}]})
        fake.rights["/access/groups"] = {ADMIN: 1}
        self.assertEqual(self.check(fake), ([], ["*"], ["*"]))
        self.assertEqual(self.check(fake, "bob@pve!t"), ([], ["*"], []))
        fake.inherited["/access/realm"] = []  # nobody can tell if it can give itself the realm
        self.assertEqual(self.check(fake), ([], ["*"], []))
        rights = quenvelt.Rights(fake)
        self.assertEqual(rights.ask("/access/realm/pve"), set())
        both = "/access/realm", "/access/realm/pve"
        self.assertEqual(rights.vague, dict.fromkeys(both, "/access"))
        del fake.rights["/access"]
        self.assertEqual(self.check(fake), ([], ["*"], []))
        # A limited token gains from this if it has every right itself, which it cannot see.
        self.assertEqual(self.check(fake, "bob@pve!t"), ([], ["*"], []))
        want = "Permissions.Modify on /access/groups"
        self.assertEqual(self.find(fake, version=OLD)[0][0]["needs"], [want])

    def test_groups_that_it_may_only_give_itself(self):
        """The list of groups shows neither, but an account sees the groups that it is in."""
        rights = {f"/access/groups/{name}": [ADMIN] for name in ("x", "admins")}
        answers = {
            "/access/groups": [{"groupid": "x", "users": "bob@pve"}, {"groupid": "admins"}],
            "/access/users": [{"userid": "bob@pve", "groups": "x,y"}],
            "/access/users/bob%40pve/token/t": {"privsep": 0},
        }
        fake = Fake(rights, answers=answers)
        self.assertEqual(self.check(fake), ([], ["admins"], []))
        self.assertEqual(self.check(fake, version=OLD), ([], ["admins"], ["*"]))
        self.assertEqual(self.find(fake, version=(9, 2, 0))[1]["tokens"], ["*"])
        answers["/access/users"] = [{"userid": "bob@pve"}]
        fake = Fake(rights, answers=answers)
        self.assertEqual(self.check(fake), ([], [], []))
        answers["/access/users"] = []  # this is what a token gets
        fake = Fake(rights, answers=answers)
        self.assertEqual(self.check(fake, "bob@pve!t"), ([], ["admins", "x"], []))
        acl = self.seeing().answers  # a user knows its groups, so it is in none of these
        more = {**answers, **{path: acl[path] for path in ("/access/acl", "/access/roles")}}
        fake = Fake({**rights, "/access": ["Sys.Audit"]}, answers=more)
        self.assertEqual(self.check(fake), ([], [], []))
        shown = {path: ["User.Modify"] for path in rights}  # then the list has the members
        answers["/access/groups"][0]["users"] = "amy@pve"
        self.assertEqual(self.check(Fake(shown, answers=answers), "bob@pve!t"), ([], [], []))
        acl = self.seeing().answers  # it sees which of the groups is a strong one
        more = {**answers, **{path: acl[path] for path in ("/access/acl", "/access/roles")}}
        sees = {**rights, "/access": ["Sys.Audit"]}
        self.assertEqual(self.check(Fake(sees, answers=more), "bob@pve!t"), ([], ["admins"], []))
        own = {"type": "user", "ugid": "bob@pve", "path": "/", "roleid": "PVEAuditor"}
        more["/access/acl"] = [*more["/access/acl"], own]
        self.assertEqual(self.check(Fake(sees, answers=more), "bob@pve!t"), ([], [], []))
        answers["/access/users/bob%40pve/token/t"] = {"privsep": 1}
        limited = Fake(rights, answers=answers)
        self.assertEqual(self.check(limited, "bob@pve!t"), ([], ["admins", "x"], []))
        limited = Fake(sees, answers=more)
        self.assertEqual(self.check(limited, "bob@pve!t"), ([], [], []))
        rights["/access/realm/pve"] = ["Realm.AllocateUser"]
        fake = Fake(rights, answers=answers)
        self.assertEqual(self.check(fake, "bob@pve!t"), ([], ["admins", "x"], []))
        answers["/access/users"] = [{"userid": "bob@pve"}]
        fake = Fake(rights, answers=answers)
        self.assertEqual(self.check(fake), ([], ["admins", "x"], ["*"]))

    def test_a_group_without_access(self):
        """NoAccess on a path beats the other roles of the groups there."""
        nothing = {"type": "group", "ugid": "admins", "path": "/", "roleid": "NoAccess"}
        found = self.check(self.seeing(acl=[nothing]))[0]
        self.assertEqual(found, ["set a new password for eve@pve, who can do everything"])
        nothing["ugid"] = "ops"  # a member has to leave this one
        for users, want in (
            ("bob@pve", "move bob@pve from its groups to"),
            ("eve@pve", "add bob@pve to"),
        ):
            groups = [{"groupid": "admins", "users": users}, {"groupid": "ops", "users": users}]
            groups[0]["users"] = users if users == "bob@pve" else ""
            fake = self.seeing(acl=[nothing], **{"/access/groups": groups})
            self.assertEqual(self.check(fake)[0][0].partition(" the group")[0], want)
        for more in ({"path": "/vms"}, {"type": "user", "ugid": "admins"}):
            found = self.check(self.seeing(acl=[{**nothing, **more}]))[0]
            self.assertIn("add bob@pve", found[0])

    def test_a_limited_token_with_every_right_of_its_own(self):
        """It is held back only by its user, so it helps to put the user into a strong group."""
        limits = {"/access/users/bob%40pve/token/t": {"privsep": 1}, "/access/domains": []}
        groups = [{"groupid": "admins"}, {"groupid": "ops", "users": "bob@pve"}]
        own = {"type": "token", "ugid": "bob@pve!t", "path": "/", "roleid": "Administrator"}
        for entry, found in (
            (own, ['add bob@pve to the group "admins", which can do everything']),
            ({**own, "roleid": "PVEAuditor"}, []),
            ({**own, "path": "/vms"}, []),
            ({**own, "ugid": "bob@pve!x"}, []),
        ):
            fake = self.seeing(acl=[entry], **limits, **{"/access/groups": groups})
            self.assertEqual(self.check(fake, "bob@pve!t")[0], found)
        # A role of the token that is not built in does as well, if both may change roles.
        small = {**own, "roleid": "Small"}
        may = [{**own, "path": "/access", "roleid": "Deploy"},
               {**own, "path": "/access", "type": "group", "ugid": "admins", "roleid": "Deploy"}]
        grown = {"type": "group", "ugid": "admins", "path": "/", "roleid": "Deploy"}
        joins = 'add bob@pve to the group "admins" and put every right into the role '
        roles = {"/access/roles": [*ROLES, {"roleid": "Small", "privs": "VM.Audit"}]}
        for acl, want in (([small, *may], [joins + "Small"]), ([small, may[0]], []),
                          ([small, may[1]], []), ([small], [])):
            fake = self.seeing(acl=acl, **limits, **roles, **{"/access/groups": groups})
            self.assertEqual(self.check(fake, "bob@pve!t")[0], want)
        fake.answers["/access/acl"] = [small, *may, grown]
        self.assertEqual(self.check(fake, "bob@pve!t")[0], [joins + "Deploy and the role Small"])
        nothing = {**own, "roleid": "NoAccess"}  # which beats the other role
        for acl in ([own, nothing], [nothing, own]):
            fake = self.seeing(acl=acl, **limits, **{"/access/groups": groups})
            self.assertEqual(self.check(fake, "bob@pve!t")[0], [])

    def test_a_group_that_the_list_leaves_out(self):
        """With NoAccess on a group, only the permissions show that it exists."""
        fake = self.seeing(**{"/access/groups": [{"groupid": "ops"}], "/access/users": []})
        self.assertEqual(self.check(fake), ([], [], []))  # it would see this group
        fake.rights["/access/groups/admins"] = {}
        want = ['add bob@pve to the group "admins", which can do everything']
        self.assertEqual(self.check(fake), (want, [], []))
        privs = ["User.Modify"]
        fake = Fake({"/access/groups": privs}, answers={"/access/users": []})  # not propagated
        self.assertEqual(self.check(fake), ([], ["*"], []))
        for more in ("User.Modify", "Group.Allocate", "Sys.Audit"):  # then the list has all
            fake.inherited["/access/groups"] = [more]
            self.assertEqual(self.check(fake), ([], [], []))
        fake = self.seeing(**{"/access/users": []})  # the permissions name every strong group
        fake.inherited["/access/groups"] = []
        self.assertEqual(self.check(fake), (want, [], []))

    def test_a_group_that_somebody_deleted(self):
        """The permissions on it stay, but the server lists all groups that it may change."""
        rights = {"/access/groups/old": ["User.Modify"], "/access/realm/pve": USER_ROLE}
        for listed, want in (([], []), ([{"groupid": "old"}], ["old"])):
            fake = Fake(rights, answers={"/access/groups": listed})
            maybe = self.find(fake)[1]
            self.assertEqual((maybe["groups"], maybe["users"]), (want, []))
        fake = Fake({**rights, "/access/groups/old": [ADMIN]})  # this right does not show it
        self.assertEqual(self.find(fake)[1]["groups"], ["old"])

    def test_members_of_a_group_that_is_not_listed(self):
        rights = {"/access/groups": ["Sys.Audit"], "/access/groups/ops": [ADMIN]}
        for paths, users in ((rights, ["*"]), ({"/access/groups": ["Sys.Audit"]}, [])):
            answers = {"/access/groups": [{"groupid": "x"}], "/access/users": []}
            found = self.check(Fake(paths, answers=answers), version=OLD)
            self.assertEqual(found, ([], [], users))


DISKS = {"storage": "disks", "type": "dir", "content": "images,rootdir"}
BACKUPS = {"storage": "bk", "type": "dir", "content": "backup"}
SAVED = "/nodes/one/vzdump/extractconfig"  # what the settings in a backup are read from
ISOS = {"storage": "cds", "type": "dir", "content": "iso"}
SPACE = ["Datastore.AllocateSpace"]


class Guests(unittest.TestCase):
    def examine(self, rights, config, kind="qemu", new=(), stores=(), version="9.3.1",
                inherited=None, **more):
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
        fake = Fake(rights, {"/vms": new, **(inherited or {})}, answers={**answers, **more})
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
        own = [{"how": "give itself every right on it", "needs": [ADMIN]}]
        self.assertEqual(self.ways([ADMIN], on), own)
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
        self.assertEqual(found[0]["needs"], [AGENT_RIGHT, "VM.PowerMgmt"])
        found = self.ways(["VM.Config.Cloudinit", "VM.PowerMgmt"],
                          {"ide2": "disks:vm-100-cloudinit,media=cdrom"}, **stopped)
        self.assertEqual(found[0]["needs"], ["VM.Config.Cloudinit", "VM.PowerMgmt"])
        found = self.ways(["VM.Console"], {"cmode": "shell"}, "lxc", **stopped)
        self.assertEqual(found[0]["only"], "once somebody starts it")
        found = self.ways(["VM.Console"], {"cmode": "shell"}, "lxc")
        self.assertEqual(found, [{"how": found[0]["how"], "needs": ["VM.Console"]}])

    def test_a_guest_without_news(self):
        """The cluster forgets the state, the name and the kind after some minutes. The node of
        the guest knows them, or what is in its settings.
        """
        old = {"vmid": 100, "type": "lxc", "node": "one", "status": "unknown"}
        state, shell = "/nodes/one/lxc/100/status/current", {"cmode": "shell", "hostname": "box"}
        refused = quenvelt.Refused(500, "broken")

        def look(privs, now, **config):
            return self.examine({"/vms/100": privs}, {**shell, **config}, "lxc", **{
                "/cluster/resources": [dict(old)], state: now})["guests"][0]

        for now in ({"status": "stopped", "template": 1, "name": "box"}, refused):
            found = look(["VM.Console", "VM.PowerMgmt"], now, template=1)
            self.assertEqual((found["ways"], found["template"], found["name"]), ([], True, "box"))
        for now, only in (({"status": "running"}, None), (refused, "once it runs"),
                          ({"status": "stopped"}, "once somebody starts it")):
            found = look(["VM.Console"], now)
            self.assertEqual([step.get("only") for step in found["ways"]], [only])
            self.assertFalse(found["template"])
        found = look(["VM.Console", "VM.PowerMgmt"], refused)["ways"]
        self.assertEqual([(step["needs"], step.get("only")) for step in found],
                         [(["VM.Console", "VM.PowerMgmt"], None)])

    def test_a_copy_of_a_guest_without_news(self):
        """It may run, and then the server does not clone every guest."""
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        chip = {"tpmstate0": "disks:vm-100-disk-1", "scsi0": "disks:vm-100-disk-0"}
        for kind, config in (("lxc", {"cmode": "shell"}), ("qemu", chip)):
            for more, only in (([], "once somebody stops it"),
                               (["VM.PowerMgmt"], None)):
                for state in ("unknown", "running", "stopped"):
                    found = self.copy(["VM.Clone", *more], config, kind, new=new,
                                      guest={"status": state})[0]
                    off, limit = state == "stopped", found.get("only") or ""
                    self.assertEqual(found["how"].startswith("stop it"), bool(more) and not off)
                    self.assertTrue(found["how"].endswith("clone it as a new guest and open that"))
                    self.assertEqual("stops it" in limit, bool(only) and not off, (kind, state))

    def test_a_network_that_only_older_settings_have(self):
        """The node of the guest has those that it uses now, but maybe not these."""
        old = "net0: name=eth0,bridge=vmbr1\ncmode: shell\nunprivileged: 1\n"
        name = "bk:backup/vzdump-lxc-100-2026_01_01-01_00_00.tar.zst"
        saved, node = backup(100, 1, volid=name), "/nodes/one/lxc/100"
        text = "if node one has vmbr1"
        for now in ("vmbr0", "vmbr1"):
            given = {
                "/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/storage": [],
                "/nodes/one/network": [{"iface": "vmbr0", "type": "bridge"}],
                "/nodes/two/network": [{"iface": "vmbr1", "type": "bridge"}],
            }
            config = {"net0": f"name=eth0,bridge={now}", "unprivileged": 1}
            rights = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE,
                      "/sdn/zones/localnetwork": ["SDN.Use"]}
            new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
            own = {**BACKUPS, "shared": 0}
            found = self.examine(
                rights, config, "lxc", new=new, stores=[own, DISKS],
                inherited={"/sdn/zones/localnetwork": ["SDN.Use"]}, **given,
                **{"/nodes/one/storage/bk/content?backup": [saved], SAVED: old})
            step = found["guests"][0]["ways"][0]
            self.assertEqual((step["how"], step.get("only")), (
                "restore its backup as a new guest and open that",
                text if now == "vmbr0" else None))
            found = self.ways(
                ["VM.Snapshot.Rollback", "VM.PowerMgmt", "VM.Console"], config, "lxc",
                paths={"/sdn/zones/localnetwork": ["SDN.Use"]}, **given, **{
                    f"{node}/snapshot": [{"name": "old", "snaptime": 5}],
                    f"{node}/snapshot/old/config": {
                        "net0": "name=eth0,bridge=vmbr1", "cmode": "shell"}})
            self.assertEqual([step.get("only") for step in found],
                             ["if node one still has vmbr1" if now == "vmbr0" else None])

    def test_no_backup_is_read_for_nothing(self):
        """An account that gets into no copy does not need to know what is in the backups."""
        asked, get = [], Fake.get

        def noted(fake, where, **params):
            asked.append(where)
            return get(fake, where, **params)

        for more, reads in (([], False), (["VM.GuestAgent.Unrestricted"], True),
                            (["VM.Config.Cloudinit"], True), (["VM.Console"], True)):
            for kind, store in (("dir", BACKUPS), ("pbs", {**BACKUPS, "type": "pbs"})):
                asked.clear()
                with unittest.mock.patch.object(Fake, "get", noted):
                    self.copy(["VM.Backup", "VM.PowerMgmt", *more], {}, "qemu", **{
                        "stores": [store, DISKS], SAVED: "ostype: l26\n",
                        "/nodes/one/storage/bk/content?backup": [backup(100, 1)]})
                self.assertEqual("/nodes/one/vzdump/extractconfig" in asked,
                                 reads or kind == "pbs", (more, kind))

    def test_a_restart_with_a_snapshot_next_to_an_easier_way(self):
        """Each of them can work where the other one does not, so both stay."""
        drive = {"ostype": "l26", "ide2": "disks:vm-100-cloudinit,media=cdrom", "agent": 1}
        node, mine = "/nodes/one/qemu/100", ["VM.Config.Cloudinit", "VM.Snapshot", AGENT_RIGHT]
        snapshots = {f"{node}/snapshot": [{"name": "old", "snaptime": 5}],
                     f"{node}/snapshot/old/config": drive}
        rollback = [*mine, "VM.Snapshot.Rollback"]
        found = self.ways(rollback, drive, version="8.4.1", stores=[DISKS], **snapshots)
        reset = "set a new password or SSH key with cloud-init"
        self.assertEqual([(step["how"], step["only"]) for step in found[1:]], [
            (reset, f"{CLOUD} and {quenvelt.LATER}"),
            (f"{reset} and restart it with a snapshot", CLOUD)])
        self.assertIn("run commands", found[0]["how"])
        # To go back to an old one is not worth it, as everything newer is lost.
        found = self.ways(["VM.Snapshot.Rollback", AGENT_RIGHT, "VM.Config.Cloudinit"], drive,
                          version="8.4.1", stores=[DISKS], **snapshots)
        self.assertEqual(len(found), 2)

    def test_agent_that_says_what_it_allows(self):
        """The server lets the account ask the agent, so the program does."""
        run = "run commands or set a password as root or SYSTEM with the guest agent"
        maybe = "if the agent runs in the guest and allows it"
        write = ["file-open", "file-write", "file-close"]
        every = ["exec", "set-user-password", "file-read", *write]
        off = quenvelt.Refused(500, "QEMU guest agent is not running")

        def ways(answer, right="Unrestricted", version="9.3.1", config=None, **more):
            right = f"VM.GuestAgent.{right}" if "." not in right else right
            if isinstance(answer, list):
                listed = [{"name": f"guest-{name}", "enabled": name in answer} for name in every]
                answer = {"result": {"version": "9.0", "supported_commands": listed}}
            self.fake = Fake({"/vms/100": ["VM.Audit", right]}, answers={
                "/version": {"version": version}, "/cluster/resources": [guest(100, **more)],
                "/nodes/one/qemu/100/config": config or {"agent": "1", "ostype": "win10"},
                "/nodes/one/qemu/100/agent/info": answer})
            found = quenvelt.examine(self.fake, "bob@pve")["guests"][0]["ways"]
            return [(w["how"], w.get("only")) for w in found]

        for right, version in (("Unrestricted", "9.3.1"), ("VM.Monitor", "8.4.1")):
            for answer, want in (
                (every, (run, None)),
                (["exec"], ("run commands as root or SYSTEM with the guest agent", None)),
                # As on Red Hat Enterprise Linux
                (["set-user-password"], (
                    "set a password for root or an administrator with the guest agent",
                    "if it accepts a login with a password")),
                ([*write, "file-read"],
                 ("write any file as root or SYSTEM with the guest agent", None)),
                (["file-open", "file-read"], ("read any file with the guest agent", None)),
                (off, (run, "once the agent runs in the guest, which it does not now, and if it "
                            "allows it")),
                # Any other error says nothing about the agent.
                (quenvelt.Refused(500, "got timeout"), (run, maybe)),
                (quenvelt.Refused(403, "Permission check failed"), (run, maybe)),
                (quenvelt.NoAnswer("timed out"), (run, maybe)),
                ({"result": {}}, (run, maybe)),
            ):
                with self.subTest(right=right, answer=answer):
                    self.assertEqual(ways(answer, right, version), [want])
            self.assertEqual(ways(["file-read", "file-write"], right, version), [])
            self.assertEqual(ways(["file-open", "file-write"], right, version), [])
            # To set a password only helps if it can log in, so it does not hide the others.
            password = ("set a password for root or an administrator with the guest agent",
                        "if it accepts a login with a password")
            for more in ([], ["file-read"]):
                self.assertEqual(ways(["set-user-password", *write, *more], right, version), [
                    ("write any file as root or SYSTEM with the guest agent", None), password])
            self.assertEqual(ways(["set-user-password", "file-open", "file-read"], right, version),
                             [("read any file with the guest agent", None), password])
        asked = ("/nodes/one/qemu/100/agent/info", {})
        # With only a part of the rights, it may not ask, or nothing would change.
        self.assertEqual(ways(every, "FileWrite"), [
            ("write any file as root or SYSTEM with the guest agent", maybe)])
        self.assertNotIn(asked, self.fake.asked)
        self.assertEqual(ways(every, "Audit"), [])
        self.assertNotIn(asked, self.fake.asked)
        # It does not ask a guest that is off, or one without an agent.
        self.assertEqual(ways(every, status="stopped"),
                         [(run, f"{maybe} and once somebody starts it")])
        self.assertNotIn(asked, self.fake.asked)
        self.assertEqual(ways(every, config={"ostype": "win10"}), [])
        self.assertNotIn(asked, self.fake.asked)

    def test_agent_commands_need_their_own_right(self):
        """The right to write files does not let it read them."""
        write = [quenvelt.way("write any file as root or SYSTEM with the guest agent", "right")]
        for commands, left in (
            ({"file-open", "file-write", "file-close"}, write), ({"file-open", "file-read"}, []),
            ({"exec"}, []), ({"exec", "file-open", "file-write", "file-close"}, write),
        ):
            self.assertEqual(quenvelt.with_answer(write, commands), left)
        others = [quenvelt.way("switch on the guest agent and read any file with the guest agent",
                               "right", only="if")]
        self.assertEqual(quenvelt.with_answer(others, None), others)
        self.assertEqual(quenvelt.with_answer(others, set()), others)
        # A way that only reads is marked as such, so that it does not count as a takeover.
        every = [quenvelt.way(f"{quenvelt.AGENT_DOES[0][0]} with the guest agent", "right")]
        read, = quenvelt.with_answer(every, {"file-open", "file-read"})
        self.assertIs(read["reads"], True)
        writes = {"file-open", "file-write", "file-close"}
        for commands in ({"exec"}, {"set-user-password"}, writes):
            self.assertNotIn("reads", quenvelt.with_answer(every, commands)[0])

    def test_a_slow_agent_does_not_stop_the_node(self):
        """A question to an agent may take too long, but the node itself works."""
        rights = {"/vms": ["VM.Audit", "VM.GuestAgent.Unrestricted"]}
        fake = Fake(rights, rights, answers={
            "/cluster/resources": [guest(100), guest(101)],
            **{f"/nodes/one/qemu/{number}/config": {"agent": "1"} for number in (100, 101)},
            "/nodes/one/qemu/100/agent/info": quenvelt.NoAnswer("timed out"),
            "/nodes/one/qemu/101/agent/info": {"result": {"supported_commands": [
                {"name": "guest-exec", "enabled": True}]}}})
        first, second = quenvelt.examine(fake, "bob@pve")["guests"]
        self.assertEqual(first["ways"][0]["only"], "if the agent runs in the guest and allows it")
        self.assertEqual(how(second["ways"]),
                         ["run commands as root or SYSTEM with the guest agent"])
        self.assertNotIn("only", second["ways"][0])

    def test_many_agents_that_do_not_answer(self):
        """The server waits for each of them, so the program stops asking after a while."""
        numbers = range(100, 140)
        rights = {"/vms": ["VM.Audit", "VM.GuestAgent.Unrestricted"]}
        fake = Fake(rights, rights, answers={
            "/cluster/resources": [guest(number) for number in numbers],
            **{f"/nodes/one/qemu/{number}/config": {"agent": "1"} for number in numbers},
            **{f"/nodes/one/qemu/{number}/agent/info":
               quenvelt.Refused(500, "QEMU guest agent is not running") for number in numbers}})
        clock = [0.0]

        def later():
            clock[0] += 2.0  # it looks at the clock before and after a question
            return clock[0]

        with mock.patch("time.monotonic", later):
            report = quenvelt.examine(fake, "bob@pve")
        asked = [url for url, _ in fake.asked if url.endswith("/agent/info")]
        self.assertEqual(len(asked), quenvelt.PATIENCE // 2 + 1)
        only = [g["ways"][0]["only"] for g in report["guests"]]
        self.assertEqual(sum("does not now" in text for text in only), len(asked))
        self.assertEqual(len(only), len(numbers))

    def test_agent_that_is_off(self):
        privs = ["VM.GuestAgent.Unrestricted", "VM.Config.Options", "VM.PowerMgmt"]
        found = self.ways(privs, {"agent": 0})
        self.assertTrue(found[0]["how"].startswith("switch on the guest agent, restart it and"))
        self.assertEqual(found[0]["needs"], privs)
        found = self.ways(privs[:2], {"agent": 0})
        self.assertTrue(found[0]["how"].startswith("switch on the guest agent and run"))
        self.assertTrue(found[0]["only"].endswith("allows it and after its next restart"))
        found = self.ways(privs[:2], {"agent": 0}, guest={"status": "stopped"})
        self.assertTrue(found[0]["only"].endswith("allows it and once somebody starts it"))
        self.assertEqual(self.ways([privs[0], privs[2]], {"agent": 0}), [])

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
            ["if it is a virtual machine that runs"] * 2 + ["if it is a container"],
        )
        self.assertIn("if it is a container and no template and after", found[0]["ways"][2]["only"])
        text = quenvelt.show(quenvelt.examine(fake, "bob@pve"))
        self.assertIn("(if it is a virtual machine that runs and if the agent runs in the", text)

    def test_settings_that_cannot_be_read(self):
        fake = Fake({"/vms/100": ["VM.Audit"]}, answers={"/cluster/resources": [guest(100)]})
        report = quenvelt.examine(fake, "bob@pve")
        want = "its settings could not be read: 403 Permission check failed"
        self.assertEqual(report["guests"][0]["unknown"], [want])
        text = quenvelt.show(report)
        self.assertIn(f"Guests where ways may be missing: 1\n  100 g100\n    - {want}\n", text)

    def test_a_node_that_does_not_answer(self):
        """It is asked once, not once for every guest."""
        guests = [guest(number, node="two") for number in range(100, 150)] + [guest(200)]
        on = {"/nodes/one/qemu/200/config": {"agent": 1}}
        for state, error in (
            ("offline", None),
            ("online", quenvelt.NoAnswer("no answer")),
            ("online", quenvelt.Refused(595, "No route to host")),
            ("online", quenvelt.Refused(596, "Connection timed out")),
        ):
            answers = {
                "/nodes": [{"node": "one"}, {"node": "two", "status": state}],
                "/cluster/resources": guests,
                "/nodes/two/storage": error,
                "/nodes/two/network": error,
                **on,
            }
            fake = Fake({}, {"/vms": ["VM.Audit", AGENT_RIGHT]}, answers=answers)
            report = quenvelt.examine(fake, "bob@pve")
            asked = [url for url, _ in fake.asked if url.startswith("/nodes/two")]
            # A storage may be slow on a node that works, so then it is asked once more.
            broken = getattr(error, "status", 0) == 595
            self.assertEqual(len(asked), 0 if not error else 2 if broken else 3)
            self.assertEqual(len(report["guests"]), 51)
            self.assertEqual(len(report["guests"][50]["ways"]), 1)
            self.assertEqual(len(report["notes"]), 1)
            self.assertIn(str(error or "node two is offline"), report["notes"][0])
            unknown = [found["unknown"] for found in report["guests"]]
            self.assertIn(str(error or "node two is offline"), unknown[0][0])
            self.assertEqual((len(set(map(str, unknown[:50]))), unknown[50]), (1, []))
        refused = quenvelt.Refused(500, "broken")  # the node works, only this did not
        answers.update({"/nodes/two/storage": refused, "/nodes/two/network": refused})
        fake = Fake({}, {"/vms": ["VM.Audit"]}, answers=answers)
        quenvelt.examine(fake, "bob@pve")
        self.assertGreater(len([url for url, _ in fake.asked if "/nodes/two" in url]), 50)

    def test_a_slow_storage(self):
        """It does not hide the guests of the nodes, and no more than two nodes wait for it."""
        nodes = ("one", "two", "three")
        cloud = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        pbs = {"storage": "pbs", "type": "pbs", "content": "backup", "shared": 1}
        for error in (quenvelt.NoAnswer("timed out"), quenvelt.Refused(596, "timed out")):
            answers = {
                "/nodes": [{"node": node} for node in nodes],
                "/cluster/resources": [
                    guest(100 + number, node=node) for number, node in enumerate(nodes)
                ],
            }
            for number, node in enumerate(nodes):
                answers[f"/nodes/{node}/storage"] = [pbs, {**BACKUPS, "storage": "own"}]
                answers[f"/nodes/{node}/storage/pbs/content?backup"] = error
                answers[f"/nodes/{node}/storage/own/content?backup"] = error
                answers[f"/nodes/{node}/network"] = []
                answers[f"/nodes/{node}/qemu/{100 + number}/config"] = cloud
            mine = ["VM.Audit", "VM.Config.Cloudinit", "VM.PowerMgmt"]
            fake = Fake({}, {"/vms": mine, "/storage": WHOLE_STORAGE}, answers=answers)
            report = quenvelt.examine(fake, "bob@pve")
            for found in report["guests"]:
                self.assertIn("cloud-init", found["ways"][0]["how"])
            asked = [url for url, _ in fake.asked if "/pbs/content" in url]
            self.assertEqual(len(asked), 2)
            self.assertEqual([len(b["unknown"]) for b in report["backups"]], [3, 1])
            self.assertEqual(report["notes"], [])
            text = quenvelt.show(report)
            self.assertIn("Backups it can delete: at least 0 of 0", text)
            self.assertIn("  pbs: may have more backups, since it was not read on ", text)
            answers["/nodes/three/storage/pbs/content?backup"] = [backup(100, 1)]
            answers["/nodes/one/storage/pbs/content?backup"] = quenvelt.Refused(500, "broken")
            fake = Fake({}, {"/vms": mine, "/storage": WHOLE_STORAGE}, answers=answers)
            report = quenvelt.examine(fake, "bob@pve")
            self.assertEqual([entry["seen"] for entry in report["backups"]], [0, 1])
            self.assertEqual([len(b["unknown"]) for b in report["backups"]], [3, 0])

    def test_storages_that_the_account_may_not_list(self):
        listed = "/nodes/one/storage/bk/content?backup"
        for right, notes in (("Datastore.Allocate", 1), (ADMIN, 1), (AUDIT, 0)):
            paths = {"/storage/bk": [right]}
            report = self.examine(paths, {}, stores=[BACKUPS], **{listed: [backup(300, 1)]})
            self.assertEqual(len(report["notes"]), notes)
            if notes:
                self.assertIn(f"{right} on /storage/bk", report["notes"][0])
            report = self.examine({}, {}, inherited={"/storage": [right]})
            self.assertEqual(len(report["notes"]), notes)
        paths = {"/storage/bk": ["Datastore.Allocate"]}  # another storage is on the list
        report = self.examine(paths, {}, stores=[BACKUPS, DISKS], **{listed: []},
                              inherited={"/storage": WHOLE_STORAGE})
        self.assertEqual(report["notes"][0], (
            "with Datastore.Allocate on /storage/bk, it may remove the permissions there that give "
            "it less than it has on others. This would add: Datastore.Audit"))
        self.assertEqual(len(report["notes"]), 2)
        for more in (AUDIT, "Datastore.AllocateSpace"):
            report = self.examine({}, {}, inherited={"/storage": ["Datastore.Allocate", more]})
            self.assertEqual(report["notes"], [])
        for paths in ({"/storage/bk": WHOLE_STORAGE}, {"/storage": ["Datastore.Allocate"]}):
            report = self.examine(paths, {}, stores=[BACKUPS], **{listed: []})
            self.assertEqual(report["notes"], [])  # the second one is not propagated

    def test_settings(self):
        for text in ("1", 1, "enabled=1", "1,type=virtio", "type=virtio,enabled=1"):
            self.assertTrue(quenvelt.is_on(text), text)
        for text in ("0", None, "enabled=0,type=virtio", "type=virtio"):
            self.assertFalse(quenvelt.is_on(text), text)

    def test_cloud_init(self):
        config = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        power = "VM.PowerMgmt"
        self.assertEqual(len(self.ways(["VM.Config.Cloudinit", power], config)), 1)
        found = self.ways(["VM.Config.Cloudinit"], config)
        self.assertEqual(how(found), ["set a new password or SSH key with cloud-init"])
        self.assertEqual(found[0]["needs"], ["VM.Config.Cloudinit"])
        self.assertEqual(found[0]["only"], f"{CLOUD} and after its next restart")
        stopped = {"guest": {"status": "stopped"}}
        found = self.ways(["VM.Config.Cloudinit"], config, **stopped)
        self.assertEqual(found[0]["only"], f"{CLOUD} and once somebody starts it")
        found = self.ways(["VM.Config.Network"], config, version="9.2.28", **stopped)
        self.assertEqual(
            found[0]["only"],
            f"{CLOUD} and with qemu-server older than 9.2.11 and once somebody starts it",
        )
        self.assertEqual(self.ways(["VM.Config.Cloudinit", power], {"name": "cloudinit"}), [])
        old = self.ways(["VM.Config.Network", power], config, version="8.4.1")
        self.assertEqual(old[0]["only"], CLOUD)  # the drive alone does not mean that it is used
        self.assertEqual(old[0]["needs"], ["VM.Config.Network", power])
        for system, only in (("win11", "if Cloudbase-Init is installed in it"), ("l26", CLOUD)):
            found = self.ways(["VM.Config.Cloudinit", power], {**config, "ostype": system})
            self.assertEqual([step["only"] for step in found], [only])
        self.assertEqual(self.ways([power], config, version="8.4.1"), [])
        cd = {"ide2": "local:iso/x.iso,media=cdrom"}
        self.assertEqual(self.ways(["VM.Config.Cloudinit", power], cd), [])
        new = self.ways(["VM.Config.Network", power], config)
        self.assertEqual(new, [])
        new = self.ways(["VM.Config.Network", power], config, version="9.2.28")
        self.assertIn("older than 9.2.11", new[0]["only"])
        new = self.ways(["VM.Config.Network", power], config, version="9.2.29")
        self.assertEqual(new, [])

    def test_what_is_a_cloud_init_drive(self):
        """Only a drive with the name that Proxmox VE gives it, and not a text that has it."""
        for name, value, has in (
            ("ide2", "disks:vm-100-cloudinit,media=cdrom", True),
            ("scsi1", "disks:100/vm-100-cloudinit.qcow2,media=cdrom,size=4M", True),
            ("sata0", "disks:cloudinit,media=cdrom", True),
            ("virtio1", "disks:100/vm-100-cloudinit.raw,media=cdrom", True),
            ("ide2", "isos:iso/ubuntu-cloudinit.iso,media=cdrom", False),
            ("ide2", "isos:iso/cloudinit.iso,media=cdrom", False),
            ("ide2", "cloudinit:iso/debian.iso,media=cdrom", False),
            ("scsi1", "disks:vm-100-disk-1,serial=cloudinit", False),
            ("ide2", "none,media=cdrom", False),
            ("description", "ide2: disks:vm-100-cloudinit,media=cdrom", False),
            ("description", "disks:vm-100-cloudinit", False),
            ("unused0", "disks:vm-100-cloudinit", False),
        ):
            found = self.ways(["VM.Config.Cloudinit", "VM.PowerMgmt"], {name: value})
            self.assertEqual(bool(found), has, (name, value))

    def test_a_cloud_init_drive_that_is_missing(self):
        mine = ["VM.Config.Cloudinit", "VM.Config.CDROM"]
        want = "add a cloud-init drive, set a new password or SSH key with cloud-init"
        for config in ({}, {"ide2": "none,media=cdrom", "ostype": "l26"}):
            found = self.ways([*mine, "VM.PowerMgmt"], config)
            self.assertEqual(how(found), [want + " and restart it"])
            self.assertEqual(found[0]["needs"], [*mine, "VM.PowerMgmt"])
            self.assertEqual(found[0]["only"], "if cloud-init is installed in it")
        found = self.ways(mine, {})
        self.assertEqual(how(found), [want])
        self.assertTrue(found[0]["only"].endswith("in it and after its next restart"))
        windows = self.ways(mine, {"ostype": "win11"})
        self.assertEqual(how(windows), [want])
        self.assertEqual(windows[0]["only"],
                         "if Cloudbase-Init is installed in it and after its next restart")
        self.assertEqual(self.ways(mine, {}, "lxc"), [])
        for name in mine:
            self.assertEqual(self.ways([name, "VM.PowerMgmt"], {}), [])
        drive = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        self.assertNotIn("add", str(self.ways([*mine, "VM.PowerMgmt"], drive)))

    def test_boot_from_a_cd_that_is_already_attached(self):
        """Choosing an existing CD needs no right to replace its medium or upload another."""
        mine = ["VM.PowerMgmt", "VM.Console"]
        words = "start it from an attached CD and open its disk"
        for version in ("8.4.21", "9.3.1"):
            for drive in ("ide2", "sata0", "scsi1"):
                with self.subTest(version=version, drive=drive):
                    config = {"ostype": "win11", drive: "cds:iso/recovery.iso,media=cdrom"}
                    found = self.ways(mine, config, version=version)
                    self.assertEqual(how(found), [words])
                    self.assertEqual(set(found[0]["needs"]), set(mine))
                    self.assertIn("if it can boot a system from an attached CD", found[0]["only"])
                    self.assertIn(quenvelt.ENCRYPTED, found[0]["only"])
                    for missing in mine:
                        self.assertEqual(self.ways([r for r in mine if r != missing], config,
                                                   version=version), [])
            for value in ("none,media=cdrom", "cdrom", "disks:vm-100-cloudinit,media=cdrom",
                          "disks:vm-100-disk-0"):
                with self.subTest(version=version, excluded=value):
                    self.assertEqual(self.ways(mine, {"ostype": "win11", "ide2": value},
                                               version=version), [])
            config = {"ostype": "win11", "ide2": "cds:iso/recovery.iso,media=cdrom", "vga": "none"}
            self.assertEqual(self.ways(mine, config, version=version), [])
            found = self.ways([*mine, "VM.Config.HWType"], config, version=version)
            self.assertEqual(how(found), ["delete its setting vga, " + words])
            self.assertIn("VM.Config.HWType", found[0]["needs"])

    def test_a_missing_cloud_init_drive_on_windows(self):
        """Adding the drive uses the same rights; the guest still needs Cloudbase-Init."""
        mine = ["VM.Config.Cloudinit", "VM.Config.CDROM", "VM.PowerMgmt"]
        want = ("add a cloud-init drive, set a new password or SSH key with cloud-init "
                "and restart it")
        for version in ("8.4.21", "9.3.1"):
            for system in ("win7", "win10", "win11", "w2k8"):
                with self.subTest(version=version, system=system):
                    config = {"ostype": system, "ide2": "none,media=cdrom"}
                    found = self.ways(mine, config, version=version)
                    self.assertEqual(how(found), [want])
                    self.assertEqual(found[0]["needs"], mine)
                    self.assertEqual(found[0]["only"], "if Cloudbase-Init is installed in it")
                    for missing in mine[:2]:
                        less = [right for right in mine if right != missing]
                        self.assertEqual(self.ways(less, config, version=version), [])
                    existing = {**config, "ide2": "disks:vm-100-cloudinit,media=cdrom"}
                    found = self.ways(mine, existing, version=version)
                    self.assertEqual(how(found), [want.removeprefix("add a cloud-init drive, ")])
                    self.assertNotIn("VM.Config.CDROM", found[0]["needs"])

    def test_cloud_init_of_a_guest_that_is_not_listed(self):
        def ways(*mine, version="9.3.1"):
            fake = Fake({"/vms/100": mine}, answers={"/version": {"version": version}})
            return quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]

        kind, power = "if it is a virtual machine and no template and ", "VM.PowerMgmt"
        found = ways("VM.Config.Cloudinit", power)
        want = "set a new password or SSH key with cloud-init and restart it"
        self.assertEqual(how(found), [want])
        self.assertEqual(found[0]["only"],
                         f"{kind}if it has a cloud-init drive and {CLOUD} and {quenvelt.UNREAD}")
        found = ways("VM.Config.Cloudinit", "VM.Config.CDROM", power)
        self.assertEqual(how(found), ["add a cloud-init drive, " + want])
        self.assertEqual(found[0]["only"],
                         f"{kind}if cloud-init is installed in it and {quenvelt.UNREAD}")
        self.assertEqual(ways("VM.Config.Network", power), [])
        found = ways("VM.Config.Network", power, version="8.4.1")
        self.assertEqual(found[0]["only"],
                         f"{kind}if it has a cloud-init drive and {CLOUD} and {quenvelt.UNREAD}")

    def test_other_cd(self):
        privs = ["VM.Config.CDROM", "VM.PowerMgmt", "VM.Console"]
        given = {"stores": [ISOS], "paths": {"/storage/cds": ["Datastore.Audit"]}}
        listed = "/nodes/one/storage/cds/content?iso"
        system = {"ostype": "win11"}
        self.assertEqual(self.ways(privs, system, **given), [])
        drivers = [{"volid": "cds:iso/virtio-win-0.1.iso"}]
        self.assertEqual(self.ways(privs, system, **given, **{listed: drivers}), [])
        found = self.ways(privs, system, **given, **{listed: [{"volid": "cds:iso/debian.iso"}]})
        self.assertIn("one of the CD images", found[0]["only"])
        self.assertEqual(found[0]["needs"], [*privs, "Datastore.Audit on /storage/cds"])
        self.assertEqual(self.ways(privs[:2], system, **given, **{listed: [{"volid": "x"}]}), [])
        own = "Datastore.AllocateTemplate"
        given["paths"]["/storage/cds"] = [own]  # it may add one, but not use it
        self.assertEqual(self.ways(privs, system, **given), [])
        given["paths"]["/storage/cds"] = [own, "Datastore.AllocateSpace"]
        found = self.ways(privs, system, **given)
        needs = [f"{own} on /storage/cds", "Datastore.AllocateSpace on /storage/cds"]
        self.assertEqual(found[0]["needs"], [*privs, *needs])
        self.assertEqual(found[0]["only"], "if its disk is not encrypted")

    def test_other_cd_without_a_console(self):
        """The CD of the account can do its work alone, but has to come before the disk."""
        privs = ["VM.Config.CDROM", "VM.PowerMgmt"]
        own = ["Datastore.AllocateTemplate", "Datastore.Audit"]
        given = {"stores": [ISOS], "paths": {"/storage/cds": own}}
        upload = "upload a CD image that opens the disk by itself and start it from that"
        found = self.ways([*privs, "VM.Config.Disk"], {"ostype": "win11"}, **given)
        self.assertEqual(how(found), [upload])
        paths = [f"{right} on /storage/cds" for right in own]
        self.assertEqual(found[0]["needs"], [*privs, "VM.Config.Disk", *paths])
        self.assertEqual(found[0]["only"], "if its disk is not encrypted")
        cd, disk = {"ide2": "none,media=cdrom"}, {"scsi0": "disks:vm-100-disk-0"}
        cloud = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        for config, count in (
            ({"boot": "order=ide2;scsi0", **cd, **disk}, 1),
            ({"boot": "order=scsi0;ide2", **cd, **disk}, 0),
            ({"boot": "order=ide2;scsi0", **cloud, **disk}, 0),
            ({"boot": "order=ide2"}, 0),
            ({"boot": "dcn", **cd}, 1),
            ({"boot": "legacy=dc", **cd}, 1),
            ({"boot": "cdn", **cd}, 0),
            ({"boot": ""}, 0),
            ({}, 0),
        ):
            self.assertEqual(len(self.ways(privs, config, **given)), count, config)
        listed = {"/nodes/one/storage/cds/content?iso": [{"volid": "cds:iso/debian.iso"}]}
        given["paths"] = {"/storage/cds": own[1:]}  # those that are there wait for a person
        self.assertEqual(self.ways([*privs, "VM.Config.Disk"], {}, **given, **listed), [])
        given["paths"] = {"/storage/cds": own}
        self.assertEqual(self.ways(["VM.PowerMgmt", "VM.Config.Disk"], {}, **given), [])
        found = self.ways(["VM.Config.CDROM", "VM.Config.Disk", "VM.Console"], {}, **given)
        self.assertEqual(how(found)[0], upload)  # it cannot choose the CD in the boot menu
        self.assertTrue(found[0]["only"].endswith("encrypted and after its next restart"))
        self.assertNotIn("VM.PowerMgmt", found[0]["needs"])

    def test_a_disk_image_of_its_own(self):
        """An account that may not change the CD drive can bring a disk."""
        store = {"storage": "local", "type": "dir", "content": "iso,import"}
        want = "upload a disk image that opens the disk by itself and start it from that"
        mine, brings = ["VM.Config.Disk", "VM.PowerMgmt"], ["Datastore.AllocateTemplate", AUDIT]

        def ways(*rights, local=brings, disks=SPACE, stores=(store, DISKS), **more):
            rights = {"/vms/100": ["VM.Audit", *rights], "/storage/local": local,
                      "/storage/disks": disks}
            fake = Fake(rights, answers={
                "/cluster/resources": [guest(100, **more)], "/nodes/one/storage": list(stores),
                "/nodes/one/qemu/100/config": {"scsi0": "disks:vm-100-disk-0", "ostype": "win10"}})
            return quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]

        found = ways(*mine)
        self.assertEqual(how(found), [want])
        self.assertEqual(found[0]["needs"], [
            "VM.Config.Disk", "VM.PowerMgmt", "Datastore.AllocateTemplate on /storage/local",
            "Datastore.Audit on /storage/local", "Datastore.AllocateSpace on /storage/disks"])
        self.assertEqual(found[0]["only"], quenvelt.ENCRYPTED)
        # Without one of these
        self.assertEqual(ways("VM.PowerMgmt"), [])
        self.assertEqual(ways(*mine, local=[AUDIT]), [])
        self.assertEqual(ways(*mine, local=brings[:1]), [])
        self.assertEqual(ways(*mine, disks=[AUDIT]), [])
        for content, count in (("iso", 0), ("import", 1), ("import,images", 1)):
            stores = {**store, "content": content}, DISKS
            self.assertEqual(len(ways(*mine, stores=stores)), count)
        # The storage for the disk has to be on the same node.
        away = {**DISKS, "enabled": 0}
        self.assertEqual(ways(*mine, stores=(store, away)), [])
        # Somebody else has to restart it, or a backup does.
        self.assertIn(quenvelt.LATER, ways("VM.Config.Disk")[0]["only"])
        found = ways("VM.Config.Disk", "VM.Backup", disks=[*SPACE, AUDIT],
                     stores=(store, {**DISKS, "content": "images,backup"}))
        self.assertEqual(how(found), [f"{want} with a backup, which restarts it"])
        # One of the two is enough.
        found = ways(*mine, "VM.Config.CDROM")
        self.assertEqual(how(found), [want.replace("a disk image", "a CD image")])

    def test_the_storages_for_a_disk_image(self):
        """Both of them have to be on the same node, whichever it is."""
        def store(content, *nodes, right=AUDIT):
            rights = {right, "Datastore.AllocateTemplate", *SPACE}
            return {"content": {content}, "rights": rights, "nodes": set(nodes)}

        both = {"a": store("import", "one", "two"), "b": store("images", "two", "three")}
        want = ["Datastore.AllocateTemplate on /storage/a", "Datastore.Audit on /storage/a",
                "Datastore.AllocateSpace on /storage/b"]
        for node, found in (("one", None), ("two", want), ("three", None), (None, want)):
            self.assertEqual(quenvelt.image_for(both, node), found)
        apart = {"a": store("import", "one"), "b": store("images", "two")}
        self.assertIsNone(quenvelt.image_for(apart, None))
        self.assertIsNone(quenvelt.image_for({}, None))
        # Whoever may give itself all rights on a storage needs no other one there.
        every, own = f"{ADMIN} on /storage/a", "Datastore.AllocateTemplate"
        for rights, needs in (({ADMIN}, [every, every]), ({own}, None), ({AUDIT}, None),
                              ({ADMIN, AUDIT}, [every, f"{AUDIT} on /storage/a"]),
                              ({own, AUDIT}, [f"{own} on /storage/a", f"{AUDIT} on /storage/a"])):
            here = {"a": {**both["a"], "rights": rights, "cds": set()}, "b": both["b"]}
            found = quenvelt.image_for(here, "two")
            self.assertEqual(found, needs and [*needs, want[2]])
            here["a"]["content"] = {"iso"}
            self.assertEqual(quenvelt.cd_for(here, "two"), (needs, True) if needs else None)

    def test_a_disk_image_for_a_copy(self):
        """A restore that starts the copy cannot give it a new disk as well."""
        store = {"storage": "local", "type": "dir", "content": "import"}
        where = {**DISKS, "content": "images,backup"}
        opens = ["VM.Audit", "VM.Allocate", "VM.Config.Disk"]

        def ways(version, *more):
            fake = Fake({"/vms/100": ["VM.Audit", "VM.Backup"], "/pool/lab": [*opens, *more],
                         "/storage/local": ["Datastore.AllocateTemplate", AUDIT],
                         "/storage/disks": SPACE}, answers={
                "/version": {"version": version}, "/pools": [{"poolid": "lab"}],
                "/cluster/resources": [guest(100)], "/nodes/one/storage": [store, where],
                "/nodes/one/qemu/100/config": {"scsi0": "disks:vm-100-disk-0"}})
            return how(quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"])

        want = ["back it up, restore it as a new guest in the pool lab and open that"]
        for version in ("8.4.1", "9.3.1"):
            self.assertEqual(ways(version), [])
            self.assertEqual(ways(version, "VM.PowerMgmt"), want)

    def test_cd_of_another_node(self):
        audit = "Datastore.Audit on /storage/cds"
        store = {"content": {"iso"}, "rights": {"Datastore.Audit"}, "nodes": {"one"}}
        store["cds"] = {"one"}
        self.assertEqual(quenvelt.cd_for({"cds": store}, "one"), ([audit], False))
        self.assertEqual(quenvelt.cd_for({"cds": store}, None), ([audit], False))
        self.assertIsNone(quenvelt.cd_for({"cds": store}, "two"))
        store["cds"] = {None}  # shared, but only between some of the nodes
        self.assertEqual(quenvelt.cd_for({"cds": store}, "one"), ([audit], False))
        self.assertIsNone(quenvelt.cd_for({"cds": store}, "two"))
        store["cds"] = set()
        self.assertIsNone(quenvelt.cd_for({"cds": store}, None))
        store.update(cds={"one"}, rights=set())
        self.assertIsNone(quenvelt.cd_for({"cds": store}, "one"))
        store["rights"] = {"Datastore.Allocate"}
        want = ["Datastore.Allocate on /storage/a"]
        self.assertEqual(quenvelt.cd_for({"b": store, "a": store}, "one"), (want, False))
        store.update(cds=set(), rights={ADMIN})
        self.assertIsNone(quenvelt.cd_for({"cds": store}, "two"))
        want = [f"{ADMIN} on /storage/cds"] * 2
        self.assertEqual(quenvelt.cd_for({"cds": store}, None), (want, True))
        store["content"] = {"backup"}
        self.assertIsNone(quenvelt.cd_for({"cds": store}, "one"))
        self.assertIsNone(quenvelt.cd_for({}, None))

    def test_boot_menu(self):
        privs = ["VM.Console", "VM.PowerMgmt"]
        found = self.ways(privs, {"ostype": "l26"})
        self.assertEqual(how(found), ["restart it and start a root shell from its boot menu"])
        self.assertNotIn("Linux", found[0]["only"])
        self.assertIn("if it runs Linux", self.ways(privs, {})[0]["only"])
        for mine in (privs, privs[:1]):
            self.assertEqual(self.ways(mine, {"ostype": "win11"}), [])
        self.assertEqual(self.ways(privs[1:], {"ostype": "l26"}), [])
        found = self.ways(privs[:1], {"ostype": "l26"})
        self.assertIn("press Ctrl+Alt+Del", found[0]["how"])
        self.assertEqual(found[0]["needs"], privs[:1])
        self.assertTrue(found[0]["only"].startswith("if Ctrl+Alt+Del restarts it and if neither"))
        self.assertEqual(self.ways(privs, {"ostype": "alpine"}, "lxc"), [])

    def test_networks(self):
        config = {
            "net0": "virtio=AA:BB,bridge=vmbr0",
            "net1": "name=eth1,bridge=office,tag=7",
            "net2": "virtio=AA:BB,bridge=vmbr2,tag=3,trunks=5;6",
            "net3": "virtio=AA:BB",
            "netmask": "bridge=no",
        }
        want = [("vmbr0", None, None), ("office", "7", None), ("vmbr2", "3", "5;6")]
        want.append((None, None, None))
        self.assertEqual(list(quenvelt.networks(config)), want)
        self.assertEqual(list(quenvelt.vlans("1;5;20-22;9-3")), [1, 5, 20, 21, 22, 9])

    NEW = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
    NETS = [
        {"iface": "vmbr0", "type": "bridge"},
        {"iface": "vmbr1", "type": "OVSBridge"},
        {"iface": "office", "type": "vnet", "zone": "campus"},
    ]

    def network(self, net, paths, **more):
        """What a clone of a container on this network needs for it, or None."""
        config = {"cmode": "shell", "net0": f"name=eth0,{net}"}
        more = {"/nodes/one/network": self.NETS, "guest": {"status": "stopped"}, **more}
        found = self.copy(["VM.Clone"], config, new=self.NEW, paths=paths, **more)
        needs = [need for step in found for need in step["needs"] if "SDN.Use" in need]
        needs += [step["only"] for step in found if "only" in step]
        return needs if found else None

    UNSURE = "if office is a bridge of the node and not a network of a zone"

    def test_a_network_that_the_account_may_not_list(self):
        """A right on the bridges of the nodes is no right on a network of another zone."""
        local, campus = "/sdn/zones/localnetwork", "/sdn/zones/campus"
        listed = {"/cluster/sdn/vnets": [{"vnet": "office", "zone": "campus"}]}
        waits = "if no change of the network office waits to be applied"
        for rights in (["SDN.Use"], ["SDN.Use", "SDN.Audit"]):
            for more in ({}, listed)[len(rights) - 1 :]:  # it always lists what it may
                given = {"inherited": {local: rights}, **more}
                for bridge in ("vmbr0", "vmbr1"):
                    found = self.network(f"bridge={bridge}", {local: rights}, **given)
                    self.assertEqual(found, [f"SDN.Use on {local}/{bridge}"])
                found = self.network("bridge=office", {local: rights}, **given)
                self.assertEqual(found, [f"SDN.Use on {local}/office", self.UNSURE])
                given["inherited"] = {campus: rights}
                self.assertIsNone(self.network("bridge=vmbr0", {campus: rights}, **given))
                found = self.network("bridge=office", {campus: rights}, **given)
                want = [f"SDN.Use on {campus}/office", waits][: 3 - len(rights)]
                self.assertEqual(found, want)
        # Somebody could move it to a zone where the account has no rights, which nothing names.
        given = {"inherited": {"/sdn": ["SDN.Use"]}}
        found = self.network("bridge=office", {"/sdn": ["SDN.Use"]}, **given)
        self.assertEqual(found, ["SDN.Use on the network office", waits])
        # A network of a zone is never one of the node, even if it may use those as well.
        everywhere = {path: ["SDN.Use"] for path in ("/sdn", "/sdn/zones/localnetwork")}
        found = self.network("bridge=office", everywhere, inherited=everywhere)
        self.assertEqual(found, ["SDN.Use on the network office", waits])
        found = self.network("bridge=vmbr0", {"/sdn": ["SDN.Use"]}, **given)
        self.assertEqual(found, [f"SDN.Use on {local}/vmbr0"])
        two = {"/sdn/zones/alpha": ["SDN.Audit"], campus: ["SDN.Use"]}
        found = self.network("bridge=office", two, inherited=two)
        self.assertEqual(found, [f"SDN.Use on {campus}/office", waits])
        # With rights in more than one zone, nobody can say which one it is in.
        use, blue = ["SDN.Use"], "/sdn/zones/blue"
        both = f"if the network office is in the zone blue and {waits}"
        for rights, denied, want in (
            ({"/sdn/zones": use, blue: use}, {}, waits),
            ({"/sdn/zones": use, blue: use, f"{campus}/office": use}, {f"{campus}/office/5": []},
             both),
            ({blue: use, f"{campus}/office": ["SDN.Audit"]}, {}, waits),
        ):
            found = self.network("bridge=office,tag=5", {**rights, **denied}, inherited=rights)
            self.assertEqual(found, [f"SDN.Use on {blue}/office/5", want])
        looks = {"inherited": {"/sdn": ["SDN.Audit"]}, **listed}
        self.assertIsNone(self.network("bridge=office", {"/sdn": ["SDN.Audit"]}, **looks))
        broken = {"/nodes/one/network": quenvelt.Refused(500, "broken")}
        found = self.network("bridge=office", {"/sdn": ["SDN.Use"]}, **given, **broken)
        self.assertEqual(found, [f"SDN.Use on {local}/office", self.UNSURE])
        self.assertIn("networks of node one", self.examine({}, {}, **broken)["notes"][0])

    def test_a_restore_away_from_a_network_that_is_not_listed(self):
        local = {"/sdn/zones/localnetwork": ["SDN.Use"]}
        config = {"cmode": "shell", "net0": "name=eth0,bridge=office"}
        given = {"paths": local, "inherited": local}
        found = self.copy(["VM.Backup"], config, new=self.NEW, **given)
        self.assertEqual(found[0]["only"], self.UNSURE)
        for version in ("9.3.1", "8.4.1"):
            new = [*self.NEW, "VM.Config.Network"]
            found = self.copy(["VM.Backup"], config, new=new, version=version, **given)
            self.assertNotIn("only", found[0])
            self.assertIn("VM.Config.Network", found[0]["needs"][-1])
            vmbr0 = "SDN.Use on /sdn/zones/localnetwork/vmbr0"
            self.assertEqual(vmbr0 in found[0]["needs"], version[0] == "8")
        # A clone keeps its network.
        found = self.copy(["VM.Clone"], config, new=new, guest={"status": "stopped"}, **given)
        self.assertEqual(found[0]["only"], self.UNSURE)
        privs = ["VM.Backup", "VM.PowerMgmt", "VM.Console"]
        config = {"net0": "name=eth0,bridge=office", "net1": "name=eth1,bridge=lab"}
        want = "if lab and office are bridges of the node and not a network of a zone"
        self.assertEqual(self.copy(privs, config, **given)[0]["only"], want)

    def test_a_card_without_a_network(self):
        """Only root may use it in older versions."""
        config = {"agent": 1, "net0": "virtio=AA:BB"}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Monitor", AGENT_RIGHT]
        every = {"inherited": {"/sdn/zones": ["SDN.Use"]}, "paths": {"/sdn/zones": ["SDN.Use"]}}
        for version, count in (("9.3.1", 1), ("9.0.12", 1), ("9.0.11", 1), ("8.4.1", 0)):
            for given in ({}, every):
                found = self.copy(["VM.Clone"], config, "qemu", new=new, version=version, **given)
                self.assertEqual(len(found), count, version)
                unsure = ["with qemu-server 9.0.25 or later" in step["only"] for step in found]
                self.assertEqual(unsure, [version == "9.0.11"] * count)
        away = [*new, "VM.Config.Network", "VM.Console", "VM.Config.Options"]
        other = {**config, "net0": "virtio=AA:BB,bridge=vmbr0"}
        box = {"net0": "name=eth0,bridge=vmbr0"}
        machine, container = "qemu-server 9.0.25 or later", "pve-container 6.0.14 or later"
        for version, machines, containers in (
            ("9.3.1", 1, 1), ("9.1.12", 1, 1), ("9.1.11", 1, 0), ("9.0.12", 1, 0), ("9.0.11", 0, 0)
        ):
            given = {"new": away, "version": version}
            found = self.copy(["VM.Backup"], other, "qemu", **given)[0]
            self.assertEqual(machine in found["only"], not machines)
            found = self.copy(["VM.Backup"], box, **given)[0]
            self.assertEqual(container in found.get("only", ""), not containers)
        given = {"new": away, "version": "8.4.1"}
        self.assertEqual(self.copy(["VM.Backup"], box, **given), [])
        # A restore can put it on a network that the account may use.
        given = {"new": [*new, "VM.Config.Network"], "version": "8.4.1"}
        self.assertEqual(self.copy(["VM.Backup"], config, "qemu", **given), [])
        given["paths"] = {"/sdn/zones/localnetwork/vmbr0": ["SDN.Use"]}
        found = self.copy(["VM.Backup"], config, "qemu", **given)
        self.assertIn("VM.Config.Network", found[0]["needs"][-1])

    def test_vlans(self):
        bridge, use = "/sdn/zones/localnetwork/vmbr0", ["SDN.Use"]
        for net, tags, want in (
            ("tag=5", ("5",), "5"),
            ("tag=5", ("6",), None),
            ("tag=5,trunks=7;9", ("5", "7", "9"), "5;7;9"),
            ("tag=5,trunks=7;9", ("5", "7"), None),
            ("tag=5,trunks=7;9", ("7", "9"), None),
            ("trunks=7-9", ("1", "7", "8", "9"), "1;7-9"),
            ("trunks=7-9", ("7", "8", "9"), None),
        ):
            paths = {f"{bridge}/{tag}": use for tag in tags}
            found = self.network(f"bridge=vmbr0,{net}", paths, version="10.0.1")
            self.assertEqual(found, want and [f"SDN.Use on {bridge}/{want}"], net)
        for net, tags, want in (("trunks=7-9", "789", "7-9"), ("tag=5,trunks=7", "57", "5;7")):
            paths = {f"{bridge}/{tag}": use for tag in tags}
            found = self.network(f"bridge=vmbr0,{net}", paths, version="8.4.1")
            self.assertEqual(found, [f"SDN.Use on {bridge}/{want}"])
        paths = {f"{bridge}/7": use}
        self.assertIsNone(self.network("bridge=vmbr0,tag=5,trunks=7", paths, version="8.4.1"))
        paths = {bridge: use}
        self.assertIsNone(self.network("bridge=vmbr0,trunks=2-4094", paths))  # not propagated
        given = {"inherited": {bridge: use}}
        unsure = "if no permission takes the right to one of these VLANs of vmbr0 away"
        # The server does not list a VLAN on which it has no right, so it asks for each of them.
        paths[f"{bridge}/7"] = []
        for trunks, want in (("6-8", None), ("8-10", "1;8-10"), ("2-60", None), ("2-500", None),
                             ("8-60", "1;8-60"), ("8-500", "1;8-500")):
            found = self.network(f"bridge=vmbr0,trunks={trunks}", paths, **given)
            self.assertEqual(found, want and [f"SDN.Use on {bridge}/{want}"], trunks)
        found = self.network("bridge=vmbr0,trunks=2-4094", paths, **given)  # but not for all
        self.assertEqual(found, [f"SDN.Use on {bridge}/1;2-4094", unsure])
        paths[f"{bridge}/7"] = ["SDN.Audit"]  # the server lists this one
        self.assertIsNone(self.network("bridge=vmbr0,trunks=2-4094", paths, **given))

    def test_many_vlans(self):
        """Whoever sees all permissions does not have to ask for every VLAN."""
        net = "/sdn/zones/localnetwork/vmbr0"
        roles = {"Clone": ["VM.Audit", "VM.Clone"], "New": self.NEW, "Disks": SPACE,
                 "Use": ["SDN.Use"], "Sees": ["Sys.Audit"], "Members": ["User.Modify"]}
        acl = [("New", "/vms"), ("Clone", "/vms/100"), ("Disks", "/storage/disks"),
               ("Sees", "/access")]
        config = {"cmode": "shell", "net0": "name=eth0,bridge=vmbr0,tag=1,trunks=2-4094"}

        def only(*more, groups=None, pools=None, own=(("Use", net),)):
            """The conditions of the ways to clone it, and how many VLANs it has asked for."""
            fake = Cluster(
                "bob@pve", [*(entry("bob@pve", role, path) for role, path in (*acl, *own)), *more],
                roles, groups, pools, **{
                    "/version": {"version": "9.3.1"}, "/nodes/one/network": self.NETS,
                    "/nodes/one/storage": [DISKS],
                    "/cluster/resources": [guest(100, "lxc", status="stopped")],
                    "/nodes/one/lxc/100/config": config})
            asked, get = [], fake.get

            def count(url, **params):
                asked.append(params.get("path", ""))
                return get(url, **params)

            fake.get = count
            ways = fake.examine()["guests"][0]["ways"]
            self.asked = sum(path.startswith(net + "/") for path in asked)
            return {step["how"].partition("clone")[0]: step.get("only") for step in ways}

        self.assertEqual(only(), {"": None})
        self.assertLess(self.asked, 5)
        ops = {"ops": {"bob@pve"}}
        self.assertEqual(only(entry("bob@pve", "NoAccess", net + "/25")), {})
        self.assertEqual(only(entry("ops", "NoAccess", net + "/4094"), groups=ops), {})
        self.assertEqual(only(entry("bob@pve", "Sees", net + "/25")), {})
        self.assertEqual(only(entry("eve@pve", "NoAccess", net + "/25")), {"": None})
        self.assertEqual(only(entry("bob@pve", "NoAccess", net + "/4095")), {"": None})
        # A pool that it does not see could have one of them and take this right away.
        dark = entry("bob@pve", "NoAccess", "/pool/dark")
        self.assertEqual(only(dark, pools={"dark": []}), {
            "": "if no permission takes the right to one of these VLANs of vmbr0 away"})
        config["net0"] = config["net0"].replace("4094", "60")
        self.assertEqual(only(dark, pools={"dark": []}), {"": None})  # it asks for all of these
        self.assertEqual(only(dark, pools={"dark": [net + "/25"]}), {})
        config["net0"] = config["net0"].replace("60", "4094")
        # The same after a change. It does not see this bridge now.
        still = "if vmbr0 is a bridge of the node and not a network of a zone"
        joins = entry("bob@pve", "Members", "/access/groups")
        ops, first = {"ops": set()}, 'add bob@pve to the group "ops" and '
        gives = entry("ops", "Use", net)
        self.assertEqual(only(joins, gives, groups=ops, own=()), {first: still})
        self.assertLess(self.asked, 9)
        self.assertEqual(only(joins, gives, entry("ops", "NoAccess", net + "/9"), groups=ops,
                              own=()), {})

    def test_a_network_that_only_a_node_that_is_off_has(self):
        """The guest ran there. A copy on this node does not start without the network."""
        saves, disks = {**BACKUPS, "shared": 1}, {**DISKS, "shared": 1}
        rights = {"/vms": ["VM.Audit", "VM.Backup", "VM.Allocate", "VM.Console", "VM.PowerMgmt"],
                  "/storage/bk": SPACE, "/storage/disks": SPACE,
                  "/sdn/zones/green": ["SDN.Audit", "SDN.Use"]}
        menu = "if neither its boot menu nor its disk has a password"
        web = {"iface": "web", "type": "vnet", "zone": "green"}
        down = quenvelt.NoAnswer("no route")
        for here, only in (([], f"if node one has web and {menu}"), ([web], menu)):
            fake = Fake(rights, rights, answers={
                "/nodes": [{"node": "one"}, {"node": "two", "status": "offline"}],
                "/cluster/sdn/vnets": [{"vnet": "web", "zone": "green"}],
                "/cluster/resources": [guest(100, node="two", status="unknown")],
                "/nodes/one/network": here, "/nodes/one/storage": [saves, disks],
                "/nodes/one/storage/bk/content?backup": [backup(100, 1)],
                SAVED: "ostype: l26\nscsi0: disks:vm-100-disk-0\nnet0: virtio=AA,bridge=web\n",
                **{f"/nodes/two/{name}": down for name in ("network", "storage", "version")}})
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            self.assertEqual({step["only"] for step in found if "on node one" in step["how"]},
                             {only})

    def test_a_network_in_a_zone_that_it_cannot_list(self):
        """The node has it, and so it is not a bridge, unless somebody deletes it."""
        config = {"agent": 1, "net0": "virtio=AA,bridge=web"}
        for path, waits in (("localnetwork/web", True), ("green/web", False)):
            web = {"iface": "web", "type": "vnet", "zone": path.partition("/")[0]}
            found = self.ways(
                ["VM.Clone"], config, paths={
                    "/storage/disks": SPACE, f"/sdn/zones/{path}": ["SDN.Use"],
                    "/sdn/zones": ["SDN.Audit"]},
                new=["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT], stores=[DISKS],
                **{"/nodes/one/network": [web], "/cluster/sdn/vnets": []})
            self.assertEqual(["is about to be deleted" in step["only"] for step in found],
                             [waits], path)

    def test_vlans_with_different_rights(self):
        """It can give itself the right that it does not have on one of them."""
        net, found = "/sdn/zones/localnetwork/vmbr0", []
        for right in ("SDN.Use", ADMIN, "SDN.Audit"):
            ways = self.ways(
                ["VM.Clone"], {"agent": 1, "net0": "virtio=AA,bridge=vmbr0,tag=5,trunks=6"},
                paths={"/storage/disks": SPACE, f"{net}/5": ["SDN.Use"], f"{net}/6": [right],
                       f"{net}/1": ["SDN.Use"]},
                new=["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT], stores=[DISKS])
            found.append([need for step in ways for need in step["needs"] if net in need])
        self.assertEqual(found, [
            [f"SDN.Use on {net}/5;6"], [f"SDN.Use or {ADMIN} on {net}/5;6"], []])

    def test_a_network_from_a_pool(self):
        """A pool can hold a network, one of its VLANs, or the network with all of them."""
        net = "/sdn/zones/green/web"
        roles = {"Clone": ["VM.Audit", "VM.Clone"], "New": self.NEW, "Disks": SPACE,
                 "Use": ["SDN.Use", "SDN.Audit", "Pool.Audit"], "Sees": ["Sys.Audit"],
                 "Members": ["User.Modify"], "Pools": ["Pool.Audit"]}
        acl = [entry("bob@pve", role, path) for role, path in (
            ("New", "/vms"), ("Clone", "/vms/100"), ("Disks", "/storage/disks"),
            ("Sees", "/access"))]
        first = 'add bob@pve to the group "ops" and '

        def only(card, members, *more, who="bob@pve", groups=None):
            """The conditions of the ways to clone it, if a pool with this gives the right."""
            fake = Cluster("bob@pve", [*acl, entry(who, "Use", "/pool/nets"), *more], roles,
                           groups, {"nets": members}, **{
                "/version": {"version": "9.3.1"}, "/nodes/one/storage": [DISKS],
                "/nodes/one/network": [{"iface": "web", "type": "vnet", "zone": "green"}],
                "/cluster/sdn/vnets": [{"vnet": "web", "zone": "green"}],
                "/cluster/sdn/vnets?running": [{"vnet": "web", "zone": "green"}],
                "/cluster/resources": [guest(100, "lxc", status="stopped")],
                "/nodes/one/lxc/100/config": {
                    "cmode": "shell", "net0": f"name=eth0,bridge=web{card}"}})
            ways = fake.examine()["guests"][0]["ways"]
            return {step["how"].partition("clone")[0]: step.get("only") for step in ways}

        # It may use one VLAN, but not look at the network itself.
        yes, no = {"": None}, {}
        waits = {"": "if no change of the network web waits to be applied"}
        for card, members, want in (
            ("", [net], yes), ("", [f"{net}/*"], yes), ("", [f"{net}/5"], no),
            ("", ["/sdn/zones/blue/web"], no),  # it is in the other zone
            (",tag=5", [net], no), (",tag=5", [f"{net}/5"], waits), (",tag=5", [f"{net}/*"], yes),
            (",tag=5", [f"{net}/6"], no), (",tag=5", [f"{net}/50"], no),
            (",tag=5,trunks=6-7", [f"{net}/5", f"{net}/6"], no),
            (",tag=5,trunks=6-7", [f"{net}/5", f"{net}/6", f"{net}/7"], waits),
            (",tag=1,trunks=2-4094", [f"{net}/*"], yes),
            (",tag=1,trunks=2-4094", [net], no),
        ):
            with self.subTest(card=card, members=members):
                self.assertEqual(only(card, members), want)
                # The same if it gets this right only after a change.
                joins = entry("bob@pve", "Members", "/access/groups")
                audit = entry("bob@pve", "Pools", "/pool")
                found = only(card, members, joins, audit, who="ops", groups={"ops": set()})
                # It may not look at the zone blue before that, so the network could be there.
                hidden = members[0].startswith("/sdn/zones/blue")
                self.assertEqual(list(found), [first] if want or hidden else [])
        # A permission of its own that takes the right away beats the pool, and so on.
        away = entry("bob@pve", "NoAccess", f"{net}/9")
        self.assertEqual(only(",tag=9", [f"{net}/*"], away), no)
        self.assertEqual(only(",tag=1,trunks=2-4094", [f"{net}/*"], away), no)
        self.assertEqual(only(",tag=8", [f"{net}/*"], away), yes)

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
        self.assertEqual(self.ways([power], {}, "lxc"), [])
        needs = [step["needs"] for step in self.ways([console, options, power], {}, "lxc")]
        self.assertEqual(needs, [[console, options, power]])

    def test_another_start_command(self):
        options, power = "VM.Config.Options", "VM.PowerMgmt"
        found = self.ways([options, power], {"cmode": "shell"}, "lxc")
        want = "give it another start command, which runs as root, and restart it"
        self.assertEqual(found, [{"how": want, "needs": [options, power]}])
        self.assertEqual(self.ways([options, power], {}, "lxc", version="8.4.1"), [])
        old = self.ways([options, power], {}, "lxc", version="9.1.11")
        self.assertEqual(old[0]["only"], "with pve-container 6.0.15 or later")
        self.assertNotIn("only", self.ways([options, power], {}, "lxc", version="9.1.12")[0])
        found = self.ways([options], {}, "lxc")
        self.assertEqual(how(found), ["give it another start command, which runs as root"])
        self.assertEqual(found[0]["only"], "after its next restart")
        found = self.ways([options], {}, "lxc", guest={"status": "stopped"})
        self.assertEqual(found[0]["only"], "once somebody starts it")
        new = ["VM.Allocate", power, options]
        found = self.copy(["VM.Backup"], {}, new=new)
        self.assertEqual(found[0]["needs"][-1], f"VM.Allocate, {power}, {options} on a new guest")
        self.assertEqual(self.copy(["VM.Backup"], {}, new=new, version="8.4.1"), [])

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
        self.assertNotIn("only", found[0])
        # A new SSH key needs no console, but a network.
        use = {"/sdn/zones/localnetwork/vmbr0/5": ["SDN.Use"]}
        for more in ([], ["VM.Config.Network"]):
            found = self.copy(["VM.Backup"], self.BOX, new=[*new[:2], *more], paths=use)
            self.assertEqual(found[0]["only"], "if you can reach it with SSH")
            self.assertEqual(found[0]["needs"][-1], "VM.Allocate, VM.PowerMgmt on a new guest")
            for config in ({}, {"net0": "name=eth0"}):
                found = self.copy(["VM.Backup"], config, new=[*new[:2], *more], paths=use)
                self.assertEqual(found, [])
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, new=[*new[:2], *more]), [])
        old = {"new": new[:2], "paths": use, "version": "8.4.1"}
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, **old), [])
        self.assertEqual(self.copy(["VM.Clone"], self.BOX, new=new[:2], paths=use), [])
        older = {"new": [*new, "VM.Config.Network"], "version": "9.2.30"}
        self.assertIn("6.1.16", self.copy(["VM.Backup"], self.BOX, **older)[0]["only"])
        # Version 8 wants a network on every restore, so it takes another one.
        old = {"new": [*new, "VM.Config.Network", "VM.Config.Options"], "version": "8.4.1"}
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, **old), [])
        other = {"/sdn/zones/localnetwork/vmbr7": ["SDN.Use"]}
        found = self.copy(["VM.Backup"], self.BOX, paths=other, **old)
        self.assertIn("SDN.Use on /sdn/zones/localnetwork/vmbr7", found[0]["needs"])
        zone = {"/sdn/zones/campus": ["SDN.Use"]}
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, paths=zone, **old), [])
        old["/cluster/sdn/vnets"] = [{"vnet": "office", "zone": "campus"}]
        self.assertEqual(self.copy(["VM.Backup"], self.BOX, paths=zone, **old), [])
        zone["/sdn/zones/campus/office"] = ["SDN.Use"]
        found = self.copy(["VM.Backup"], self.BOX, paths=zone, **old)
        self.assertIn("SDN.Use on /sdn/zones/campus/office", found[0]["needs"])
        # A right on the whole zone covers the bridge, which has no entry of its own.
        zone = {"/sdn/zones/localnetwork": ["SDN.Use"]}
        old["/nodes/one/network"] = [{"iface": "vmbr8", "type": "bridge"}]
        found = self.copy(["VM.Backup"], {"net0": "name=eth0,bridge=office"}, paths=zone,
                          inherited=zone, **old)
        self.assertIn("SDN.Use on /sdn/zones/localnetwork/vmbr8", found[0]["needs"])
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

    def test_containers_with_more_rights_or_folders(self):
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        for config in ({}, {"unprivileged": 0}):  # the copy can be an unprivileged one
            self.assertEqual(len(self.copy(["VM.Backup"], config, new=new)), 1)
        volume = {"unprivileged": 1, "mp0": "disks:vm-100-disk-1,mp=/data", "hookscript": "/x"}
        self.assertEqual(len(self.copy(["VM.Backup"], volume, new=new)), 1)
        folder = {"unprivileged": 1, "mp0": "/srv/data,mp=/data"}
        self.assertEqual(self.copy(["VM.Backup"], folder, new=new), [])
        found = self.copy(["VM.Backup"], folder, new=[*new, "VM.Config.Disk"])
        self.assertIn("VM.Config.Disk", found[0]["needs"][-1])

    def test_what_a_backup_leaves_out(self):
        for config, want in (
            ({"mp0": "disks:x,mp=/a", "mp1": "disks:y,backup=1", "rootfs": "disks:z"}, ["mp0"]),
            ({"mp0": "/srv,mp=/srv", "mp2": "disks:x,backup=0,mp=/b"}, ["mp0", "mp2"]),
            ({"scsi0": "disks:x,size=1G", "scsi1": "disks:y,backup=0"}, ["scsi1"]),
            ({"ide2": "cds:iso/x.iso,media=cdrom,backup=0", "unused0": "disks:x"}, []),
            ({"virtio10": "backup=no,file=disks:x", "sata0": "disks:x,backup=1"}, ["virtio10"]),
        ):
            self.assertEqual(list(quenvelt.left_out(config)), want)
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        config = {"mp0": "disks:x,mp=/a", "unprivileged": 1}
        want = "back it up, restore it without mp0 as a new guest and open that"
        self.assertEqual(how(self.copy(["VM.Backup"], config, new=new)), [want])
        both = ["VM.Backup", "VM.Clone"]  # a clone has everything, but only of a stopped one
        self.assertEqual(how(self.copy(both, config, new=new)), [want])
        found = self.copy(both, config, new=new, guest={"status": "stopped"})
        self.assertEqual(how(found), ["clone it as a new guest and open that"])
        found = self.copy(both, {"unprivileged": 1}, new=new, guest={"status": "stopped"})
        self.assertEqual(how(found), ["back it up, restore it as a new guest and open that"])

    def test_options_for_a_restore(self):
        """Newer versions refuse some restores without them, and say so."""
        new, own = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"], "unprivileged=1"
        start, end = "back it up, restore it", " as a new guest and open that"
        for config, version, want in (
            ({}, "9.3.1", f" with {own}"),
            ({"unprivileged": 0}, "9.3.1", f" with {own}"),
            ({"unprivileged": 1}, "9.3.1", ""),
            ({}, "8.4.1", ""),
            ({}, "9.0.3", f" with {own}"),  # nobody knows how old the package is, but all take it
            ({"unprivileged": 1}, "9.0.3", ""),
            ({"mp0": "disks:x,mp=/a"}, "9.3.1", f" without mp0 and with {own}"),
        ):
            config = {"cmode": "shell", **config}
            found = self.copy(["VM.Backup"], config, new=new, version=version)
            self.assertEqual(how(found), [start + want + end], (config, version))
        found = self.copy(["VM.Clone"], {"cmode": "shell"}, new=new, guest={"status": "stopped"})
        self.assertEqual(how(found), ["clone it" + end])
        self.assertNotIn("with", how(self.copy(["VM.Backup"], {}, "qemu", new=new))[0])
        # Over another guest, it has to say that this is meant.
        other = "allow-identity-mismatch=1"
        mine = ["VM.Audit", "VM.Backup", "VM.PowerMgmt", "VM.Console"]
        paths = {**self.PATHS, "/vms/101": mine}
        for kind, version, want in (
            ("qemu", "9.3.1", f" with {other}"),
            ("lxc", "9.3.1", f" with {own} and {other}"),
            ("qemu", "9.2.32", f" with {other}, if the server asks for it,"),  # not known as well
            ("lxc", "9.0.3", f" with {own} and {other}, if the server asks for it,"),
            ("qemu", "8.4.1", ""),
        ):
            config = {"cmode": "shell"} if kind == "lxc" else {"ostype": "l26"}
            listed = {"/cluster/resources": [guest(100, kind), guest(101, kind, status="stopped")],
                      f"/nodes/one/{kind}/101/config": config}
            found = self.ways(["VM.Backup"], config, kind, paths=paths, version=version,
                              stores=[BACKUPS, DISKS], **listed)
            over = " over guest 101, which is then lost, and open that"
            self.assertEqual(how(found), [start + want + over], (kind, version))
        for package, want in (("9.2.20", ""), ("9.2.21", f" with {other}")):  # now it is known
            listed["/nodes/one/apt/versions"] = [
                {"Package": "qemu-server", "OldVersion": package}]
            listed["/cluster/resources"] = [guest(100), guest(101, status="stopped")]
            listed["/nodes/one/qemu/101/config"] = {"ostype": "l26"}
            sees = {**paths, "/nodes/one": ["Sys.Audit"]}
            found = self.ways(["VM.Backup"], {"ostype": "l26"}, paths=sees, version="9.2.32",
                              stores=[BACKUPS, DISKS], **listed)
            self.assertEqual(how(found), [start + want + over], package)

    def test_what_a_restore_over_itself_deletes(self):
        privs = ["VM.Backup", "VM.PowerMgmt", "VM.Console"]
        start = "back it up and restore it over itself with a new root password"
        for config, end in (
            ({"mp0": "disks:x,mp=/a,backup=1"}, ""),
            ({"mp0": "disks:x,mp=/a"}, ", which deletes mp0"),
            ({"parent": "before"}, ", which deletes its snapshots"),
            ({"parent": "x", "mp3": "disks:x"}, ", which deletes mp3 and its snapshots"),
        ):
            self.assertEqual(how(self.copy(privs, config)), [start + end])

    def test_a_restore_over_itself_without_its_network(self):
        privs = ["VM.Backup", "VM.PowerMgmt", "VM.Console", "VM.Config.Network"]
        found = self.copy(privs, self.BOX)
        self.assertTrue(found[0]["how"].endswith(", which deletes its network"))
        self.assertIn("VM.Config.Network", found[0]["needs"])
        self.assertEqual(self.copy(privs[:3], self.BOX), [])
        use = {"/sdn/zones/localnetwork": ["SDN.Use"]}  # then it stays as it is
        found = self.copy(privs, {"net0": "name=eth0,bridge=vmbr0"}, paths=use, inherited=use)
        self.assertNotIn("deletes", found[0]["how"])
        self.assertNotIn("VM.Config.Network", found[0]["needs"])

    def test_containers_that_ignore_a_new_password(self):
        privs = ["VM.Backup", "VM.PowerMgmt", "VM.Console"]
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        for config, count in (
            ({"ostype": "debian"}, 1),
            ({"entrypoint": "/sbin/init"}, 1),
            ({"ostype": "unmanaged"}, 0),
            ({"entrypoint": "nginx -g off", "cmode": "console"}, 0),
        ):
            self.assertEqual(len(self.copy(privs, config)), count)
            self.assertEqual(len(self.copy(privs[:1], config, new=new)), count)
            found = self.copy(privs[:1], config, new=[*new, "VM.Config.Options"])
            self.assertEqual(len(found), 1)

    def test_version_8_starts_what_it_restores(self):
        new = ["VM.Allocate", "VM.Console", "VM.Config.Options"]
        found = self.copy(["VM.Backup"], {}, new=new, version="8.4.1")
        self.assertNotIn("VM.PowerMgmt", str(found[0]["needs"]))
        self.assertEqual(self.copy(["VM.Backup"], {}, new=new), [])
        given = {"new": new, "guest": {"status": "stopped"}}
        self.assertEqual(self.copy(["VM.Clone"], {}, version="8.4.1", **given), [])
        # A restore takes no new drive, and to add one later takes a restart.
        cds = {"/storage/cds": ["Datastore.AllocateTemplate", "Datastore.Audit"]}
        for config, more in (
            ({"ostype": "win11"}, ["VM.Config.CDROM", "VM.Config.Disk"]),
            ({"ostype": "l26"}, ["VM.Config.CDROM", "VM.Config.Cloudinit"]),
        ):
            for power, count in (([], 0), (["VM.PowerMgmt"], 1)):
                found = self.copy(["VM.Backup"], config, "qemu", version="8.4.1", paths=cds,
                                  stores=(BACKUPS, DISKS, ISOS),
                                  new=["VM.Allocate", *more, *power])
                self.assertEqual(len(found), count, config)
                for step in found:
                    self.assertIn("VM.PowerMgmt", step["needs"][-1])
        drive = {"ostype": "l26", "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        found = self.copy(["VM.Backup"], drive, "qemu", new=["VM.Allocate", "VM.Config.Cloudinit"],
                          version="8.4.1")
        self.assertEqual(found[0]["needs"][-1], "VM.Allocate, VM.Config.Cloudinit on a new guest")
        self.assertEqual(found[0]["only"], CLOUD)

    def test_restore_a_container_over_itself(self):
        privs = ["VM.Backup", "VM.PowerMgmt", "VM.Console"]
        box = {"unprivileged": 1}
        for config in (box, {}):
            found = self.copy(privs, config)
            self.assertIn("over itself", found[0]["how"])
            self.assertNotIn("only", found[0])
        self.assertIn("6.1.16", self.copy(privs, box, version="9.2.30")[0]["only"])
        self.assertNotIn("only", self.copy(privs, box, version="9.2.31")[0])
        self.assertEqual(self.copy(privs, box, version="8.4.1"), [])
        self.assertEqual(self.copy(privs, self.BOX), [])
        self.assertEqual(self.copy(privs, {**box, "protection": 1}), [])
        folder = {**box, "mp0": "/srv,mp=/srv"}
        self.assertEqual(self.copy(privs, folder), [])
        self.assertEqual(len(self.copy([*privs, "VM.Config.Disk"], folder)), 1)
        online = {**box, "net0": "name=eth0,bridge=vmbr0"}
        use = {"/sdn/zones/localnetwork/vmbr0": ["SDN.Use"]}
        found = self.copy(privs[:2], online, paths=use)
        self.assertIn("over itself with a new SSH key for root", found[0]["how"])
        self.assertEqual(found[0]["only"], "if you can reach it with SSH")
        self.assertNotIn("VM.Console", found[0]["needs"])
        self.assertEqual(self.copy(privs[:1], box), [])
        self.assertEqual(self.copy(privs[1:], box), [])
        # Without a network, SSH does not help.
        for offline in (box, {**box, "net0": "name=eth0"}):
            self.assertEqual(self.copy(privs[:2], offline), [])
            self.assertEqual(len(self.copy(privs, offline)), 1)
        far = {"new": ["VM.Config.Network"], **{"/nodes/one/network": []}}
        paths = {"/vms/100": [*privs, "VM.Config.Network"], "/storage": SPACE}
        away = {**box, "net0": "name=eth0,bridge=vmbr0"}
        for count, mine in ((1, paths["/vms/100"]), (0, [*privs[:2], "VM.Config.Network"])):
            self.assertEqual(len(self.copy(mine, away, **far)), count)

    def test_a_container_over_itself_from_a_backup_that_exists(self):
        """The server asks for no right on the backup if it goes back to the same number."""
        privs = ["VM.Backup", "VM.PowerMgmt", "VM.Console"]
        want = ("restore its backup over itself with a new root password, "
                "which deletes everything newer than the backup")
        for mine in (privs, ["VM.Allocate", *privs[1:]]):
            found = self.copy(mine, {}, stores=[DISKS], paths={"/storage/disks": SPACE})
            self.assertEqual(how(found), [want])
            self.assertEqual(found[0]["only"], "if it knows the name of a backup")
            self.assertEqual(found[0]["needs"],
                             [*mine, "Datastore.AllocateSpace on /storage/disks"])
        # Only VM.Backup allows it to make a backup.
        found = self.copy(["VM.Allocate", *privs[1:]], {})
        self.assertEqual(how(found), [want])
        self.assertEqual(found[0]["only"], "if it knows the name of a backup")
        listed = {"/nodes/one/storage/bk/content?backup": [backup(100, 1, subtype="lxc")]}
        paths = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
        mine, same = ["VM.Allocate", *privs[1:]], quenvelt.SAME
        for text, only in (("ostype: debian\n", None), (quenvelt.Refused(403, "no"), same)):
            found = self.copy(mine, {}, paths=paths, **listed, **{SAVED: text})
            self.assertEqual((how(found), found[0].get("only")), ([want], only))
            self.assertIn("Datastore.Allocate on /storage/bk", found[0]["needs"])
        # The number can have had another guest before, which the server asks to confirm.
        for old, new, words in (("1a", "1a", ""), (None, "1a", ""), ("1a", None, ""),
                                ("1a", "2b", " and allow-identity-mismatch=1")):
            its, saved = ({"meta": f"creation-qemu=9,uid={x}"} if x else {} for x in (new, old))
            text = "ostype: debian\n" + "".join(f"{key}: {saved[key]}\n" for key in saved)
            found = self.copy(mine, its, paths=paths, **listed, **{SAVED: text})
            self.assertEqual(how(found), [want.replace("word,", f"word{words},")], (old, new))
        # The settings in the backup count, not those of today.
        folder = {"mp0": "/srv,mp=/srv"}
        other = "if it knows the name of another backup"
        for text, only in (("ostype: unmanaged\n", other), ("mp0: /srv,mp=/srv\n", other),
                           ("\n", None)):
            for config in ({}, {"ostype": "unmanaged"}, folder):
                found = self.copy(mine, config, paths=paths, **listed, **{SAVED: text})
                if only and config:  # nothing says that another one is better
                    self.assertEqual(found, [])
                else:
                    self.assertEqual([step.get("only") for step in found], [only])
        self.assertIn("mp0", found[0]["how"])  # but it loses what is there today
        # No storage for the disk, a clone that is no backup, and a backup on another node only
        self.assertEqual(self.copy(mine, {}, stores=[BACKUPS]), [])
        found = self.copy([*mine, "VM.Clone"], {})
        self.assertEqual(found[0]["only"], "if it knows the name of a backup")
        away = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/storage": [BACKUPS],
                "/nodes/two/storage/bk/content?backup": [backup(100, 1, subtype="lxc")]}
        found = self.copy(mine, {}, paths=paths, **away)
        self.assertEqual(found[0]["only"], "if it knows the name of a backup")
        locked = {"protection": 1}
        self.assertEqual(self.copy(mine, locked, paths=paths, **listed, **{SAVED: "\n"}), [])
        both = {"parent": "before", "mp0": "disks:100/x,mp=/data"}
        found = self.copy(privs, both, stores=[DISKS], paths={"/storage/disks": SPACE})
        self.assertTrue(found[0]["how"].endswith("the backup and mp0 and its snapshots"))
        lost = quenvelt.Refused(500, "no such file")
        found = self.copy([*privs, "VM.Config.Network"], lost)
        self.assertEqual([step["only"] for step in found], [quenvelt.UNREAD])

    def test_the_backup_server_has_permissions_of_its_own(self):
        """That the node may list a backup there does not mean that it may read or make one."""
        drive = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        keeps, reads = quenvelt.SERVER_KEEPS, quenvelt.SERVER_READS
        vault = {**BACKUPS, "type": "pbs", "shared": 1}
        item = backup(100, 1, volid="bk:backup/vm/100/2026-12-01T00:00:00Z", subtype="qemu")
        bk, text = "/nodes/one/storage/bk/content?backup", f"ostype: l26\nide2: {drive['ide2']}\n"
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit"]
        lost = quenvelt.Refused(500, "permission check failed")
        make, old = ("back it up, restore it as a new guest and open that",
                     "restore its backup as a new guest and open that")
        job = "back it up with a scheduled job, restore it as a new guest and open that"
        for mine, right, items, saved, want, only in (
            (["VM.Backup"], SPACE, [], lost, make, f"{keeps} and {CLOUD}"),
            ([], WHOLE_STORAGE, [item], lost, old, f"{reads} and {quenvelt.SAME} and {CLOUD}"),
            ([], WHOLE_STORAGE, [item], text, old, CLOUD),  # this one it has read
            (["VM.Backup"], SPACE, [item], text, old, CLOUD),
        ):
            for store in (vault, BACKUPS):
                listed = items if store is vault else [backup(100, 1) for _ in items]
                found = self.copy(mine, drive, "qemu", paths={"/storage/bk": right}, new=new,
                                  stores=[store, DISKS], **{bk: listed, SAVED: saved})
                if store is BACKUPS:
                    self.assertNotIn("backup server", str(found))
                    self.assertEqual(len(found), 1)
                    continue
                self.assertEqual((how(found), found[0].get("only")), ([want], only))
        # The node that makes the backup asks for no right on the guest.
        whole = {"/storage/bk": WHOLE_STORAGE, "/": ["Sys.Modify"]}
        found = self.copy([], drive, "qemu", paths=whole, new=new, stores=[vault, DISKS])
        self.assertEqual((how(found), found[0]["only"]), ([job], f"{keeps} and {CLOUD}"))
        # A storage of the node needs no such condition, whatever its name is.
        for name in ("a", "z"):
            paths = {f"/storage/{each}": SPACE for each in (name, "bk", "disks")}
            stores = [vault, {**BACKUPS, "storage": name}, DISKS]
            found = self.copy(["VM.Backup"], drive, "qemu", paths=paths, new=new, stores=stores)
            self.assertEqual((how(found), found[0]["only"]), ([make], CLOUD))
            self.assertIn(f"on /storage/{name}", str(found[0]["needs"]))
            privs = ["VM.Backup", "VM.PowerMgmt", "VM.Console"]
            found = self.copy(privs, {}, paths=paths, stores=stores)
            self.assertEqual(found[0].get("only"), None)
            self.assertIn(f"on /storage/{name}", str(found[0]["needs"]))
        paths = {"/storage/bk": SPACE, "/storage/disks": SPACE}
        found = self.copy(privs, {}, paths=paths, stores=[vault, DISKS])
        self.assertIn("back it up and restore it over itself", found[0]["how"])
        self.assertEqual(found[0]["only"], keeps)
        # It knows the name of a backup, but not if the node can read it.
        found = self.copy(["VM.Allocate", *privs[1:]], {}, paths=paths, stores=[vault, DISKS])
        self.assertEqual(found[0]["only"], f"{quenvelt.KNOWS_BACKUP} and {reads}")

    def test_an_older_backup_has_settings_of_its_own(self):
        """Somebody may have changed the guest since then."""
        drive = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        plain = "ostype: l26\n"
        with_drive = f"{plain}ide2: {drive['ide2']}\n"
        item, bk = backup(100, 9), "/nodes/one/storage/bk/content?backup"
        given = {"paths": {"/storage/bk": WHOLE_STORAGE},
                 "new": ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit"]}
        want = ["restore its backup as a new guest and open that"]
        for text, count in ((plain, 0), (with_drive, 1)):
            for config in ({}, drive):
                found = self.copy([], config, "qemu", **given, **{bk: [item], SAVED: text})
                self.assertEqual(how(found), want[:count])
                self.assertEqual([step["only"] for step in found], [CLOUD] * count)
        # If it cannot read the backup, it goes by the settings of today, and says so.
        for error in (quenvelt.Refused(403, "no"), quenvelt.Refused(596, "timed out")):
            answers = {bk: [item], SAVED: error}
            self.assertEqual(self.copy([], {}, "qemu", **given, **answers), [])
            found = self.copy([], drive, "qemu", **given, **answers)
            self.assertEqual((how(found), found[0]["only"]), (want, f"{quenvelt.SAME} and {CLOUD}"))
        # A new backup has the settings of today, so it comes first.
        answers = {bk: [item], SAVED: plain}
        both = {**given, "paths": {"/storage/bk": [*SPACE, *WHOLE_STORAGE]}}
        found = self.copy(["VM.Backup"], drive, "qemu", **both, **answers)
        self.assertEqual(how(found), ["back it up, restore it as a new guest and open that"])
        found = self.copy(["VM.Backup"], {}, "qemu", **both, **{**answers, SAVED: with_drive})
        self.assertEqual(how(found), want)
        # It was no template then, or it was one.
        clones = {**given, "new": [*given["new"], "VM.Clone"]}
        for text, then, now in ((with_drive, "", {"template": 1}),
                                (with_drive + "template: 1\n", " with template=0", {})):
            found = self.copy([], {}, "qemu", guest=now, **clones, **{bk: [item], SAVED: text})
            self.assertEqual(how(found), [f"restore its backup{then} as a new guest and open that"])
        # The devices and the disks that are not in it
        usb = {**drive, "usb0": "host=1234:5678"}
        found = self.copy([], usb, "qemu", **given, **{bk: [item], SAVED: with_drive})
        self.assertEqual(how(found), want)
        text = "scsi0: disks:vm-100-disk-0\nscsi1: disks:vm-100-disk-1,backup=0\n"
        text = f"{with_drive}{text}hostpci0: 0000:01:00.0\n"
        self.assertEqual(self.copy([], drive, "qemu", **given, **{bk: [item], SAVED: text}), [])
        text = text.partition("hostpci0")[0]
        found = self.copy([], drive, "qemu", **given, **{bk: [item], SAVED: text})
        self.assertEqual(how(found), [want[0].replace("backup", "backup without scsi1")])
        # Without the disk with the system, there is nothing to start.
        for more in ("boot: order=ide2;scsi1\n", "bootdisk: scsi1\n"):
            answers = {bk: [item], SAVED: text + more}
            self.assertEqual(self.copy([], drive, "qemu", **given, **answers), [])
        only = {**drive, "scsi0": "disks:vm-100-disk-0,backup=0"}
        self.assertEqual(self.copy(["VM.Backup"], only, "qemu", **{**both, bk: []}), [])

    def test_backups_on_two_storages(self):
        """Each of them has settings of its own. Here only the one in the second helps."""
        stores = [BACKUPS, {**BACKUPS, "storage": "old"}, DISKS]
        item = {**backup(100, 1), "volid": "old:backup/vzdump-qemu-100-x.vma"}
        first = backup(100, 9)["volid"]
        texts = {first: "ostype: l26\n", item["volid"]: "ide2: x:vm-1-cloudinit,media=cdrom\n"}
        fake = Fake(
            {"/vms/100": ["VM.Audit"], "/storage/bk": WHOLE_STORAGE,
             "/storage/old": WHOLE_STORAGE, "/storage/disks": SPACE},
            {"/vms": ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit"]},
            answers={
                "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {},
                "/nodes/one/storage": stores,
                "/nodes/one/storage/bk/content?backup": [backup(100, 9)],
                "/nodes/one/storage/old/content?backup": [item],
            },
        )
        ask = fake.get
        fake.get = lambda url, **more: texts[more["volume"]] if url == SAVED else ask(url, **more)
        found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
        self.assertEqual(how(found), ["restore its backup as a new guest and open that"])
        self.assertEqual(found[0]["needs"][0], "Datastore.Allocate on /storage/old")

    def test_a_guest_that_it_cannot_look_at(self):
        """It then goes by the backup, which says that this one is protected."""
        rights = {"/vms/100": ["VM.Backup", "VM.PowerMgmt"], "/storage/bk": SPACE,
                  "/storage/disks": SPACE, "/pool/mine": ["Pool.Audit", "VM.Console"]}
        for text, count in (("ostype: l26\n", 1), ("ostype: l26\nprotection: 1\n", 0)):
            answers = {"/nodes/one/storage": [BACKUPS, DISKS], "/pools": [{"poolid": "mine"}],
                       "/nodes/one/storage/bk/content?backup": [backup(100, 1)], SAVED: text}
            found = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")["guests"][0]
            self.assertEqual((found["visible"], len(found["ways"])), (False, count))

    def test_a_backup_of_another_guest_with_the_same_number(self):
        """The number belonged to a container before."""
        item = {**backup(100, 9), "subtype": "lxc", "volid": "bk:backup/vzdump-lxc-100-x.tar"}
        given = {"paths": {"/storage/bk": WHOLE_STORAGE}, SAVED: "ostype: l26\n",
                 "new": ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]}
        listed = "/nodes/one/storage/bk/content?backup"
        self.assertEqual(self.copy([], {}, "qemu", **given, **{listed: [item]}), [])
        self.assertEqual(len(self.copy([], {}, "qemu", **given, **{listed: [backup(100, 9)]})), 1)
        self.assertEqual(len(self.copy([], {}, "lxc", **given, **{listed: [item]})), 1)

    def test_it_only_reads_a_backup_that_it_can_use(self):
        """This takes a while on a slow storage. It is enough to do it once."""
        listed = "/nodes/one/storage/bk/content?backup"
        opens = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        for new, disks, count in (([], SPACE, 0), (opens, [], 0), (["VM.Allocate"], SPACE, 0),
                                  (opens, SPACE, 1), ([ADMIN], SPACE, 1)):
            rights = {"/vms": new, "/vms/100": ["VM.Audit"], "/storage/bk": WHOLE_STORAGE,
                      "/storage/disks": disks, "/pool/a": ["VM.Allocate"] if count else []}
            fake = Fake(rights, {"/vms": new}, answers={
                "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {},
                "/nodes/one/storage": [BACKUPS, DISKS], listed: [backup(100, 1), backup(100, 2)],
                SAVED: quenvelt.Refused(500, "broken file"),
            })
            quenvelt.examine(fake, "bob@pve")
            asked = [more["volume"] for url, more in fake.asked if url == SAVED]
            both = [backup(100, day)["volid"] for day in (2, 1)]  # an older one may be fine
            self.assertEqual(asked, both * count)
        # One file is broken, but the storage works. If the storage is slow, once is enough.
        for status, count in ((500, 2), (596, 1)):
            fake.answers.update({
                "/cluster/resources": [guest(100), guest(101)], "/nodes/one/qemu/101/config": {},
                listed: [backup(100, 1), backup(101, 1)], SAVED: quenvelt.Refused(status, "x"),
            })
            fake.asked.clear()
            quenvelt.examine(fake, "bob@pve")
            self.assertEqual(len([url for url, _ in fake.asked if url == SAVED]), count)

    def test_a_backup_restarts_a_guest(self):
        """In the mode "stop", with the changes that wait for a restart. Nobody else is needed."""
        end = " and restart it with a backup"
        needs = ["VM.Backup", "Datastore.AllocateSpace on /storage/bk"]
        boxes = [["VM.Console", "VM.Config.Options"], ["VM.Config.Options"]]
        drive = {"ide2": "disks:vm-100-cloudinit,media=cdrom", "ostype": "win11"}
        for kind, mine, config, start, stop in (
            ("lxc", boxes[0], {}, "switch its console to a root shell", end),
            ("lxc", boxes[1], {}, "give it another start command, which runs as root,", end),
            ("qemu", ["VM.Config.Cloudinit"], drive, "set a new password or SSH key", end),
            ("qemu", [AGENT_RIGHT, "VM.Config.Options"], {"agent": 0, "ostype": "win11"},
             f"switch on the guest agent, {end[5:]} and run", "the guest agent"),
        ):
            for given in ({}, {"guest": {"hastate": "started"}}, {"guest": {"status": "stopped"}},
                          {"stores": [DISKS]}, {"paths": {"/storage/bk": [AUDIT]}}):
                found = self.copy([*mine, "VM.Backup"], config, kind, **given)[0]
                self.assertEqual("with a backup" in found["how"], not given)
                self.assertEqual(set(needs) <= set(found["needs"]), not given)
                waits = "restart" in found.get("only", "") or "starts it" in found.get("only", "")
                self.assertEqual(waits, bool(given))
                if not given:
                    self.assertTrue(found["how"].startswith(start) and found["how"].endswith(stop))
                    self.assertEqual(found["needs"], [*mine, *needs])
            self.assertNotIn("backup", self.copy(mine, config, kind)[0]["how"])
            found = self.copy([*mine, "VM.Backup", "VM.PowerMgmt"], config, kind)[0]
            self.assertEqual(found["needs"], [*mine, "VM.PowerMgmt"])

    def test_a_backup_restarts_a_guest_from_a_cd(self):
        """It cannot press a key in the boot menu then, so the CD has to work alone."""
        stores, own = [BACKUPS, ISOS], {"/storage/cds": ["Datastore.AllocateTemplate", AUDIT]}
        mine = ["VM.Config.CDROM", "VM.Config.Disk", "VM.Console", "VM.Backup"]
        found = self.copy(mine, {"ostype": "win11"}, "qemu", stores=stores, paths=own)
        want = "upload a CD image that opens the disk by itself and start it from that"
        self.assertEqual(how(found), [f"{want} with a backup, which restarts it"])
        self.assertEqual(found[0]["needs"][:2], ["VM.Config.CDROM", "VM.Backup"])
        self.assertEqual(found[0]["only"], "if its disk is not encrypted")
        given = {"stores": stores, "paths": own}
        found = self.copy([*mine, "VM.PowerMgmt"], {"ostype": "win11"}, "qemu", **given)
        self.assertEqual(how(found), ["start it from another CD and open its disk"])
        some = [*mine[:2], "VM.PowerMgmt", "VM.Backup"]
        found = self.copy(some, {"ostype": "win11"}, "qemu", **given)
        self.assertEqual(how(found), [want])
        # For the boot menu itself, it has to be there when the guest starts.
        found = self.copy(["VM.Console", "VM.Backup"], {"ostype": "l26"}, "qemu")
        self.assertTrue(found[0]["how"].startswith("press Ctrl+Alt+Del on its console"))

    def test_clone(self):
        disk = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit"]
        found = self.copy(["VM.Clone"], disk, "qemu", new=new)
        self.assertEqual(how(found), ["clone it as a new guest and open that"])
        self.assertEqual(found[0]["needs"][0], "VM.Clone")
        self.assertEqual(self.copy(["VM.Clone"], disk, "qemu", new=new[:2]), [])
        disk_of_node = {**disk, "sata0": "/dev/sdb"}
        self.assertEqual(self.copy(["VM.Clone"], disk_of_node, "qemu", new=new), [])
        net = {**disk, "net0": "virtio=AA:BB,bridge=vmbr0"}
        self.assertEqual(self.copy(["VM.Clone"], net, "qemu", new=new), [])
        given = {"new": new, "guest": {"template": 1}}
        want = ["clone it as a new guest and open that"]
        self.assertEqual(how(self.copy(["VM.Clone"], disk, "qemu", **given)), want)
        # It is the easier way, also if a backup would do.
        self.assertEqual(how(self.copy(["VM.Backup", "VM.Clone"], disk, "qemu", **given)), want)
        given["new"] = [*new, "VM.Clone", "VM.Config.Options"]
        found = self.copy(["VM.Backup", "VM.Clone"], {"ostype": "debian"}, "lxc", **given)
        self.assertEqual(how(found), want)

    def test_a_copy_of_a_template_from_a_backup(self):
        disk = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        given = {"new": ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit"]}
        given["guest"] = {"template": 1}
        found = self.copy(["VM.Backup"], disk, "qemu", **given)
        self.assertEqual(
            how(found), ["back it up, restore it with template=0 as a new guest and open that"]
        )
        self.assertEqual(found[0]["only"], f"with qemu-server 9.2.25 or later and {CLOUD}")
        self.assertEqual(self.copy(["VM.Backup"], disk, "qemu", version="8.4.1", **given), [])
        given["new"].append("VM.Config.Options")
        self.assertEqual(self.copy(["VM.Backup"], disk, "qemu", **given)[0]["only"], CLOUD)
        every = {**given, "new": [ADMIN]}
        found = self.copy(["VM.Backup"], disk, "qemu", **every)
        self.assertNotIn("9.2.25", found[0]["only"])
        found = self.copy(["VM.Backup"], disk, "qemu", version="8.4.1", **given)
        self.assertIn("VM.Config.Options", found[0]["needs"][-1])
        # The backup of a container always becomes a template again.
        given["new"] = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        self.assertEqual(self.copy(["VM.Backup"], {}, **given), [])
        given["new"].append("VM.Clone")
        found = self.copy(["VM.Backup"], {}, **given)
        want = ["back it up, restore it as a new guest and open a clone of that"]
        self.assertEqual(how(found), want)
        self.assertIn("VM.Allocate, VM.Clone, VM.PowerMgmt", found[0]["needs"][-1])
        given["new"] = [ADMIN]
        self.assertEqual(how(self.copy(["VM.Backup"], {}, **given)), want)
        # The restore cannot start the clone that is opened, also on version 8.
        given["new"] = ["VM.Allocate", "VM.Console", "VM.Config.Options", "VM.Clone"]
        self.assertEqual(self.copy(["VM.Backup"], {}, version="8.4.1", **given), [])
        given["new"].append("VM.PowerMgmt")
        found = self.copy(["VM.Backup"], {}, version="8.4.1", **given)
        self.assertEqual(how(found), want)
        self.assertIn("VM.PowerMgmt", found[0]["needs"][-1])

    def test_a_clone_of_a_restored_template_takes_a_second_number(self):
        """The restored one stays, so an account with rights on one free number cannot do it."""
        whole = ["VM.Allocate", "VM.Clone", "VM.PowerMgmt", "VM.Console"]
        opens = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        item = {**backup(100, 1796083200), "subtype": "lxc"}

        def ways(rights, new=(), used=()):
            answers = {f"/cluster/nextid?{number}": quenvelt.Refused(400, "it exists")
                       if number in used else str(number) for number in (300, 301)}
            rights = {f"/vms/{number}": rights[number] for number in rights}
            rights |= {"/storage/bk": [AUDIT, "Datastore.Allocate"], "/storage/disks": SPACE}
            config = {"ostype": "debian", "template": 1}
            return self.examine(
                rights, config, "lxc", list(new), [BACKUPS, DISKS], guest={"template": 1}, **{
                    "/nodes/one/storage/bk/content?backup": [item],
                    SAVED: "ostype: debian\ntemplate: 1\n", **answers})["guests"][0]

        self.assertEqual(ways({300: whole})["ways"], [])
        self.assertEqual(ways({300: whole})["unknown"], [])
        self.assertEqual(ways({300: whole, 301: whole}, used=[301])["ways"], [])
        found = ways({300: whole, 301: whole})["ways"][0]
        self.assertTrue(found["how"].endswith(
            "as the new guest 300 and open a clone of that as the new guest 301"))
        self.assertEqual(found["needs"][-2:], [
            "VM.Allocate, VM.Clone on the new guest 300",
            f"{', '.join(opens)} on the new guest 301"])
        # The template needs allocation and cloning; only the final clone needs console/power.
        apart = ways({300: ["VM.Allocate", "VM.Clone"], 301: opens})
        self.assertEqual(apart["ways"], [found])
        self.assertEqual(apart["unknown"], [])
        for missing in opens:
            self.assertEqual(ways({
                300: ["VM.Allocate", "VM.Clone"],
                301: [right for right in opens if right != missing]})["ways"], [])
        self.assertEqual(ways({300: ["VM.Allocate"], 301: opens})["ways"], [])
        self.assertTrue(ways({}, new=whole)["ways"][0]["how"].endswith(
            "as a new guest and open a clone of that"))

    def test_restored_template_settings_belong_to_the_restore_destination(self):
        """A final clone's settings privileges cannot be borrowed by the restore."""
        for version, setting, privilege in itertools.product(
            ("8.4.21", "9.3.1"), ("folder", "network"), ("restore", "clone")
        ):
            with self.subTest(version=version, setting=setting, privilege=privilege):
                rights = {"/vms/300": ["VM.Allocate", "VM.Clone"],
                          "/vms/301": ["VM.Allocate", "VM.PowerMgmt", "VM.Console"],
                          "/storage/bk": [AUDIT, "Datastore.Allocate"], "/storage/disks": SPACE}
                config = {"ostype": "debian", "template": 1, "cmode": "shell", "unprivileged": 1}
                if setting == "folder":
                    config["mp0"] = "/srv/shared,mp=/mnt/shared"
                    need = "VM.Config.Disk"
                else:
                    config["net0"] = "name=eth0,bridge=vmbr0"
                    need = "VM.Config.Network"
                    rights["/sdn/zones/localnetwork/vmbr1"] = ["SDN.Use"]
                rights["/vms/300" if privilege == "restore" else "/vms/301"].append(need)
                item = {**backup(100, 1796083200), "subtype": "lxc"}
                found = self.examine(
                    rights, config, "lxc", stores=[BACKUPS, DISKS], version=version,
                    guest={"template": 1}, **{
                        "/nodes/one/storage/bk/content?backup": [item],
                        "/nodes/one/network": [{"iface": name, "type": "bridge"}
                                              for name in ("vmbr0", "vmbr1")],
                        "/cluster/nextid?300": "300", "/cluster/nextid?301": "301",
                        SAVED: "".join(f"{key}: {value}\n" for key, value in config.items()),
                    })["guests"][0]["ways"]
                self.assertEqual(bool(found), privilege == "restore", found)
                if found:
                    self.assertTrue(any(need in value and value.endswith("on the new guest 300")
                                        for value in found[0]["needs"]))
                    self.assertFalse(any(need in value and value.endswith("on the new guest 301")
                                         for value in found[0]["needs"]))

    def test_a_template_over_another_guest(self):
        privs = ["VM.Audit", "VM.PowerMgmt", "VM.Console", "VM.Config.Options", "VM.Clone"]
        listed = "/nodes/one/storage/bk/content?backup"
        for kind, right, version, count in (
            ("qemu", "VM.Allocate", "10.0.1", 1),
            ("qemu", "VM.Backup", "10.0.1", 0),
            ("qemu", "VM.Backup", "9.3.1", 1),
            ("qemu", "VM.Backup", "8.4.1", 1),
            ("lxc", "VM.Allocate", "9.3.1", 0),
        ):
            rights = {"/storage/bk": SPACE, "/storage/disks": SPACE}
            rights["/vms/100"] = ["VM.Audit", "VM.Backup"]
            rights["/vms/101"] = [*privs, right]
            answers = {
                "/version": {"version": version},
                "/cluster/resources": [guest(100, kind, template=1), guest(101, kind)],
                f"/nodes/one/{kind}/100/config": {},
                f"/nodes/one/{kind}/101/config": {"ostype": "win11"},
                "/nodes/one/storage": [BACKUPS, DISKS],
                listed: [],
            }
            report = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")
            self.assertEqual(len(report["guests"][0]["ways"]), count, (kind, right, version))

    def test_the_order_in_a_setting(self):
        """The parts can be in any order, and one of them does not need its name."""
        def orders(name, *parts):
            for first in (f"{name}={parts[0]}", parts[0]):
                yield from map(",".join, itertools.permutations([first, *parts[1:]]))

        copy = {"new": ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"],
                "guest": {"status": "stopped"}}
        folder = "disks:base-9-disk-0/vm-100-disk-0"
        for kind, name, default, parts, clones in (
            ("qemu", "cpu", "cputype", ("custom-x", "hidden=1", "flags=+aes"), False),
            ("qemu", "cpu", "cputype", ("host", "hidden=1", "hv-vendor-id=custom"), True),
            ("qemu", "ide2", "file", ("cdrom", "media=cdrom"), False),
            ("qemu", "ide2", "file", ("none", "media=cdrom"), True),
            ("qemu", "scsi1", "file", ("/dev/sdb", "size=8G", "ssd=1"), False),
            ("qemu", "scsi1", "file", (folder, "size=8G", "ssd=1"), True),
            ("qemu", "usb0", "host", ("spice", "usb3=1"), True),
            ("qemu", "usb0", "host", ("1234:5678", "usb3=1"), False),
            ("qemu", "virtiofs0", "dirid", ("share", "cache=auto"), False),
            ("qemu", "rng0", "source", ("/dev/hwrng", "max_bytes=1"), False),
            ("qemu", "rng0", "source", ("/dev/random", "max_bytes=1"), True),
            ("lxc", "mp0", "volume", ("/srv", "mp=/srv", "ro=1"), False),
            ("lxc", "mp0", "volume", ("disks:vm-100-disk-1", "mp=/srv", "backup=1"), True),
        ):
            for value in orders(default, *parts):
                config = {"ostype": "l26" if kind == "qemu" else "debian", name: value}
                found = self.copy(["VM.Clone"], config, kind, **copy)
                self.assertEqual(len(found), int(clones), value)
        for value in orders("file", "disks:vm-100-disk-0", "size=8G", "ssd=1"):
            self.assertEqual(quenvelt.volume_in(value), "disks:vm-100-disk-0")
        for value in orders("file", "local:iso/x.iso", "media=cdrom", "size=8G"):
            self.assertTrue(quenvelt.is_cd(value))
            self.assertTrue(quenvelt.starts_from_cd({"boot": "order=ide2;scsi0", "ide2": value}))
        for value in orders("file", "disks:vm-100-cloudinit", "media=cdrom"):
            self.assertTrue(quenvelt.is_cloud_init(value) and not quenvelt.is_cd(value))
        for value in ("none", "cdrom", "file=none"):  # these do not have to say it
            self.assertTrue(quenvelt.is_cd(value))
        for value in orders("enabled", "1", "fstrim_cloned_disks=0", "type=virtio"):
            self.assertTrue(quenvelt.is_on(value))
        for value in orders("enabled", "0", "fstrim_cloned_disks=1", "type=virtio"):
            self.assertFalse(quenvelt.is_on(value))
        self.assertFalse(quenvelt.is_on("type=virtio"))

    def test_a_way_does_not_hide_one_that_is_as_good(self):
        """Each of these depends on something else, so the other one may still work."""
        paths = {"/pool/mine": [ADMIN, "Pool.Allocate", "Pool.Audit"]}
        mine = ["VM.Audit", "VM.Console", "VM.PowerMgmt", "VM.Allocate"]
        answers = {"/pools": [{"poolid": "mine"}],
                   "/pools?mine": [{"poolid": "mine", "members": []}]}
        found = self.ways(mine, {"ostype": "l26"}, paths=paths, **answers)
        menu = "if neither its boot menu nor its disk has a password"
        self.assertEqual([step["only"] for step in found], [menu, "if it is in no other pool"])
        answers["inherited"] = {"/pool": ["Pool.Audit"]}  # so it knows the pool of the guest
        found = self.ways(mine, {"ostype": "l26"}, paths=paths, **answers)
        self.assertEqual([step.get("only") for step in found], [menu, None])
        found = self.ways([*mine, ADMIN], {"ostype": "l26"}, paths=paths, **answers)
        self.assertNotIn("pool", " ".join(how(found)))  # there is one that is sure

    def test_a_cpu_model_of_the_cluster(self):
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        use = {"/mapping/cpu/fast": ["Mapping.Use"]}
        for cpu in ("custom-fast,flags=+aes", "cputype=custom-fast"):
            config = {"agent": 1, "cpu": cpu}
            self.assertEqual(self.copy(["VM.Clone"], config, "qemu", new=new), [])
            # The first packages of version 9 do not ask for it.
            for package, want in (("9.1.14", [None]), ("9.1.15", [])):
                known = {"/nodes/one/apt/versions": [
                    {"Package": "qemu-server", "OldVersion": package}]}
                found = self.copy(["VM.Clone"], config, "qemu", new=new, version="9.1.1",
                                  paths={"/nodes/one": ["Sys.Audit"]}, **known)
                self.assertEqual(["older than" in step["only"] or None for step in found], want)
            found = self.copy(["VM.Clone"], config, "qemu", new=new, version="9.1.1")
            self.assertIn("with qemu-server older than 9.1.15", found[0]["only"])
            saved = {**config, "vmstate": "x"}
            old = {"/nodes/one/qemu/100/snapshot": [{"name": "old", "snaptime": 1}],
                   "/nodes/one/qemu/100/snapshot/old/config": saved}
            found = self.copy(["VM.Clone"], {"ostype": "other"}, "qemu", new=new,
                              version="9.1.1", **old)
            self.assertEqual(how(found), ["clone its snapshot old as a new guest and open that"])
            self.assertIn("with qemu-server older than 9.1.15", found[0]["only"])
            found = self.copy(["VM.Clone"], config, "qemu", new=new, paths=use)
            self.assertIn("Mapping.Use on /mapping/cpu/fast", found[0]["needs"])
            for way_in, version in (("VM.Clone", "8.4.1"), ("VM.Backup", "9.3.1")):
                agent = [*new, "VM.Monitor"]
                found = self.copy([way_in], config, "qemu", new=agent, version=version)
                self.assertEqual(len(found), 1)
        config = {"agent": 1, "cpu": "host,hidden=1"}
        self.assertEqual(len(self.copy(["VM.Clone"], config, "qemu", new=new)), 1)

    def test_a_locked_guest(self):
        """Nobody but root can change, copy, start or stop it, until somebody unlocks it."""
        gone, new = "once it is not locked any more (backup)", ["VM.Allocate", "VM.PowerMgmt"]
        locked = {"guest": {"lock": "backup"}}
        for privs, config, waits in (
            (["VM.Console"], {"cmode": "shell"}, False),
            (["VM.Console", "VM.Config.Options"], {}, True),
            (["VM.Console", "VM.Config.Options", "VM.PowerMgmt"], {}, True),
            ([ADMIN], {}, False),
        ):
            free = self.ways(privs, config, "lxc")
            found = self.ways(privs, config, "lxc", **locked)
            self.assertEqual(how(found), how(free))
            self.assertEqual([gone in step.get("only", "") for step in found], [waits], privs)
        # The same goes for every copy, but not for one of a backup that is there already.
        given = {"new": [*new, "VM.Console"]}
        shell = {"cmode": "shell", "unprivileged": 1}
        for privs, more in (
            (["VM.Backup"], {}),
            (["VM.Clone"], {"guest": {"status": "stopped"}}),
            (["VM.Clone", "VM.PowerMgmt"], {}),
            (["VM.Clone", "VM.Snapshot"], {}),
            (["VM.Clone"], {}),
            ([], {"paths": {"/": ["Sys.Modify"], "/storage/bk": WHOLE_STORAGE}}),
        ):
            free = self.copy(privs, shell, **given, **more)
            more = {**more, "guest": {**more.get("guest", {}), "lock": "backup"}}
            found = self.copy(privs, shell, **given, **more)
            self.assertEqual(how(found), how(free))
            self.assertTrue(found)
            for step in found:
                self.assertIn(gone, step["only"], privs)
        listed = {"/nodes/one/storage/bk/content?backup": [
            {**backup(100, 1), "subtype": "lxc", "volid": "bk:backup/vzdump-lxc-100-x.tar"}]}
        text = "unprivileged: 1\ncmode: shell\n"
        paths = {"/storage/bk": WHOLE_STORAGE}
        found = self.copy([], shell, **given, **locked, paths=paths, **listed, **{SAVED: text})
        self.assertEqual(how(found), ["restore its backup as a new guest and open that"])
        self.assertNotIn("only", found[0])
        # Over itself, with another password, or in another cluster
        for privs, config, kind in (
            (["VM.Backup", "VM.PowerMgmt", "VM.Console"], {}, "lxc"),
            (["VM.Migrate", "VM.Audit", "VM.Config.Disk"], {}, "qemu"),
        ):
            found = self.copy(privs, config, kind, **locked)
            self.assertEqual([gone in step["only"] for step in found], [True], kind)
        # Its disk in another guest, or in a new one, after it stopped this one. A container needs
        # no stop if both are on one node.
        store = {"/storage/disks": WHOLE_STORAGE}
        for status, lock, waits in (("running", "backup", False), ("unknown", "backup", True),
                                    ("unknown", "mounted", False), ("stopped", "backup", True)):
            found = self.ways(
                ["VM.PowerMgmt"], {"rootfs": "disks:vm-100-disk-0"}, "lxc", stores=[DISKS],
                paths={**store, "/vms/101": ["VM.Audit", "VM.Console", "VM.Config.Disk"]},
                **{"/cluster/resources": [
                    guest(100, "lxc", status=status, lock=lock), guest(101, "lxc")],
                   "/nodes/one/lxc/101/config": {"cmode": "shell"}})
            self.assertIn("attach its disk to guest 101", found[0]["how"])
            self.assertEqual("locked" in found[0].get("only", ""), waits)
        # It is enough to start one that is suspended.
        off = {"status": "stopped", "lock": "suspended"}
        root = {"ostype": "l26"}
        found = self.ways(["VM.Console", "VM.PowerMgmt"], root, guest=off)
        self.assertNotIn("suspended", str(found))
        mine = [AGENT_RIGHT, "VM.Config.Options"]
        found = self.ways(["VM.PowerMgmt", *mine], root, guest=off)
        self.assertTrue(found[0]["how"].startswith("resume it, switch on the guest agent, rest"))
        self.assertNotIn("suspended", str(found))
        found = self.ways(mine, root, guest=off)
        self.assertIn("once somebody resumes it, as it is suspended", found[0]["only"])
        for lock, count in (("mounted", 0), ("rollback", 1)):
            off = {"status": "stopped", "lock": lock}
            found = self.ways(["VM.Console", "VM.PowerMgmt"], {"cmode": "shell"}, "lxc", guest=off)
            self.assertEqual(str(found).count("locked"), count)

    def test_another_guest_that_is_locked(self):
        """Nothing can be restored over it, and it gets no other disk."""
        other = ["VM.Audit", "VM.Backup", "VM.PowerMgmt", "VM.Console", "VM.Config.Disk"]
        shell, waits = {"cmode": "shell"}, "once guest 101 is not locked any more"
        for lock in ({}, {"lock": "snapshot"}):
            listed = {
                "/cluster/resources": [
                    guest(100, "lxc", status="stopped"), guest(101, "lxc", **lock)],
                "/nodes/one/lxc/101/config": shell,
            }
            found = self.ways(["VM.Backup"], shell, "lxc", stores=[BACKUPS, DISKS],
                              paths={**self.PATHS, "/vms/101": other}, **listed)
            self.assertIn("over guest 101", found[0]["how"])
            self.assertEqual(found[0].get("only"), waits if lock else None)
            disk = {"rootfs": "disks:vm-100-disk-0"}
            paths = {"/vms/101": other, "/storage/disks": WHOLE_STORAGE}
            found = self.ways([], disk, "lxc", stores=[DISKS], paths=paths, **listed)
            self.assertIn("to guest 101", found[0]["how"])
            self.assertEqual(waits in found[0]["only"], bool(lock))

    def test_storages_that_take_no_new_disk(self):
        """They only show the disks of another server."""
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        for kind, count in (("dir", 1), ("lvm", 1), ("iscsi", 0), ("iscsidirect", 0),
                            ("nvmeof", 0)):
            stores = [BACKUPS, {**DISKS, "type": kind, "content": "images"}]
            found = self.copy(["VM.Backup"], {"agent": 1}, "qemu", new=new, stores=stores)
            self.assertEqual(len(found), count, kind)
        # The server of VMware has disk images, but takes none.
        mine = ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Disk"]
        for kind, want in (("nfs", 3), ("esxi", 1)):
            store = {"storage": "up", "type": kind, "content": "import"}
            storages = {
                "up": {**store, "content": {"import"}, "nodes": {"one"},
                       "rights": {"Datastore.AllocateTemplate", "Datastore.AllocateSpace"}},
                "disks": {**DISKS, "content": {"images"}, "nodes": {"one"}, "rights": set(SPACE)},
            }
            found = quenvelt.image_for(storages, "one")
            self.assertEqual(len(found or [mine]), want)

    def test_a_network_that_is_about_to_change(self):
        """Newer packages ask for the zone where it is now and for the one where it will be."""
        green, blue = "/sdn/zones/green/net", "/sdn/zones/blue/net"
        local = "/sdn/zones/localnetwork/net"
        old = "with libpve-guest-common-perl older than 6.0.16"

        def needs(paths, soon="green", now="blue", version="9.3.1", hides=(), **more):
            lists = {"/cluster/sdn/vnets": [{"vnet": "net", "zone": soon}] if soon else [],
                     "/cluster/sdn/vnets?running": [{"vnet": "net", "zone": now}] if now else [],
                     "/nodes/one/network": [
                         {"iface": "net", "type": "vnet" if now else "bridge", "zone": now}]}
            if not now:
                del lists["/nodes/one/network"][0]["zone"]
            rights = {path: ["SDN.Audit"] for path in (green, blue, local) if path not in hides}
            for path in paths:
                rights[path] = [*rights.get(path, ()), "SDN.Use"]
            return self.network("bridge=net", rights, version=version, **{**lists, **more})

        both = [f"SDN.Use on {green}", f"SDN.Use on {blue}"]
        self.assertEqual(needs([green, blue]), both)
        self.assertEqual(needs([green, blue], version="10.0.1"), both)
        self.assertEqual(needs([green]), [f"SDN.Use on {green}", old])
        self.assertIsNone(needs([green], version="10.0.1"))
        self.assertIsNone(needs([blue]))
        self.assertEqual(needs([green], version="8.4.1"), [f"SDN.Use on {green}"])
        self.assertEqual(needs([green], now="green", version="10.0.1"), [f"SDN.Use on {green}"])
        # Before the first time, and after the last one, the name is that of a bridge.
        gone = ("if the network net is about to be deleted, and not moved to a zone that it may "
                "not list")
        bridge = "if net is a bridge of the node and not a network of a zone"
        for soon, now, more in (("green", None, [bridge]), (None, "green", [gone])):
            given = {"soon": soon, "now": now, "version": "10.0.1"}
            self.assertEqual(sorted(needs([green, local], **given)),
                             [f"SDN.Use on {green}", f"SDN.Use on {local}", *more])
            for path in (green, local):
                self.assertIsNone(needs([path], **given))
        # The lists leave out the zones that it may not list. This looks like a new network then,
        # and only its new zone counts once somebody applies the change.
        given = {"version": "10.0.1", "hides": [blue]}
        for paths in ([green], [green, local]):
            self.assertEqual(needs(paths, **given), [
                f"SDN.Use on {green}", "once the waiting change of the network net is applied"])
        self.assertEqual(needs([green, blue], **given), both)  # the list of the node has it
        self.assertEqual(needs([green, blue], **{**given, "version": "8.4.1"}), both[:1])
        given["hides"] = [green]
        self.assertIsNone(needs([blue], **given))
        self.assertEqual(needs([local, blue], **given),
                         [f"SDN.Use on {local}", f"SDN.Use on {blue}", gone])
        given["version"] = "8.4.1"
        self.assertEqual(needs([local], **given), [f"SDN.Use on {local}", gone])
        # It may use both, but list none.
        given = {"version": "10.0.1", "hides": [green, blue]}
        waits = "if no change of the network net waits to be applied"
        self.assertEqual(needs([blue], **given), [f"SDN.Use on {blue}", waits])

    def test_a_list_of_networks_that_fails(self):
        """An error is not an empty list. Nobody knows then where a network is or will be."""
        green, blue, local = (
            f"/sdn/zones/{zone}/net" for zone in ("green", "blue", "localnetwork"))
        config = {"cmode": "shell", "net0": "name=eth0,bridge=net", "rootfs": "disks:x"}
        roles = {"Use": ["SDN.Use"], "Look": ["SDN.Audit"], "New": self.NEW, "Disks": SPACE,
                 "Both": ["SDN.Use", "SDN.Audit"], "Sees": ["Sys.Audit"],
                 "Clone": ["VM.Audit", "VM.Clone"]}
        waits = "if no change of the network net waits to be applied"
        here = {"bridge": {"iface": "net", "type": "bridge"},
                "vnet": {"iface": "net", "type": "vnet", "zone": "blue"}}

        def look(*more, soon="green", now="blue", kind="bridge", version="10.0.1"):
            acl = [("New", "/vms"), ("Clone", "/vms/100"), ("Disks", "/storage/disks"),
                   ("Sees", "/access"), ("Look", "/sdn/zones"), *more]
            nets = {"/cluster/sdn/vnets": soon, "/cluster/sdn/vnets?running": now}
            acl = [entry("bob@pve", role, path) for role, path in acl]
            report = Cluster("bob@pve", acl, roles, **{
                **{url: [{"vnet": "net", "zone": zone}] if isinstance(zone, str) else zone
                   for url, zone in nets.items()},
                "/version": {"version": version},
                "/nodes/one/network": [here[kind]] if kind else [],
                "/nodes/one/storage": [DISKS],
                "/cluster/resources": [guest(100, "lxc", status="stopped")],
                "/nodes/one/lxc/100/config": config,
            }).examine()
            ways = report["guests"][0]["ways"]
            self.assertLess(len(ways), 2)
            for step in ways:
                self.assertIn("clone it", step["how"])
            notes = [note for note in report["notes"] if "networks of the zones" in note]
            return [step.get("only") for step in ways], notes

        zones = [("Both", path) for path in (green, blue, local)]
        for kind in here:
            self.assertEqual(look(*zones, kind=kind), ([None], []))
            self.assertEqual(look(*zones, soon=[], now=[], kind="bridge"), ([None], []))
            for error in (quenvelt.Refused(500, "broken"), quenvelt.Refused(502, "broken"),
                          quenvelt.Refused(403, "no")):
                note = [f"the networks of the zones could not be read: {error}"]
                # The one that could be read is still needed.
                self.assertEqual(look(("Both", local), now=error, kind=kind)[0], [])
                self.assertEqual(look(("Both", local), soon=error, kind=kind)[0], [])
                for given in ({"now": error}, {"soon": error}, {"now": error, "soon": error}):
                    for some in (zones, zones[:2], zones[1:]):
                        found, notes = look(*some, kind=kind, **given)
                        self.assertEqual(notes, note)
                        for only in found:
                            self.assertTrue(only)
                    found, _ = look(*zones, kind=kind, **given)
                    self.assertEqual(len(found), 1)
        # Version 8 without the package for zones has no such list, and no such networks.
        none = quenvelt.Refused(501, "Method 'GET /cluster/sdn/vnets' not implemented")
        self.assertEqual(look(("Both", local), soon=none, now=none, version="8.4.1"), ([None], []))
        # That version only goes by the first list.
        lost = quenvelt.Refused(500, "broken")
        self.assertEqual(look(("Both", green), now=lost, version="8.4.1")[0], [None])
        self.assertEqual(look(("Both", blue), soon=lost, version="8.4.1")[0], [waits])

    def test_a_network_that_changes(self):
        """The server asks for the zone where the network will be, and newer versions also for the
        one where it is. It lists neither if the account may not look at that zone.
        """
        roles = {"Clone": ["VM.Audit", "VM.Clone"], "New": self.NEW, "Disks": SPACE,
                 "Both": ["SDN.Use", "SDN.Audit"], "Use": ["SDN.Use"], "Look": ["SDN.Audit"],
                 "Sees": ["Sys.Audit"]}
        own = [("New", "/vms"), ("Clone", "/vms/100"), ("Disks", "/storage/disks")]
        zones, green, blue = (f"/sdn/zones{name}" for name in ("", "/green", "/blue"))
        net = [{"iface": "web", "type": "vnet", "zone": "green"}]

        def only(rights, now, soon, version, listed=(), bridge="web"):
            """The condition to clone a container on this network, or False if there is no way."""
            fake = Cluster("bob@pve", [entry("bob@pve", *each) for each in (*own, *rights)],
                           roles, **{
                "/version": {"version": version}, "/nodes/one/storage": [DISKS],
                "/nodes/one/network": listed,
                "/cluster/sdn/vnets": [{"vnet": "web", "zone": soon}] if soon else [],
                "/cluster/sdn/vnets?running": [{"vnet": "web", "zone": now}] if now else [],
                "/cluster/resources": [guest(100, "lxc", status="stopped")],
                "/nodes/one/lxc/100/config": {
                    "cmode": "shell", "net0": f"name=eth0,bridge={bridge}"}})
            ways = fake.examine()["guests"][0]["ways"]
            self.needs = str(ways)
            return ways[0].get("only") if ways else False

        gone = "if the network web is about to be deleted, and not moved to a zone that it may "
        gone += "not list"
        for sees in ([], [("Sees", "/access")]):
            for version in ("9.3.1", "8.4.21"):
                # It may use most zones, but not the one where the network goes.
                denied = [("Both", zones), ("NoAccess", blue), *sees]
                self.assertEqual(only(denied, "green", None, version, net), gone)
                goes = [("Both", green), ("Use", blue), *sees]
                self.assertEqual(only(goes, "green", None, version, net),
                                 "if the network web is about to be moved to the zone blue")
        self.assertIsNone(only([("Both", zones), ("Sees", "/access")], "green", None, "9.3.1", net))
        # No node has it before the change is applied.
        waits, rights = "once the waiting change of the network web is applied", [("Both", zones)]
        for given in (rights, [("Both", green), ("NoAccess", blue)]):
            for version in ("9.3.1", "8.4.21"):
                self.assertEqual(only(given, None, "green", version), waits)
                self.assertNotIn("localnetwork", self.needs)
        self.assertIsNone(only(rights, "green", "green", "8.4.21", net))
        # What a permission names below a zone can be a bridge of the node, or gone.
        local, stray = "/sdn/zones/localnetwork", f"{green}/vmbr0"
        bridge = [{"iface": "vmbr0", "type": "bridge"}]
        for version in ("9.3.1", "8.4.21"):
            looks = [("Use", stray), ("Look", local)]
            self.assertIs(only(looks, None, None, version, bridge, "vmbr0"), False)
            looks = [("Use", stray), ("Use", local)]
            self.assertIsNone(only(looks, None, None, version, bridge, "vmbr0"))
            self.assertNotIn("green", self.needs)
            self.assertEqual(only([("Use", stray)], None, None, version, (), "vmbr0"),
                             "if the network vmbr0 is still in the zone green")
        # The server would list this one if it were there.
        self.assertIs(only([("Both", f"{green}/web")], None, None, "9.3.1"), False)

    def test_a_network_that_only_a_permission_names(self):
        """The guest can still have it in its settings after somebody deleted it."""
        path = "/sdn/zones/campus/office"
        for kind, only in ((None, "if the network office is still in the zone campus"),
                           ("vnet", "if no change of the network office waits to be applied")):
            net = {"iface": "office", "type": kind, "zone": "campus"}
            found = self.network("bridge=office", {path: ["SDN.Use"]},
                                 **{"/nodes/one/network": [net] if kind else []})
            self.assertEqual(found, [f"SDN.Use on {path}", only])

    def test_a_server_that_does_not_say_if_a_number_is_free(self):
        """Then nobody knows if a guest is there that only a permission names."""
        rights = {"/vms/300": [ADMIN], "/vms/100": []}
        taken = quenvelt.Refused(400, "x", "VM 300 already exists")
        for answer, only, count in ((taken, None, 0), (quenvelt.Refused(502, "Bad Gateway"),
                                                       "if the guest 300 is still there", 1)):
            report = self.examine(rights, {}, **{"/cluster/nextid": answer})
            found = [entry for entry in report["guests"] if entry["id"] == 300]
            self.assertEqual([step.get("only") for step in found[0]["ways"]], [only])
            self.assertEqual(len([n for n in report["notes"] if "Bad Gateway" in n]), count)

    def test_pools_that_could_not_be_read(self):
        """A permission can be left over from a pool, and no list says so then."""
        rights = {"/pool/lab": ["Pool.Allocate", "Pool.Audit", "VM.Allocate", ADMIN]}
        for error, only, count in ((quenvelt.Refused(500, "broken"), True, 1),
                                   (quenvelt.Refused(403, "no"), False, 0)):
            report = self.examine({**rights, "/vms/100": ["VM.Allocate"]}, {}, **{"/pools": error})
            found = report["guests"][0]["ways"]
            self.assertEqual(len(found), 1)
            self.assertIn("into the pool lab", found[0]["how"])
            self.assertEqual("if the pool lab is still there" in found[0].get("only", ""), only)
            # The same with a backup that goes back over the guest, into the pool
            rights = {"/pool/lab": ["VM.Allocate", "Pool.Audit", ADMIN], "/vms/100": ["VM.Backup"]}
            found = self.copy(["VM.Backup"], {}, "qemu", version="8.4.1", paths=rights,
                              guest={"status": "stopped"}, **{"/pools": error})
            self.assertTrue(found)
            for step in found:
                self.assertIn("in the pool lab", step["how"])
                self.assertEqual("if the pool lab is still there" in step.get("only", ""), only)
            self.assertEqual(len([n for n in report["notes"] if "the pools could not" in n]), count)

    def test_a_bridge_with_the_name_of_a_network(self):
        """The server goes by the networks of the cluster, also if their zone is on other nodes."""
        green, local = "/sdn/zones/green/net", "/sdn/zones/localnetwork/net"
        bridge = "if net is a bridge of the node and not a network of a zone"
        config = {"cmode": "shell", "net0": "name=eth0,bridge=net", "rootfs": "disks:x"}
        net = {"iface": "net", "type": "bridge"}
        roles = {"Net": ["SDN.Use", "SDN.Audit"], "Use": ["SDN.Use"], "Look": ["SDN.Audit"],
                 "Allot": ["SDN.Allocate"], "New": self.NEW, "Disks": SPACE, "All": [ADMIN],
                 "Clone": ["VM.Audit", "VM.Clone"], "Sees": ["Sys.Audit"]}

        def only(*more, sees=True, one=True, two=False, soon="green", now=None, pools=None):
            acl = [("New", "/vms"), ("Clone", "/vms/100"), ("Disks", "/storage/disks"),
                   ("Net", green), ("Use", local), *[("Sees", "/access")] * sees, *more]
            nets = {"/cluster/sdn/vnets": soon, "/cluster/sdn/vnets?running": now}
            ways = Cluster(
                "bob@pve", [entry("bob@pve", role, path) for role, path in acl], roles,
                pools=pools, **{
                    **{url: [{"vnet": "net", "zone": zone}] if zone else []
                       for url, zone in nets.items()},
                    "/nodes": [{"node": "one"}, {"node": "two"}],
                    "/version": {"version": "10.0.1"},
                    "/nodes/one/network": [net] * one, "/nodes/two/network": [net] * two,
                    "/nodes/one/storage": [DISKS], "/nodes/two/storage": [],
                    "/cluster/resources": [guest(100, "lxc", status="stopped")],
                    "/nodes/one/lxc/100/config": config,
                },
            ).examine()["guests"][0]["ways"]
            self.assertEqual(how(ways), ["clone it as a new guest and open that"])
            self.assertEqual(f"SDN.Use on {local}" in ways[0]["needs"], one or two or not soon)
            return ways[0].get("only")

        self.assertEqual(only(one=False), "once the waiting change of the network net is applied")
        for one, two in ((True, False), (True, True), (False, True)):
            nodes, lacks = {"one": one, "two": two}, "" if one else "if node one has net and "
            self.assertEqual(only(**nodes), lacks + bridge)
            # Whoever may look at all of them knows that there is no such network.
            for role in ("Look", "Allot"):
                want = None if one else lacks + bridge
                self.assertEqual(only((role, "/sdn/zones"), **nodes), want)
                # But only the list of all permissions shows if there is no exception.
                want = lacks + bridge
                self.assertEqual(only((role, "/sdn/zones"), sees=False, **nodes), want)
        every = ("Look", "/sdn/zones")
        self.assertEqual(only(("Use", "/sdn/zones")), bridge)
        for role, want in (("Use", bridge), ("NoAccess", bridge), ("Look", None)):
            self.assertEqual(only(every, (role, "/sdn/zones/blue")), want)
            self.assertEqual(only(every, (role, "/sdn/zones/blue/net")), want)
            self.assertIsNone(only(every, (role, "/sdn/zones/blue/other")))
        # A pool can have networks too.
        for role, want in (("NoAccess", bridge), ("Look", None)):
            self.assertEqual(only(every, (role, "/pool/lab"), ("Use", "/pool"),
                                  pools={"lab": []}), want)
        # The same for one that is about to go
        self.assertIn("is about to be deleted", only(soon=None, now="green"))
        self.assertIn("is about to be deleted",
                      only(every, ("NoAccess", "/sdn/zones/blue"), soon=None, now="green"))
        self.assertIsNone(only(every, soon=None, now="green"))

    def test_another_network_that_is_not_there_yet(self):
        """A copy cannot use it before somebody applies the change."""
        config = {"cmode": "shell", "unprivileged": 1, "net0": "name=eth0,bridge=other"}
        new = [*self.NEW, "VM.Config.Network"]
        path, local = "/sdn/zones/green/net", "/sdn/zones/localnetwork/net"
        lists = {"/cluster/sdn/vnets": [{"vnet": "net", "zone": "green"}],
                 "/cluster/sdn/vnets?running": []}
        for listed, count in (([], 0), ([{"iface": "net", "type": "bridge"}], 1)):
            found = self.copy(["VM.Backup"], config, new=new, version="8.4.1",
                              paths={path: ["SDN.Use", "SDN.Audit"], local: ["SDN.Audit"]},
                              **lists, **{"/nodes/one/network": listed})
            self.assertEqual(len(found), count)
        self.assertIn(f"SDN.Use on {path}", found[0]["needs"])

    def test_a_clone_on_another_node(self):
        """The server can put it there if the disks are in a storage that both nodes have."""
        shared = {**DISKS, "shared": 1}
        two = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": []}
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        want = "clone it to node two as a new guest and open that"
        card = {"agent": 1, "scsi0": "disks:vm-100-disk-0", "hostpci0": "mapping=gpu"}
        use = {"/mapping/pci/gpu": ["Mapping.Use"]}
        maps = [{"id": "gpu", "map": ["node=two,path=01:00"]}]
        far = {**two, "/cluster/mapping/pci": maps}

        def clone(config=card, stores=(shared,), others=(shared,), kind="qemu", **more):
            given = {**far, "/nodes/two/storage": list(others), "guest": {"status": "stopped"}}
            found = self.copy(["VM.Clone"], config, kind, new=new, stores=stores, paths=use,
                              **{**given, **more})
            return how(found)

        self.assertEqual(clone(), [want])
        self.assertEqual(clone(stores=[DISKS], others=[DISKS]), [])
        self.assertEqual(clone(others=[]), [])
        self.assertEqual(clone(stores=[]), [])  # the clone starts from the node with the guest
        # Every disk counts, also those of the firmware and a CD, but not one that is not used.
        files = {"storage": "files", "type": "dir", "content": "iso"}
        for name, volume, count in (
            ("scsi1", "files:100/vm-100-disk-1.raw", 0),
            ("efidisk0", "files:100/vm-100-disk-1.raw", 0),
            ("tpmstate0", "files:100/vm-100-disk-1.raw", 0),
            ("ide2", "files:iso/x.iso,media=cdrom", 0),
            ("ide2", "none,media=cdrom", 1),
            ("ide2", "hidden:iso/x.iso,media=cdrom", 0),
            ("unused0", "files:100/vm-100-disk-1.raw", 1),
        ):
            found = clone({**card, name: volume}, stores=[shared, files], others=[shared, files],
                          **{"/nodes/two/storage/files/content?iso": []})
            self.assertEqual(len(found), count, (name, volume))
        # Of a container, only the storage for the new disks counts. The older node cannot give it
        # another start command.
        new[2:] = ["VM.Config.Options"]
        root = {"rootfs": "own:subvol-100-disk-0"}
        old = {"version": "8.4.1", "/nodes/two/version": {"version": "9.3.1"}}
        self.assertEqual(clone(root, kind="lxc", **old), [want])
        self.assertEqual(clone(root, kind="lxc", stores=[DISKS], others=[DISKS], **old), [])
        self.assertEqual(clone(root, kind="lxc", stores=[], **old), [])
        # A snapshot has disks of its own.
        saved = {"/nodes/one/qemu/100/snapshot": [{"name": "old", "snaptime": 1}],
                 "/nodes/one/qemu/100/snapshot/old/config": card}
        new[2:] = [AGENT_RIGHT]
        rbd = {**shared, "type": "rbd"}
        self.assertEqual(clone({"scsi0": "disks:x"}, stores=[rbd], others=[rbd], **saved),
                         ["clone its snapshot old to node two as a new guest and open that"])
        self.assertEqual(clone({"scsi0": "disks:x"}, **saved), [])  # not of this file
        saved["/nodes/one/qemu/100/snapshot/old/config"] = {**card, "scsi1": "files:x"}
        self.assertEqual(clone({"scsi0": "disks:x"}, stores=[rbd], others=[rbd], **saved), [])

    def test_a_guest_whose_settings_cannot_be_read(self):
        """The rest of the report is still there, whatever the account may do with this one."""
        every = ["VM.Clone", "VM.Backup", "VM.PowerMgmt", "VM.Console", "VM.Config.Disk",
                 "VM.Config.Options", "VM.Snapshot", "VM.Migrate", "VM.Allocate", AGENT_RIGHT]
        two = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
               "/nodes/two/storage": [DISKS]}
        for error in (quenvelt.Refused(500, "broken"), quenvelt.NoAnswer("timed out")):
            for kind in ("qemu", "lxc"):
                for privs in (*([right] for right in every), every, []):
                    for new in ([], every):
                        report = self.examine(
                            {**self.PATHS, "/vms/100": privs}, error, kind, new=new,
                            stores=[BACKUPS, DISKS], **two)
                        self.assertIn(quenvelt.UNSEEN, str(report["guests"][0]["unknown"]))

    def test_a_clone_on_an_older_node(self):
        """A newer version puts none on a node that would lose the number of the guest."""
        shared = {**DISKS, "shared": 1}
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT, "VM.Monitor"]
        card = {"agent": 1, "scsi0": "disks:vm-100-disk-0", "hostpci0": "mapping=gpu"}
        maps = [{"id": "gpu", "map": ["node=two,path=01:00"]}]
        lost, old = quenvelt.Refused(500, "broken"), "node one has qemu-server older than 9.2.21"
        late, runs = "node two runs Proxmox VE 9.2.33 or later", "node two runs Proxmox VE 9"
        for one, two, packages, only in (
            ("9.3.1", "9.3.1", {}, ""), ("8.4.1", "8.4.1", {}, ""), ("8.4.1", "9.3.1", {}, ""),
            ("9.3.1", "9.2.1", {}, None), ("9.3.1", "8.4.1", {}, None),
            ("9.3.1", "9.2.33", {}, ""), ("9.3.1", "9.2.32", {}, None),
            # Only the packages of the first node count, and only the version of the other one.
            ("9.3.1", "9.2.32", {"two": "9.2.21"}, None), ("9.2.1", "9.2.1", {"one": "9.2.20"}, ""),
            ("9.2.1", "9.2.1", {"one": "9.2.21", "two": "9.2.21"}, None),
            ("9.2.1", "9.2.1", {"two": "9.2.21"}, f"if {old}"), ("9.2.1", "9.2.33", {}, ""),
            ("9.3.1", lost, {}, f"if {late}"), ("8.4.1", lost, {}, ""),
            ("9.2.1", lost, {}, f"if {runs} and if {old} or {late}"),
        ):
            far = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
                   "/cluster/mapping/pci": maps, "/nodes/two/storage": [shared],
                   "/nodes/one/version": {"version": one},
                   "/nodes/two/version": two if two is lost else {"version": two},
                   **{f"/nodes/{node}/apt/versions": [{"Package": "qemu-server", "OldVersion": is_}]
                      for node, is_ in packages.items()}}
            found = self.copy(["VM.Clone"], card, "qemu", new=new, stores=[shared], version=one,
                              paths={"/mapping/pci/gpu": ["Mapping.Use"], "/nodes": ["Sys.Audit"],
                                     "/nodes/one": ["Sys.Audit"], "/nodes/two": ["Sys.Audit"]},
                              guest={"status": "stopped"}, **far)
            agent = f"{only}{' and ' * bool(only)}if the agent runs in the guest and allows it"
            if one == "8.4.1" and two in ("9.3.1", lost):  # see test_nodes_of_both_versions
                agent = f"if {runs} and " * (two is lost) + agent
                agent += f" and if it also has {AGENT_RIGHT} on node two"
                agent += ", which runs Proxmox VE 9" * (two is not lost)
            self.assertEqual([step["only"] for step in found][:1],
                             [] if only is None else [agent], (one, two, packages))

    def test_what_early_packages_of_version_9_allow(self):
        """Like version 8, they start a restored guest without the right to do so."""
        for kind, package, other in (("qemu", "qemu-server", "9.1.9"),
                                     ("lxc", "pve-container", "6.1.11")):
            shell = {"cmode": "shell", "unprivileged": 1} if kind == "lxc" else {"ostype": "l26"}
            limit = {"qemu": "9.1.10", "lxc": "6.1.12"}[kind]
            for number, only, count in ((other, None, 1), (limit, None, 0),
                                        (None, f"with {package} older than {limit}", 1)):
                listed = [{"Package": package, "OldVersion": number}] if number else []
                more = {"/nodes/one/apt/versions": listed}
                right = "VM.Console" if kind == "lxc" else AGENT_RIGHT
                config = shell if kind == "lxc" else {"agent": 1}
                found = self.copy(["VM.Backup"], config, kind, new=["VM.Allocate", right],
                                  version="9.1.1", paths={"/nodes/one": ["Sys.Audit"]}, **more)
                self.assertEqual(len(found), count, (kind, number))
                if found:
                    self.assertEqual(only or "", "with" in str(found[0].get("only")) and only or "")
                    self.assertEqual("older than" in str(found), bool(only))
                    self.assertNotIn("PowerMgmt", str(found[0]["needs"]))
                # With the right, it does not matter.
                found = self.copy(["VM.Backup"], config, kind,
                                  new=["VM.Allocate", right, "VM.PowerMgmt"], version="9.1.1",
                                  paths={"/nodes/one": ["Sys.Audit"]}, **more)
                self.assertNotIn("older than", str(found))

    def test_a_restore_that_changes_what_it_starts_from(self):
        """An older version starts the copy, but only then can it get a new drive."""
        images = {**DISKS, "storage": "images", "content": "import"}
        paths = {"/storage/images": [*WHOLE_STORAGE, "Datastore.AllocateSpace",
                                     "Datastore.AllocateTemplate", AUDIT]}
        config = {"ostype": "win11", "scsi0": "disks:vm-100-disk-0,size=8G"}
        new = ["VM.Allocate", "VM.Config.Disk"]
        for version in ("8.4.1", "9.3.1"):
            given = {"version": version, "paths": paths, "stores": (BACKUPS, DISKS, images)}
            self.assertEqual(self.copy(["VM.Backup"], config, "qemu", new=new, **given), [])
            found = self.copy(["VM.Backup"], config, "qemu", new=[*new, "VM.PowerMgmt"], **given)
            self.assertEqual(found[0]["needs"][-1],
                             "VM.Allocate, VM.PowerMgmt, VM.Config.Disk on a new guest", version)

    def test_a_number_that_the_cluster_forbids(self):
        """It can have limits for the numbers of new guests, or use none of them twice."""
        shell = {"cmode": "shell", "unprivileged": 1}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        for body in ("guest ID 300 was used before",
                     "guest ID 300 is below the lower boundary 1000 of the next-id range"):
            no = quenvelt.Refused(400, "Parameter verification failed", body)
            for more in ([], ["VM.Audit"]):
                paths = {**self.PATHS, "/vms/300": [*new, *more]}
                given = {"stores": [BACKUPS, DISKS], "/cluster/nextid?300": no}
                report = self.examine({**paths, "/vms/100": ["VM.Backup"]}, shell, "lxc", **given)
                self.assertEqual(report["guests"][0]["ways"], [])
                self.assertNotIn("300", str(report))
                # Another number with the same rights may be allowed.
                paths["/vms/400"] = [*new, *more]
                given["/cluster/nextid?400"] = "400"
                report = self.examine({**paths, "/vms/100": ["VM.Backup"]}, shell, "lxc", **given)
                self.assertEqual(how(report["guests"][0]["ways"]),
                                 ["back it up, restore it as the new guest 400 and open that"])

    def test_a_clone_needs_more(self):
        """The storage for its memory, and the CD drive of the node."""
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        for setting, path, right in (
            ({"vmstatestorage": "ram"}, "/storage/ram", "Datastore.AllocateSpace"),
            ({"ide2": "cdrom,media=cdrom"}, "/", "Sys.Console"),
        ):
            config = {"agent": 1, **setting}
            above = {"inherited": {"/storage": [right]}, "paths": {path: []}}
            for given in ({}, above):
                self.assertEqual(self.copy(["VM.Clone"], config, "qemu", new=new, **given), [])
            found = self.copy(["VM.Clone"], config, "qemu", new=new, paths={path: [right]})
            self.assertIn(f"{right} on {path}", found[0]["needs"])
            self.assertEqual(len(self.copy(["VM.Backup"], config, "qemu", new=new)), 1)
        for text in ({"name": "cdrom"}, {"description": "cdrom,media=cdrom"}):  # no drive at all
            self.assertEqual(len(self.copy(["VM.Clone"], {"agent": 1, **text}, "qemu", new=new)), 1)

    def test_clone_a_container(self):
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        self.assertEqual(self.copy(["VM.Clone"], {}, new=new), [])  # nobody knows its password
        new.append("VM.Config.Options")
        self.assertIn("stops it", self.copy(["VM.Clone"], {}, new=new)[0]["only"])
        for more in ({"status": "stopped"}, {"template": 1}):
            self.assertNotIn("only", self.copy(["VM.Clone"], {}, new=new, guest=more)[0])
        found = self.copy(["VM.Clone", "VM.PowerMgmt"], {}, new=new)
        self.assertEqual(how(found), ["stop it, clone it as a new guest and open that"])
        self.assertEqual(found[0]["needs"][:2], ["VM.Clone", "VM.PowerMgmt"])
        self.assertNotIn("only", found[0])
        root = {"rootfs": "own:subvol-100-disk-0"}  # in a storage that it does not see
        found = self.copy(["VM.Clone", "VM.Snapshot"], root, new=new)
        want = "if its storage can copy a snapshot"
        self.assertEqual(found[0]["only"], want)
        self.assertEqual(found[0]["needs"][:2], ["VM.Clone", "VM.Snapshot"])
        found = self.copy(["VM.Clone"], {**root, "parent": "before"}, new=new)
        self.assertEqual(how(found), ["clone its snapshot before as a new guest and open that"])
        self.assertEqual((found[0]["only"], found[0]["needs"][0]), (want, "VM.Clone"))
        net = {"net0": "name=eth0,bridge=vmbr0"}  # a clone keeps its network
        found = self.copy(["VM.Clone"], net, new=[*new, "VM.Config.Network"])
        self.assertEqual(found, [])
        chip = {"agent": 1, "tpmstate0": "own:x", "parent": "before"}  # in a virtual machine
        for mine in (["VM.Clone"], ["VM.Clone", "VM.Snapshot"]):
            found = self.copy(mine, chip, "qemu", new=[*new, AGENT_RIGHT])
            self.assertTrue(found[0]["only"].startswith(f"{want}, which ZFS cannot and if"))
        folder = {"mp0": "volume=/srv,mp=/srv"}
        self.assertEqual(self.copy(["VM.Clone"], folder, new=new), [])
        self.assertEqual(len(self.copy(["VM.Clone"], {"description": "/srv"}, new=new)), 1)

    # What it takes to open a copy of a container by its console, without changing it
    OPENS = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
    SNAPS = "/nodes/one/lxc/100/snapshot"

    def snapshots(self, now, then, mine=("VM.Clone",), new=OPENS, kind="lxc", **more):
        """The ways if it clones a guest with these settings now and these in its snapshots."""
        path = self.SNAPS.replace("lxc", kind)
        answers = {path: [{"name": "current"}, *({"name": name, "snaptime": when}
                                                 for when, name in enumerate(then, 1))]}
        answers.update({f"{path}/{name}/config": config for name, config in then.items()})
        report = self.examine({**self.PATHS, "/vms/100": list(mine), **more.pop("paths", {})},
                              now, kind, new, [DISKS], **{**answers, **more})["guests"][0]
        return report["ways"], report["unknown"]

    def test_a_snapshot_has_settings_of_its_own(self):
        """A clone of it gets those, and not the ones that the guest has now."""
        root = {"rootfs": "own:subvol-100-disk-0"}  # in a storage that it does not see
        shell, tty = {"cmode": "shell", **root}, {"cmode": "tty", **root}
        clone = "clone its snapshot {} as a new guest and open that"
        found, unknown = self.snapshots(tty, {"old": shell})
        self.assertEqual((how(found), unknown), ([clone.format("old")], []))
        self.assertEqual(found[0]["only"], "if its storage can copy a snapshot")
        self.assertEqual(found[0]["needs"], [
            "VM.Clone", "Datastore.AllocateSpace on /storage/disks",
            "VM.Allocate, VM.PowerMgmt, VM.Console on a new guest"])
        self.assertEqual(self.snapshots(tty, {"old": tty}), ([], []))
        self.assertEqual(self.snapshots(tty, {}), ([], []))
        # The way with the settings of now is another one.
        self.assertIn("once somebody stops it", self.snapshots(shell, {"old": tty})[0][-1]["only"])
        self.assertEqual(how(self.snapshots(shell, {"old": shell})[0])[-1], clone.format("old"))
        # If the account can change the copy, both are fine.
        found = self.snapshots(tty, {"old": tty}, new=[*self.OPENS, "VM.Config.Options"])[0]
        self.assertEqual(how(found), [clone.format("old")])
        # A new snapshot has the settings of now.
        for now, count in ((shell, 1), (tty, 0)):
            found = self.snapshots(now, {}, mine=["VM.Clone", "VM.Snapshot"])[0]
            self.assertEqual([step for step in how(found) if "clone a" in step],
                             ["clone a snapshot of it as a new guest and open that"] * count)
        # Of several, it takes one that opens, the newest first. A guest that is off has them too.
        for then, want in (({"a": shell, "b": tty}, "a"), ({"a": shell, "b": shell}, "b")):
            for state in ("running", "stopped"):
                found = self.snapshots(tty, then, guest={"status": state})[0]
                self.assertEqual(how(found), [clone.format(want)])
        self.assertEqual(self.snapshots(tty, {"old": {**shell, "snapstate": "prepare"}})[0], [])
        self.assertEqual(self.snapshots(tty, {"old": shell}, mine=["VM.Backup"])[0], [])

    def test_what_a_snapshot_needs(self):
        """Its networks and folders count, and not those of now."""
        net = {"cmode": "shell", "net0": "name=eth0,bridge=vmbr1"}
        box, folder = {"cmode": "shell"}, {"cmode": "shell", "mp0": "/srv,mp=/srv"}
        use = {"paths": {"/sdn/zones/localnetwork/vmbr1": ["SDN.Use"]}}
        for now, then, more, count in (
            (box, net, {}, 0), (box, net, use, 1), (net, box, {}, 1),
            (box, folder, {}, 0), (folder, box, {}, 1),
        ):
            found = [step for step in self.snapshots(now, {"old": then}, **more)[0]
                     if "snapshot" in step["how"]]
            self.assertEqual(len(found), count, (now, then))
            self.assertEqual("SDN.Use" in str(found), more == use)
        # The agent of a virtual machine that is running with a chip that nobody can copy now
        chip, new = {"tpmstate0": "disks:x"}, ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        for then, count in (({"agent": 1}, 1), ({"agent": 0}, 0)):
            found = self.snapshots(chip, {"old": then}, new=new, kind="qemu")[0]
            self.assertEqual(len(found), count)

    def test_a_snapshot_that_it_cannot_read(self):
        root = {"rootfs": "own:subvol-100-disk-0"}  # in a storage that it does not see
        shell, tty = {"cmode": "shell", **root}, {"cmode": "tty", **root}
        errors = quenvelt.Refused(500, "x"), quenvelt.Refused(403, "x"), quenvelt.NoAnswer("late")
        for error in errors:
            found, unknown = self.snapshots(shell, {"old": error})
            self.assertIn(quenvelt.SAME_AS_NOW, found[-1]["only"])
            self.assertTrue(unknown[0].startswith("its snapshot old could not be read ("))
            found, unknown = self.snapshots(tty, {"old": error})
            self.assertEqual((found, len(unknown)), ([], 1))
            found, unknown = self.snapshots(shell, {}, **{self.SNAPS: error})
            self.assertTrue(unknown[0].startswith("its snapshots could not be read ("))
            self.assertIn("once", found[0]["only"])
        # It only reads so many of them.
        many = {f"s{number}": tty for number in range(8)}
        found, unknown = self.snapshots(tty, {"first": shell, **many})
        self.assertEqual((found, unknown), ([], ["3 older snapshots of it were not read"]))
        many = {f"s{number}": tty for number in range(6)}
        found, unknown = self.snapshots(tty, {"first": shell, **many})
        self.assertEqual((found, unknown), ([], ["an older snapshot of it was not read"]))
        # The newest one of every guest does not count.
        with mock.patch.object(quenvelt, "OLDER_IN_ALL", 0):
            found = self.snapshots(tty, {"a": tty, "b": shell})[0]
            self.assertIn("clone its snapshot b", found[0]["how"])
            found, unknown = self.snapshots(tty, {"a": shell, "b": tty})
            self.assertEqual((found, unknown), ([], ["an older snapshot of it was not read"]))
        # Another way is as good, so it does not ask at all.
        asked = {self.SNAPS: AssertionError("not needed")}
        found = self.snapshots(shell, {}, mine=["VM.Clone", "VM.Snapshot"], **asked)[0]
        self.assertEqual(found[0]["only"], "if its storage can copy a snapshot")

    def back(self, now, then, mine, kind="lxc", store="lvmthin", status="running", **more):
        """The same, but it goes back to a snapshot instead of making a copy."""
        paths = {"/storage/disks": [AUDIT]} if store else {}
        given = {"guest": {"status": status}, "paths": paths, "version": "9.3.1", **more}
        with mock.patch.dict(DISKS, type=store):
            return self.snapshots(now, then, mine, (), kind, **given)

    def test_go_back_to_a_snapshot(self):
        """This brings back the settings of that time, which may let it in."""
        shell, tty = ({"cmode": name, "rootfs": "disks:x-100"} for name in ("shell", "tty"))
        want = "go back to its snapshot {} and start it, which loses everything newer, and {}"
        opens = "open its console, which is a root shell"
        # With this one, it does not have to read the others.
        found = self.back(tty, {"old": AssertionError("not needed"), "new": shell},
                          ["VM.Snapshot.Rollback", "VM.PowerMgmt", "VM.Console"])[0]
        self.assertEqual(how(found), [want.format("new", opens)])
        right, other, power = "VM.Snapshot.Rollback", "VM.Snapshot", "VM.PowerMgmt"
        for mine in ([right], [other], [right, other]):
            found, unknown = self.back(tty, {"old": shell}, ["VM.Console", *mine])
            self.assertEqual((how(found), unknown), ([want.format("old", opens)], []))
            self.assertEqual(found[0]["needs"], [mine[0], "VM.Console"])
            self.assertNotIn("only", found[0])
        console = ["VM.Console", right]
        for then in ({"old": tty}, {}, {"old": {**shell, "snapstate": "prepare"}}):
            self.assertEqual(self.back(tty, then, console), ([], []))
        # It does not ask if this cannot help.
        asked = {self.SNAPS: AssertionError("not needed")}
        for now, mine in ((tty, ["VM.Console"]), (tty, [right]), (shell, console)):
            self.back(now, {}, mine, **asked)
        self.assertEqual(self.back(tty, {}, console, **{
            self.SNAPS: quenvelt.NoAnswer("x")}), ([], ["its snapshots could not be read (x)"]))
        broken = {"old": quenvelt.Refused(500, "x")}
        self.assertIn("its snapshot old could not be read", self.back(tty, broken, console)[1][0])
        for state in ({"template": 1}, {"template": 1, "status": "stopped"}):
            self.assertEqual(self.back(tty, {"old": shell}, console, guest=state)[0], [])
        found = self.back(tty, {"old": shell}, console, guest={"lock": "backup"})[0]
        self.assertEqual(found[0]["only"], "once it is not locked any more (backup)")
        # The start takes a right in newer versions, except if the guest runs before as well.
        old = [("qemu-server", "9.1.12"), ("pve-container", "6.1.14")]
        old = {"/nodes/one/apt/versions": [
            {"Package": name, "OldVersion": version, "CurrentState": "Installed"}
            for name, version in old]}
        off = "once somebody starts it"
        for version, status, more, only in (
            ("8.4.1", "running", {}, None), ("8.4.1", "stopped", {}, None),
            ("9.3.1", "running", {}, None), ("9.3.1", "stopped", {}, off),
            ("9.2.30", "running", old, off), ("9.2.30", "stopped", old, off),
            ("9.2.30", "running", {}, "with pve-container before 6.1.12 or from 6.1.21 on"),
            ("9.2.30", "stopped", {}, "with pve-container older than 6.1.12"),
        ):
            given = {"version": version, "status": status, **more}
            if more:
                given["paths"] = {"/storage/disks": [AUDIT], "/nodes/one": ["Sys.Audit"]}
            found = self.back(tty, {"old": shell}, console, **given)[0]
            self.assertEqual((how(found), found[0].get("only")),
                             ([want.format("old", opens)], only), (version, status))
            found = self.back(tty, {"old": shell}, [*console, power], **given)[0]
            self.assertEqual(power in found[0]["needs"], only is not None)
            self.assertNotIn("only", found[0])

    def test_go_back_with_a_virtual_machine(self):
        disk = {"scsi0": "disks:vm-100-disk-0"}
        off, on = {"agent": 0, "ostype": "win10", **disk}, {"agent": 1, "ostype": "win10", **disk}
        right, want = "VM.Snapshot.Rollback", "go back to its snapshot old"
        runs = "run commands or set a password as root or SYSTEM with the guest agent"
        found = self.back(off, {"old": on}, [AGENT_RIGHT, right], "qemu")[0]
        start = f"{want} and start it, which loses everything newer, and"
        self.assertEqual(how(found), [f"{start} {runs}"])
        self.assertEqual(found[0]["only"], "if the agent runs in the guest and allows it")
        found = self.back(off, {"old": on}, ["VM.GuestAgent.FileRead", right], "qemu")[0]
        self.assertTrue(found[0]["reads"])
        # What the agent says now does not count for that time.
        late = {"/nodes/one/qemu/100/agent/info": quenvelt.Refused(500, "agent is not running")}
        found = self.back(on, {"old": on}, [AGENT_RIGHT, right], "qemu", **late)[0]
        self.assertEqual([step["only"].startswith("once") for step in found], [True, False])
        # With its memory, it goes on from there and does not start.
        linux, saved = {**off, "ostype": "l26"}, {"vmstate": "disks:vm-100-state-old"}
        for ram in ({}, saved):
            found = self.back(off, {"old": {**linux, **ram}}, ["VM.Console", right], "qemu")[0]
            begin = f"{want}, which" if ram else f"{want} and start it, which"
            keys = "press Ctrl+Alt+Del on its console and " if ram else ""
            self.assertEqual(how(found), [f"{begin} loses everything newer, and {keys}start a root "
                                          "shell from its boot menu"])
            self.assertEqual("Ctrl+Alt+Del" in found[0]["only"], bool(ram))
            for version, power, count in (("8.4.1", [], 1), ("9.3.1", [], 0),
                                          ("9.3.1", ["VM.PowerMgmt"], 1)):
                found = self.back(off, {"old": {**on, **ram}}, [AGENT_RIGHT, right, *power],
                                  "qemu", status="stopped", version=version)[0]
                sure = [step for step in found if "once" not in step["only"]]
                self.assertEqual(len(sure), count, (ram, version, power))
                for step in sure:
                    self.assertEqual("VM.PowerMgmt" in step["needs"], bool(power))
        # Nobody knows if the server has the version that asks for a right to start it.
        for version in ("9.1.0", "9.2.1"):
            found = self.back(off, {"old": {**on, **saved}}, [AGENT_RIGHT, right], "qemu",
                              status="stopped", version=version)[0]
            self.assertTrue(found[0]["only"].startswith("with qemu-server older than 9.2.16 and"))
        # Cloud-init, which the guest does not have any more
        drive = {**linux, "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        mine = ["VM.Config.Cloudinit", "VM.PowerMgmt", right]
        found = self.back(linux, {"old": drive}, mine, "qemu")[0]
        self.assertEqual(found[0]["how"], f"{want} and start it, which loses everything newer, and "
                                          "set a new password or SSH key with cloud-init and "
                                          "restart it")

    def test_go_back_further(self):
        """Some storages only go back to the newest snapshot."""
        shell, tty = ({"cmode": name, "rootfs": "disks:x-100"} for name in ("shell", "tty"))
        then, right = {"first": shell, "second": tty}, "VM.Snapshot.Rollback"
        doubt = "if no newer snapshot of its disks is in the way"
        for version, store, only in (
            ("9.3.1", "lvmthin", None), ("9.3.1", "rbd", None), ("9.3.1", "btrfs", None),
            ("9.3.1", "zfspool", False), ("9.3.1", "zfs", False), ("9.3.1", "lvm", False),
            ("8.4.1", "zfspool", False), ("8.4.1", "nfs", None), ("9.3.1", "nfs", doubt),
            ("9.3.1", "other", doubt), ("9.3.1", None, doubt),
        ):
            found = self.back(tty, then, ["VM.Console", right], store=store, version=version)[0]
            self.assertEqual([step.get("only") for step in found],
                             [] if only is False else [only], (version, store))
            self.assertEqual(len(self.back(tty, {"old": shell}, ["VM.Console", right], store=store,
                                           version=version)[0]), 1)
            # Who may delete the newer ones does so.
            found = self.back(tty, then, ["VM.Console", "VM.Snapshot"], store=store,
                              version=version)[0]
            first = "delete its snapshots after first, go back to this one"
            self.assertEqual(found[0]["how"].startswith(first), only is not None)
            self.assertNotIn("only", found[0])
            self.assertEqual(found[0]["needs"], ["VM.Snapshot", "VM.Console"])

    def test_go_back_to_the_disks_of_before(self):
        """Only a snapshot of the same disks can be in the way of an older one."""
        doubt = "if no newer snapshot of its disks is in the way"
        moved = {"cmode": "tty", "rootfs": "disks:x-101"}
        shell = {"cmode": "shell", "rootfs": "disks:x-100"}
        fails = quenvelt.Refused(500, "x")
        same, broken = {**moved, "mp0": "disks:x-100,mp=/old"}, {"snapstate": "delete"}
        for newer, only in (
            ([moved], None), ([moved, moved], None), ([same], False), ([moved, same], False),
            ([fails], doubt), ([fails, moved], doubt), ([fails, same], False),
            ([{**moved, **broken}], None), ([{**same, **broken}], False),
        ):
            for store in ("zfspool", "lvm"):
                then = {"old": shell, **{f"n{place}": new for place, new in enumerate(newer)}}
                found = self.back(moved, then, ["VM.Console", "VM.Snapshot.Rollback"], store=store)
                self.assertEqual([step.get("only") for step in found[0]],
                                 [] if only is False else [only], newer)
                self.assertEqual("could not be read" in str(found[1]), fails in newer)
        # Of two disks, one is enough.
        both = {**shell, "mp0": "disks:x-102,mp=/data"}
        for data, count in (("disks:x-102,mp=/data", 0), ("disks:x-103,mp=/data", 1)):
            found = self.back(moved, {"old": both, "new": {**moved, "mp0": data}},
                              ["VM.Console", "VM.Snapshot.Rollback"], store="zfspool")[0]
            self.assertEqual(len(found), count, data)

    def test_which_snapshot_is_the_newest(self):
        """The times can be the same, or wrong."""
        def names(*snapshots):
            made = [{"name": name, **({"snaptime": when} if when else {}),
                     **({"parent": parent} if parent else {})} for name, when, parent in snapshots]
            return "".join(entry["name"] for entry in quenvelt.newest_first(made))

        for times in ((1, 2, 3), (5, 5, 5), (9, 5, 1), (None, None, None), ("9", "7", "8")):
            line = [(name, when, parent) for name, when, parent in zip("abc", times, " ab")]
            for order in itertools.permutations(line):
                self.assertEqual(names(*order), "cba", times)
        # Two that come from the same one, and one whose parent is gone
        self.assertEqual(names(("a", 1, None), ("b", 5, "a"), ("c", 3, "a"), ("d", 4, "x")), "bdca")
        self.assertEqual(sorted(names(("a", 1, "b"), ("b", 1, "a"))), ["a", "b"])
        self.assertEqual(names(), "")

    def test_restart_it_with_a_snapshot(self):
        """Older versions stop and start a guest for this without another right."""
        shell, tty = ({"cmode": name, "rootfs": "disks:x-100"} for name in ("shell", "tty"))
        mine = ["VM.Console", "VM.Config.Options", "VM.Snapshot"]
        switch = "switch its console to a root shell"
        for version, status, only in (
            ("8.4.1", "running", None), ("8.4.1", "stopped", None),
            ("9.3.1", "running", quenvelt.LATER), ("9.3.1", "stopped", "once somebody starts it"),
            ("9.2.1", "running", "with pve-container older than 6.1.12"),
        ):
            found = self.back(tty, {}, mine, version=version, status=status)[0]
            self.assertEqual(found[-1].get("only"), only)
            if not only:
                self.assertEqual(found[-1], {"how": f"{switch} and restart it with a snapshot",
                                             "needs": mine})
            found = self.back(shell, {}, mine[::2], version=version, status="stopped")[0]
            self.assertEqual(found[-1]["how"], "open its console, which is a root shell" if
                             version == "9.3.1" else
                             "start it with a snapshot and open its console, which is a root shell")
        # A virtual machine that runs can always start again, but only with the settings of now.
        now = {"agent": 0, "ostype": "l26", "scsi0": "disks:vm-100-disk-0"}
        for version in ("8.4.1", "9.3.1"):
            found = self.back(now, {}, ["VM.Console", "VM.Snapshot"], "qemu", version=version)[0]
            self.assertEqual(how(found)[-1],
                             "restart it with a snapshot and start a root shell from its boot menu")
            self.assertEqual(found[-1]["needs"], ["VM.Console", "VM.Snapshot"])
            self.assertEqual(found[-1]["only"], quenvelt.has_open_menu(now))
            mine = [AGENT_RIGHT, "VM.Config.Options", "VM.Snapshot"]
            found = self.back(now, {}, mine, "qemu", version=version)[0]
            self.assertEqual(quenvelt.LATER in found[-1]["only"], version == "9.3.1")
        # Not every storage has snapshots.
        for store, volume, only in (
            ("lvmthin", "disks:vm-100-disk-0", None), ("dir", "disks:100/x.raw", False),
            ("dir", "disks:100/x.qcow2", None), ("lvm", "disks:vm-100-disk-0", False),
            ("lvm", "disks:vm-100-disk-0.qcow2", None), ("iscsi", "disks:0.0.1.x", False),
            ("other", "disks:x", quenvelt.TAKES_SNAPSHOTS), ("btrfs", "disks:100/x.raw", None),
            ("dir", "/dev/sdb", False), (None, "disks:x", quenvelt.TAKES_SNAPSHOTS),
        ):
            config = {**now, "scsi0": f"{volume},size=8G", "ide2": "none,media=cdrom"}
            found = self.back(config, {}, ["VM.Console", "VM.Snapshot"], "qemu", store=store)[0]
            self.assertEqual("with a snapshot" in str(found), only is not False, (store, volume))
            if only:
                self.assertIn(only, found[-1]["only"])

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
        found = self.copy(["VM.Clone"], {"agent": 1, "tpmstate0": "disks:x"}, "qemu", new=new)
        self.assertIn("once somebody stops it", found[0]["only"])

    def test_devices_of_the_node(self):
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        use = ["Mapping.Use"]
        for setting, path in (
            ({"usb0": "spice"}, None),
            ({"usb0": "host=spice,usb3=1"}, None),
            ({"rng0": "source=/dev/urandom,max_bytes=1024"}, None),
            ({"rng0": "/dev/urandom"}, None),
            ({"usbx": "host=1-2"}, None),
            ({"usb0": "host=1-2"}, "/mapping/usb/1-2"),
            ({"hostpci0": "0000:01:00.0,pcie=1"}, "/mapping/pci/0000:01:00.0"),
            ({"usb1": "mapping=key,usb3=1"}, "/mapping/usb/key"),
            ({"hostpci0": "mapping=card,pcie=1"}, "/mapping/pci/card"),
            ({"rng0": "source=/dev/hwrng"}, "/mapping/hwrng"),
            ({"rng0": "/dev/hwrng"}, "/mapping/hwrng"),
            ({"virtiofs0": "share,cache=auto"}, "/mapping/dir/share"),
            ({"virtiofs0": "dirid=share"}, "/mapping/dir/share"),
        ):
            config = {"agent": 1, **setting}
            for how_to in ("VM.Clone", "VM.Backup"):
                found = self.copy([how_to], config, "qemu", new=new)
                self.assertEqual(len(found), 0 if path else 1, setting)
                if path:
                    found = self.copy([how_to], config, "qemu", new=new, paths={path: use})
                    real = "mapping" not in str(setting) and path.count("/") == 3
                    real = real and "dir" not in path  # only root may use a real device
                    needs = [need for step in found for need in step["needs"]]
                    self.assertEqual(f"Mapping.Use on {path}" in needs, not real, setting)

    def test_a_restore_replaces_devices(self):
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT, "VM.Config.HWType"]
        stick, noise = {"usb0": "host=1234:5678,usb3=1"}, {"rng0": "source=/dev/hwrng"}
        given = {"kind": "qemu", "new": new}
        for setting, words in (
            (stick, "usb0=spice"),
            ({"usb1": "mapping=key"}, "usb1=spice"),
            (noise, "rng0=/dev/urandom"),
            ({**stick, **noise}, "rng0=/dev/urandom and usb0=spice"),
        ):
            config = {"agent": 1, **setting}
            self.assertEqual(self.copy(["VM.Clone"], config, **given), [])
            found = self.copy(["VM.Backup"], config, **given)
            want = f"back it up, restore it with {words} as a new guest and open that"
            self.assertEqual(how(found), [want])
            self.assertIn("VM.Config.HWType", found[0]["needs"][-1])
            found = self.copy(["VM.Backup"], config, kind="qemu", new=[ADMIN])
            self.assertEqual(found[0]["needs"][-1], "Permissions.Modify on a new guest")
            self.assertEqual(self.copy(["VM.Backup"], {**config, "hostpci0": "x"}, **given), [])
        given["guest"] = {"template": 1}
        found = self.copy(["VM.Backup"], {"agent": 1, **stick}, **given)
        self.assertIn("restore it with usb0=spice and template=0 as", found[0]["how"])

    def test_storage_of_another_node(self):
        store = {"content": {"images"}, "rights": set(SPACE), "nodes": {"one"}}
        self.assertTrue(quenvelt.storage_for({"d": store}, "one", "images"))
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

    def test_nothing_takes_the_rights(self):
        """An entry on /vms can take away what a pool gives. A guest in a pool shows if not."""
        pool = {"/pool/lab": ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]}
        given = {"config": {}, "paths": pool}
        unsure = self.copy(["VM.Backup"], **given)[0]["only"]
        self.assertEqual(unsure, quenvelt.NO_DENIAL)
        sees = self.copy(["VM.Backup", *pool["/pool/lab"]], {"unprivileged": 1}, paths=pool,
                         guest={"pool": "lab"})
        self.assertFalse([step for step in sees if quenvelt.NO_DENIAL in step.get("only", "")])
        # This guest has exactly the rights of its pool, or one less.
        whole = [*pool["/pool/lab"], "VM.Audit", "VM.Backup"]
        for mine, count in ((whole, 0), (whole[1:], 1)):
            found = self.copy(mine, {"unprivileged": 1}, paths={"/pool/lab": whole},
                              guest={"pool": "lab"})
            copies = [step["only"] for step in found if quenvelt.NO_DENIAL in step.get("only", "")]
            self.assertEqual(len(copies), count)
        self.assertNotIn("only", self.copy(["VM.Backup"], new=["VM.Audit"], **given)[0])

    def test_a_pool_that_is_not_listed(self):
        mine = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        found = self.copy(["VM.Backup"], {}, inherited={"/pool": mine})
        want = "back it up, restore it as a new guest in a pool and open that"
        self.assertEqual(how(found), [want])
        self.assertEqual(found[0]["only"], f"{quenvelt.KNOWS_POOL} and {quenvelt.NO_DENIAL}")
        # Now it would see the pools, and there is none.
        mine.append("Pool.Audit")
        self.assertEqual(self.copy(["VM.Backup"], {}, inherited={"/pool": mine}), [])
        mine.append("Pool.Allocate")  # but it can make one
        for there in (mine, mine[:4] + mine[-1:]):  # also if it does not see the pools
            found = self.copy(["VM.Backup"], {}, inherited={"/pool": there})
            want = "back it up, restore it as a new guest in a new pool and open that"
            self.assertEqual(how(found), [want])
            self.assertEqual(found[0]["only"], quenvelt.NO_DENIAL)
            self.assertIn("Pool.Allocate, VM.Allocate, VM.PowerMgmt", found[0]["needs"][-1])
            self.assertTrue(found[0]["needs"][-1].endswith("on a new guest in a new pool"))

    def move(self, privs, pool, config=None, kind="qemu", **more):
        paths = {"/pool/lab": pool, **more.pop("paths", {})}
        return self.ways(privs, config or {"agent": 1}, kind, paths, **more)

    def test_move_a_guest_that_is_suspended(self):
        """It can resume it with a right that it only has in the pool."""
        config = {"ostype": "l26", "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        off, waits = {"status": "stopped", "lock": "suspended"}, "once somebody resumes it, "
        reset = "set a new password or SSH key with cloud-init"
        pool = ["Pool.Allocate", "Pool.Audit", "VM.Config.Cloudinit"]
        for own, there, how_to, only in (
            ([], ["VM.PowerMgmt"], f"resume it, {reset} and restart it", CLOUD),
            (["VM.PowerMgmt"], [], f"resume it, {reset} and restart it", CLOUD),
            ([], [], reset, f"{waits}as it is suspended and {CLOUD} and {quenvelt.LATER}"),
        ):
            found = self.move(["VM.Allocate", *own], [*pool, *there], {**config, **off}, guest=off,
                              inherited={"/pool": ["Pool.Audit"]})
            self.assertEqual([(step["how"], step.get("only")) for step in found],
                             [(f"move it into the pool lab and {how_to}", only)])
            self.assertEqual("VM.PowerMgmt on /pool/lab" in found[0]["needs"], bool(there))

    def test_move_a_guest_into_a_pool(self):
        pool = ["Pool.Allocate", "Pool.Audit", AGENT_RIGHT]
        found = self.move(["VM.Allocate"], pool)
        run = "run commands or set a password as root or SYSTEM with the guest agent"
        self.assertEqual(how(found), [f"move it into the pool lab and {run}"])
        own = f"{AGENT_RIGHT} on /pool/lab"
        self.assertEqual(found[0]["needs"], ["VM.Allocate", "Pool.Allocate on /pool/lab", own])
        self.assertEqual(
            found[0]["only"],
            "if it is in no other pool and if the agent runs in the guest and allows it",
        )
        sees = {"inherited": {"/pool": ["Pool.Audit"]}}
        self.assertNotIn("pool", self.move(["VM.Allocate"], pool, **sees)[0]["only"])
        self.assertEqual(self.move([], pool), [])
        self.assertEqual(self.move(["VM.Allocate"], pool[1:]), [])
        self.assertEqual(self.move(["VM.Allocate"], [*pool[:2], "VM.GuestAgent.FileRead"]), [])
        found = self.move(["VM.Allocate"], ["Pool.Allocate", ADMIN])
        self.assertIn("give itself every right on it", found[0]["how"])
        self.assertIn(f"{ADMIN} on /pool/lab", found[0]["needs"])
        # What it has on the guest anyway does not come from the pool.
        privs = ["VM.Console", "VM.Config.Options"]
        found = self.move(["VM.Allocate", "VM.Console"], [*pool[:2], *privs], {"a": 1}, "lxc")
        self.assertIn("VM.Console", found[0]["needs"])
        self.assertIn("VM.Config.Options on /pool/lab", found[0]["needs"])
        # There is no need to move a guest that it can take over where it is.
        self.assertNotIn("move", str(self.move(["VM.Allocate", AGENT_RIGHT], pool)))

    def test_move_a_guest_into_a_new_pool(self):
        every = ["Pool.Allocate", AGENT_RIGHT]
        there = {"inherited": {"/pool": every}, "paths": {"/pool": every}}
        found = self.ways(["VM.Allocate"], {"agent": 1}, **there)
        run = "run commands or set a password as root or SYSTEM with the guest agent"
        self.assertEqual(how(found), [f"move it into a new pool and {run}"])
        want = ["VM.Allocate", "Pool.Allocate on /pool", f"{AGENT_RIGHT} on /pool"]
        self.assertEqual(found[0]["needs"], want)
        home = {"guest": {"pool": "home"}}
        found = self.ways(["VM.Allocate"], {"agent": 1}, **there, **home)
        self.assertIn("Pool.Allocate on /pool/home", found[0]["needs"])
        at_home = {**there, "paths": {"/pool": every, "/pool/home": [AGENT_RIGHT]}}
        self.assertEqual(self.ways(["VM.Allocate"], {"agent": 1}, **at_home, **home), [])
        # An entry on /pool that does not go down leaves what comes from / for a new pool.
        there["paths"] = {"/pool": ["Pool.Audit"]}
        want = ["VM.Allocate", "Pool.Allocate on the new pool", f"{AGENT_RIGHT} on the new pool"]
        self.assertEqual(self.ways(["VM.Allocate"], {"agent": 1}, **there)[0]["needs"], want)
        every.pop(0)
        there["paths"] = {"/pool": every}
        self.assertEqual(self.ways(["VM.Allocate"], {"agent": 1}, **there), [])

    def test_a_right_that_it_only_has_above_the_pool(self):
        """Permissions.Modify on /pool may not go down, but it can change that."""
        roles = {"All": [ADMIN], "Pools": ["Pool.Allocate", "Pool.Audit"],
                 "Move": ["VM.Allocate", "VM.Audit"], "See": ["Sys.Audit"]}
        for path, sees in (("/pool", 0), ("/pool", 1), ("/pool/lab", 0), ("/pool/lab", 1)):
            acl = [entry("bob@pve", "All", path, 0), entry("bob@pve", "Pools", path),
                   entry("bob@pve", "Move", "/vms/100")]
            acl += [entry("bob@pve", "See", "/access")] * sees
            fake = Cluster("bob@pve", acl, roles, pools={"lab": []}, **{
                "/pools": [{"poolid": "lab"}], "/cluster/resources": [guest(100)],
                "/nodes/one/qemu/100/config": {"agent": 0, "ostype": "l26"}})
            ways = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            self.assertEqual(how(ways), [
                "move it into the pool lab and give itself every right on it"])
            self.assertEqual(ways[0]["needs"], [
                "VM.Allocate", "Pool.Allocate on /pool/lab", f"{ADMIN} on {path}"])

    def test_move_a_guest_out_of_a_pool(self):
        pool = ["Pool.Allocate", "Pool.Audit", AGENT_RIGHT]
        for home, count in ((["Pool.Audit"], 0), (["Pool.Audit", "Pool.Allocate"], 1)):
            given = {"paths": {"/pool/home": home}, "guest": {"pool": "home"}}
            found = self.move(["VM.Allocate"], pool, **given)
            self.assertEqual(len(found), count)
        self.assertIn("Pool.Allocate on /pool/home", found[0]["needs"])
        self.assertEqual(self.move(["VM.Allocate"], pool, guest={"pool": "lab"}), [])
        # The rights that come from the old pool are lost.
        given["paths"]["/pool/home"].append("VM.Console")
        mine = ["VM.Allocate", "VM.Console"]
        there = [*pool[:2], "VM.Config.Options"]
        self.assertNotIn("VM.Console", str(self.move(mine, there, {}, "lxc", **given)))
        given["version"] = "8.4.1"
        self.assertEqual(self.move(mine, there, {}, "lxc", **given), [])

    def test_a_guest_with_less_rights_than_the_others(self):
        """The entry of the guest itself counts after it left its pool, not the one of all."""
        pool = ["Pool.Allocate", "Pool.Audit"]
        given = {"paths": {"/pool/home": pool}, "guest": {"pool": "home"}, "new": [AGENT_RIGHT]}
        self.assertEqual(self.move(["VM.Allocate"], pool, **given), [])
        given["new"] = []
        found = self.move(["VM.Allocate"], [*pool, AGENT_RIGHT], **given)
        self.assertEqual(len(found), 1)

    def test_many_pools(self):
        """It looks at a guest once for all pools where it has the same rights."""
        some = {"b": ["VM.Allocate", "Pool.Allocate"], "c": ["VM.Allocate", "Pool.Audit"]}

        def place(name, rights, needs=("VM.Allocate",), known=None):
            rights = frozenset(rights)
            return quenvelt.Place(f"as {name}", name, rights, list(needs), known, False, rights)

        places = [place("a", ["VM.Allocate"]), place("b1", some["b"]), place("c1", some["c"]),
                  place("b2", some["b"][::-1]), place("b3", some["b"], known="if x"),
                  place("c2", some["c"]), place("b4", some["b"], needs=("Pool.Allocate",))]
        found = [place.name for place in quenvelt.without_repeats(places)]
        self.assertEqual(found, ["a", "b1", "c1", "b3", "b4"])  # the first ones, in this order

    def test_a_pool_that_does_not_help(self):
        self.assertEqual(self.move(["VM.Allocate"], ["Pool.Allocate", "Pool.Audit"]), [])

    def test_every_right_on_the_copy(self):
        found = self.copy(["VM.Backup"], self.BOX, new=[ADMIN])
        self.assertEqual(found[0]["needs"][-1], "Permissions.Modify on a new guest")
        self.assertEqual(len(self.copy(["VM.Clone"], {}, new=[ADMIN])), 1)
        folder = {"mp0": "/srv,mp=/srv"}
        self.assertEqual(len(self.copy(["VM.Backup"], folder, new=[ADMIN])), 1)

    def test_the_way_with_the_fewest_conditions_opens_the_copy(self):
        config = {"agent": 0, "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit"]
        for rights in (new, [ADMIN]):
            found = self.copy(["VM.Clone"], config, "qemu", new=rights)
            self.assertEqual(quenvelt.rank(found[0]), (0, 1))

    def test_first_storage_with_the_right(self):
        stores = (BACKUPS, {**DISKS, "storage": "a"}, DISKS)
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        found = self.copy(["VM.Backup"], {}, new=new, stores=stores)
        self.assertIn("Datastore.AllocateSpace on /storage/disks", found[0]["needs"])

    def test_network_of_another_zone(self):
        net = {"unprivileged": 1, "net0": "name=eth0,bridge=office"}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        paths = {"/sdn/zones/campus/office": ["SDN.Use"]}
        given = {"/cluster/sdn/vnets": [{"vnet": "office", "zone": "campus"}]}
        self.assertEqual(len(self.copy(["VM.Clone"], net, new=new, paths=paths, **given)), 1)
        # The network has a name in the rights, also if the account may not list networks.
        self.assertEqual(len(self.copy(["VM.Clone"], net, new=new, paths=paths)), 1)
        self.assertEqual(self.copy(["VM.Clone"], net, new=new), [])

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
        paths = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE, **pool}
        for others, status in (([], None), (["VM.Audit"], "deleted")):
            report = self.examine(
                paths, {}, new=others, stores=[BACKUPS, DISKS], **{listed: backups}
            )
            other = report["guests"][1]
            self.assertEqual((other["id"], other["type"], other["status"]), (300, "lxc", status))
            want = ["restore its backup as a new guest in the pool p and open that"]
            self.assertEqual(how(other["ways"]), want)
            unsure = [] if others else [quenvelt.NO_DENIAL]  # see test_nothing_takes_the_rights
            only = quenvelt.also(*unsure, quenvelt.UNREAD)
            self.assertEqual(other["ways"][0]["only"], only)
        orphan = {"volid": "bk:backup/old.tar"}
        given = {"stores": [BACKUPS, DISKS], listed: [*backups, orphan]}
        config = {"cmode": "shell"}  # 100 would be easy to open, but this is not its backup
        report = self.examine(paths, config, "lxc", **given)
        self.assertEqual(report["guests"][0]["ways"], [])
        self.assertEqual(len(report["guests"][1]["ways"]), 1)
        self.assertEqual(len(self.examine(paths, {}, **given)["guests"]), 2)
        paths["/storage/bk"] = SPACE  # then the server does not list the backup
        report = self.examine(paths, {}, stores=[BACKUPS, DISKS], **{listed: backups})
        self.assertEqual(len(report["guests"]), 1)
        paths["/vms/300"] = ["VM.Backup"]
        report = self.examine(paths, {}, stores=[BACKUPS, DISKS], **{listed: backups})
        needs = report["guests"][1]["ways"][0]["needs"]
        self.assertEqual(needs[:2], ["VM.Backup", "Datastore.AllocateSpace on /storage/bk"])
        gone = {"stores": [BACKUPS, DISKS], listed: backups, "/cluster/nextid": "300"}
        found = self.examine(paths, {}, **gone)["guests"][1]["ways"]
        self.assertEqual(how(found), want)  # nobody can back it up any more
        self.assertEqual(found[0]["needs"], needs)
        del paths["/vms/300"]
        paths["/storage/bk"] = WHOLE_STORAGE
        report = self.examine(paths, {}, stores=[BACKUPS, DISKS], **{listed: backups})
        self.assertIn("Datastore.Allocate on /storage/bk", report["guests"][1]["ways"][0]["needs"])

    def test_a_copy_with_the_only_number_that_it_may_use(self):
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Network"]
        paths = {"/vms/100": ["VM.Backup"], "/vms/300": new, "/storage/bk": SPACE,
                 "/storage/disks": SPACE}
        given = {"stores": [BACKUPS, DISKS], "/nodes/one/storage/bk/content?backup": []}
        config = {"ostype": "other", "scsi0": "x:vm-100-disk-0"}
        for version in ("8.4.1", "9.3.1"):
            given["/version"] = {"version": version}
            report = self.examine(paths, config, **given, **{"/cluster/nextid": "300"})
            ways = report["guests"][0]["ways"]
            self.assertEqual(how(ways), ["back it up, restore it as the new guest 300 and open "
                                         "that"])
            self.assertTrue(ways[0]["needs"][-1].endswith("on the new guest 300"))
            # The same goes for the backup of the guest that had this number.
            notes = [note for note in report["notes"] if "knows the name of the backup" in note]
            self.assertEqual(len(notes), 1)
            self.assertIn("restore it as the new guest 300 and open it", notes[0])
            self.assertTrue(notes[0].endswith("This works for guests that were deleted"))
            for rights in (new[1:], [*new, "VM.Backup"]):  # it would see that backup
                report = self.examine({**paths, "/vms/300": rights}, config, **given,
                                      **{"/cluster/nextid": "300"})
                self.assertNotIn("knows the name of the backup", str(report["notes"]))
            # Without space in the storage of the backups, it would not see it.
            more = {**paths, "/storage/bk": [AUDIT], "/vms/300": [*new, "VM.Backup"]}
            report = self.examine(more, config, **given, **{"/cluster/nextid": "300"})
            self.assertIn("knows the name of the backup", str(report["notes"]))
            # It sees all backups in one storage, but maybe not in another one.
            other = {**BACKUPS, "storage": "b2"}
            for mine, all_of_them in ((SPACE, False), (WHOLE_STORAGE, True), ([ADMIN], True)):
                for stores in ([BACKUPS, other, DISKS], [other, BACKUPS, DISKS]):
                    more = {**paths, "/storage/bk": mine, "/storage/b2": WHOLE_STORAGE}
                    report = self.examine(more, config, **{
                        **given, "stores": stores, "/cluster/nextid": "300",
                        "/nodes/one/storage/b2/content?backup": []})
                    self.assertEqual("knows the name of the backup" in str(report["notes"]),
                                     not all_of_them, (mine, version))
            taken = quenvelt.Refused(400, "x", "VM 300 already exists")
            report = self.examine(paths, config, **given, **{"/cluster/nextid": taken})
            self.assertEqual(report["guests"][0]["ways"], [])

    def test_a_backup_of_somebody_else_over_its_own_guest(self):
        listed = "/nodes/one/storage/bk/content?backup"
        backups = [{"volid": "bk:backup/vzdump-qemu-300-x.vma", "vmid": 300, "subtype": "qemu"}]
        mine = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Network"]
        paths = {"/vms/100": mine, "/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
        saved = "ostype: other\nnet0: virtio=AA:BB,bridge=vmbr0\n"
        given = {"stores": [BACKUPS, DISKS], listed: backups, SAVED: saved}
        found = self.examine(paths, {}, **given)["guests"][1]["ways"]
        self.assertEqual(found[0]["needs"][0], "Datastore.Allocate on /storage/bk")
        want = "over guest 100, which is then lost, and open that"
        self.assertEqual(
            how(found), [f"restore its backup with allow-identity-mismatch=1 {want}"]
        )
        self.assertEqual(
            found[0]["needs"][-1],
            "VM.Allocate, VM.PowerMgmt, VM.Config.Network, VM.Console on guest 100",
        )
        paths["/vms/300"] = ["VM.Console", "VM.PowerMgmt"]  # then nobody needs the copy
        found = self.examine(paths, {}, **given)["guests"][1]["ways"]
        # A backup does not say what this guest is now.
        self.assertTrue(found[0]["only"].startswith("if it is a virtual machine and no template"))
        self.assertEqual([step["how"].split()[0] for step in found], ["restart", "restore"])
        del paths["/vms/300"]
        paths["/vms/100"] = ["VM.Backup", *mine[1:]]
        found = self.examine(paths, {}, **given)["guests"][1]["ways"]
        self.assertTrue(found[0]["needs"][-1].startswith("VM.Backup, "))
        self.assertEqual(self.examine(paths, {"protection": 1}, **given)["guests"][1]["ways"], [])
        template = self.examine(paths, {}, guest={"template": 1}, **given)
        self.assertEqual(template["guests"][1]["ways"], [])
        other_kind = self.examine(paths, {}, "lxc", **given)
        self.assertEqual(other_kind["guests"][1]["ways"], [])
        paths["/vms/100"] = mine[1:]
        self.assertEqual(self.examine(paths, {}, **given)["guests"][1]["ways"], [])

    def test_a_guest_that_runs_has_to_be_stopped_first(self):
        listed = "/nodes/one/storage/bk/content?backup"
        backups = [{"volid": "bk:backup/vzdump-qemu-300-x.vma", "vmid": 300, "subtype": "qemu"}]
        mine = ["VM.Audit", "VM.Allocate", "VM.Console", "VM.Config.Network"]
        rights = {"/vms/100": mine, "/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
        rights["/sdn/zones/localnetwork/vmbr0"] = ["SDN.Use"]
        answers = {
            "/version": {"version": "8.4.1"},
            "/cluster/resources": [guest(100)],
            "/nodes/one/qemu/100/config": {},
            "/nodes/one/storage": [BACKUPS, DISKS],
            listed: backups,
        }

        def find():
            report = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")
            return report["guests"][-1]["ways"][0]

        self.assertTrue(find()["only"].startswith("once somebody stops 100 and if"))
        self.assertIn(quenvelt.UNREAD, find()["only"])
        self.assertNotIn("PowerMgmt", str(find()["needs"]))
        rights["/vms/100"] = [*mine, "VM.PowerMgmt"]
        self.assertNotIn("somebody", find()["only"])
        self.assertIn("VM.PowerMgmt", find()["needs"][-1])
        answers["/cluster/resources"][0]["status"] = "stopped"
        self.assertNotIn("VM.PowerMgmt", str(find()["needs"]))
        answers["/cluster/resources"][0]["status"] = "running"
        rights["/vms/100"] = rights["/vms/101"] = mine
        answers["/cluster/resources"].append(guest(101, status="stopped"))
        answers["/nodes/one/qemu/101/config"] = {}
        self.assertIn("over guest 101", find()["how"])  # better than one that runs
        self.assertNotIn("somebody", find()["only"])

    def test_two_guests_with_the_same_rights(self):
        """Each of them can take the backup of the other."""
        listed = "/nodes/one/storage/bk/content?backup"
        mine = {"/storage/bk": SPACE, "/storage/disks": SPACE}
        config = {"agent": 0, "ostype": "win11"}
        for count in (2, 3):
            numbers = range(100, 100 + count)
            answers = {
                "/version": {"version": "8.4.1"},
                "/cluster/resources": [guest(number, status="stopped") for number in numbers],
                "/nodes/one/storage": [BACKUPS, DISKS],
                listed: [],
                **{f"/nodes/one/qemu/{number}/config": config for number in numbers},
            }
            privs = ["VM.Audit", "VM.Backup", "VM.Monitor", "VM.Config.Options"]
            report = quenvelt.examine(Fake(mine, {"/vms": privs}, answers=answers), "bob@pve")
            # To restore it over itself, which starts it, costs nobody anything.
            for entry in report["guests"]:
                self.assertEqual(how(entry["ways"])[-1],
                                 "back it up, restore it over itself and open that")
            for number in numbers:  # but this is not possible here
                answers[f"/nodes/one/qemu/{number}/config"] = {**config, "protection": number == 9}
            with mock.patch.object(quenvelt.Guests, "itself_ways", lambda *_: []):
                report = quenvelt.examine(Fake(mine, {"/vms": privs}, answers=answers), "bob@pve")
            found = [how(entry["ways"])[-1] for entry in report["guests"]]
            self.assertIn("over guest 101", found[0])
            for other in found[1:]:
                self.assertIn("over guest 100", other)

    def test_start_it_by_a_restore(self):
        """Version 8 starts a restored guest, and does not ask for the right to do that."""
        stopped, stores = {"guest": {"status": "stopped"}}, [BACKUPS, DISKS]
        paths = {"/storage/bk": SPACE, "/storage/disks": SPACE}
        want = "back it up, restore it over itself{} and open that"

        def ways(*mine, config=None, kind="lxc", version="8.4.1", stores=stores, **more):
            config = {"cmode": "shell", "ostype": "debian"} if config is None else config
            given = {**stopped, "stores": stores, "version": version, "paths": paths, **more}
            return [step for step in self.ways(mine, config, kind, **given)
                    if "over itself" in step["how"]]

        mine = ["VM.Backup", "VM.Console"]
        found = ways(*mine)
        self.assertEqual(how(found), [want.format("")])
        self.assertNotIn("only", found[0])
        self.assertEqual(found[0]["needs"], [
            "VM.Backup", "Datastore.AllocateSpace on /storage/bk",
            "Datastore.AllocateSpace on /storage/disks", "VM.Console on it"])
        self.assertEqual(ways(*mine, version="9.3.1"), [])
        self.assertEqual(ways(*mine, "VM.PowerMgmt"), [])  # it can just start it
        self.assertEqual(ways("VM.Backup"), [])
        self.assertEqual(ways("VM.Console"), [])
        self.assertEqual(ways(*mine, guest={"status": "running"}), [])
        self.assertEqual(ways(*mine, config={"cmode": "shell", "protection": 1}), [])
        self.assertEqual(ways(*mine, stores=[BACKUPS]), [])
        self.assertEqual(ways(*mine, guest={"status": "stopped", "template": 1}), [])
        # Nobody asks for a right on a backup that is already there, or for more than one of two.
        for right in ("VM.Backup", "VM.Allocate"):
            found = ways(right, "VM.Console", stores=[DISKS])
            self.assertEqual([(step["how"], step["only"]) for step in found], [
                ("restore its backup over itself, which deletes everything newer than the backup, "
                 "and open that", "if it knows the name of a backup")])
            self.assertEqual(found[0]["needs"], [
                right, "Datastore.AllocateSpace on /storage/disks", "VM.Console on it"])
        # Its network counts, and what the backup leaves out is lost.
        net = {"cmode": "shell", "net0": "name=eth0,bridge=vmbr0"}
        self.assertEqual(ways(*mine, config=net), [])
        use = {**paths, "/sdn/zones/localnetwork/vmbr0": ["SDN.Use"]}
        self.assertEqual(len(ways(*mine, config=net, paths=use)), 1)
        found = ways(*mine, config={"cmode": "shell", "mp1": "disks:x,mp=/x", "parent": "a"})
        self.assertEqual(how(found), [want.format(", which deletes mp1 and its snapshots,")])
        # A virtual machine
        found = ways("VM.Backup", "VM.Monitor", config={"agent": 1}, kind="qemu")
        self.assertEqual(how(found), [want.format("")])
        self.assertEqual(found[0]["only"], "if the agent runs in the guest and allows it")
        self.assertEqual(ways("VM.Backup", "VM.Monitor", config={"agent": 0}, kind="qemu"), [])

    def test_a_restore_brings_back_old_settings(self):
        """The guest is restored over itself, and then has the settings in the backup."""
        listed = {"/nodes/one/storage/bk/content?backup": [backup(100, 1)]}
        paths = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
        want = ("restore its backup over itself, which deletes everything newer than the backup, "
                "and open that")

        def ways(*mine, saved="agent: 1\n", now=None, status="running", version="9.3.1", **more):
            given = {"stores": [BACKUPS, DISKS], "paths": paths, **listed, **more, SAVED: saved}
            found = self.ways(mine, now or {"agent": 0}, version=version,
                              guest={"status": status}, **given)
            return [step for step in found if "over itself" in step["how"]]

        for version, agent in (("9.3.1", AGENT_RIGHT), ("8.4.1", "VM.Monitor")):
            for status in ("running", "stopped"):
                for right in ("VM.Backup", "VM.Allocate"):
                    given = {"version": version, "status": status}
                    found = ways(right, "VM.PowerMgmt", agent, **given)
                    self.assertEqual(how(found), [want])
                    self.assertIn(right, found[0]["needs"])
                    starts = version < "9" and status == "stopped"  # the restore does that
                    self.assertEqual("VM.PowerMgmt" in str(found[0]["needs"]), not starts)
                    self.assertNotIn("somebody", found[0]["only"])
                    given["saved"] = "agent: 0\n"
                    self.assertEqual(ways(right, "VM.PowerMgmt", agent, **given), [])
                    given["saved"] = "agent: 1\n"
                    self.assertEqual(ways(right, "VM.PowerMgmt", **given), [])
                self.assertEqual(ways("VM.PowerMgmt", agent, version=version, status=status), [])
                # A pool that gives it nothing more on the guest is of no use.
                for privs in (["Datastore.AllocateSpace"], ["VM.PowerMgmt"], ["Pool.Allocate"]):
                    there = {**paths, "/pool/lab": ["Pool.Audit", *privs]}
                    found = ways("VM.Backup", "VM.PowerMgmt", agent, paths=there,
                                 version=version, status=status)
                    self.assertEqual(how(found), [want])
                locked = {"agent": 0, "protection": 1}
                self.assertEqual(ways("VM.Backup", "VM.PowerMgmt", agent, now=locked,
                                      version=version, status=status), [])
            # Without the right to stop it, somebody else has to do that.
            found = ways("VM.Backup", agent, version=version)
            self.assertEqual([step["only"].startswith("once somebody stops it") for step in found],
                             [True] if version < "9" else [])
        # A guest that the server does not list can be on another node now.
        for count in (1, 2):
            nodes = [{"node": name} for name in ("one", "two")[:count]]
            more = {f"/nodes/two/{end}": [] for end in ("storage", "network")} if count > 1 else {}
            mine = ["VM.Backup", "VM.PowerMgmt", "VM.Console"]
            old = {"/nodes/one/storage/bk/content?backup": [
                backup(100, 1, volid="bk:backup/vzdump-lxc-100-2026_01_01-01_00_00.tar")]}
            report = quenvelt.examine(Fake({**paths, "/vms/100": mine}, answers={
                "/version": {"version": "9.3.1"}, "/nodes": nodes, "/cluster/resources": [],
                "/nodes/one/storage": [BACKUPS, DISKS], **old, SAVED: "cmode: shell\n", **more,
            }), "bob@pve")
            found = report["guests"][0]["ways"]
            option = "backup with unprivileged=1"  # nobody knows if it is a privileged one now
            self.assertEqual(how(found)[-1], want.replace("backup", option, 1))
            still = "if it is still a container and not protected"
            self.assertEqual(found[-1]["only"],
                             still + " and if the guest is on node one" * (count > 1))

    def test_a_backup_that_several_nodes_list(self):
        """The guest can be on each of them, so it takes one that can restore the backup."""
        rights = {"/vms/100": ["VM.Backup", "VM.PowerMgmt", "VM.Console"], "/storage/bk": SPACE,
                  "/storage/disks": SPACE}
        volume = "bk:backup/vzdump-lxc-100-2026_01_01-01_00_00.tar"
        for shared, disks, where in ((1, "one", "one"), (1, "two", "two"), (0, "one", "one"),
                                     (0, "two", None)):
            answers = {"/version": {"version": "9.3.1"}, "/cluster/resources": [],
                       "/nodes": [{"node": "one"}, {"node": "two"}]}
            for node in ("one", "two"):
                saved = [backup(100, 1, volid=volume)] if shared or node == "one" else []
                answers.update({
                    f"/nodes/{node}/network": [],
                    f"/nodes/{node}/storage": [{**BACKUPS, "shared": shared},
                                               *([DISKS] if node == disks else [])],
                    f"/nodes/{node}/storage/bk/content?backup": saved,
                    f"/nodes/{node}/vzdump/extractconfig": "cmode: shell\nunprivileged: 1\n"})
            report = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")
            found = [step for step in report["guests"][0]["ways"] if "over itself" in step["how"]]
            self.assertEqual([step["only"].rpartition(" and ")[2] for step in found],
                             [f"if the guest is on node {where}"] if where else [])

    def test_a_backup_that_only_one_version_shows(self):
        """Proxmox VE 8 also asks for a right on the guest, so another node may show it."""
        rights = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        saved = "cmode: shell\nunprivileged: 1\n"
        item = backup(100, 1, volid="bk:backup/vzdump-lxc-100-2026_01_01-01_00_00.tar.zst")
        refused = quenvelt.Refused(403, "Permission check failed (/vms/100, VM.Backup)")
        for versions, asked in (("89", "ab"), ("889", "ac"), ("99", "a"), ("88", "a")):
            answers, names = {"/cluster/resources": []}, "abc"[: len(versions)]
            for name, version in zip(names, versions):
                version = {"8": "8.4.21", "9": "9.3.1"}[version]
                answers.update({
                    f"/nodes/{name}/version": {"version": version}, f"/nodes/{name}/network": [],
                    f"/nodes/{name}/storage": [{**BACKUPS, "shared": 1}, DISKS],
                    f"/nodes/{name}/storage/bk/content?backup": [{**item, "node": name}],
                    f"/nodes/{name}/vzdump/extractconfig": refused if (
                        version < "9" or len({*versions}) == 1) else saved})
            answers["/version"] = answers["/nodes/a/version"]
            answers["/nodes"] = [{"node": name} for name in names]
            fake = Fake(rights, {"/vms": new}, answers=answers)
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]
            tried = [url.split("/")[2] for url, _ in fake.asked if url.endswith("extractconfig")]
            self.assertEqual("".join(tried), asked, versions)
            self.assertEqual("a backup of it could not be read" in found["unknown"],
                             len(asked) == 1, versions)
            if len(asked) > 1:
                self.assertTrue(any("only" not in step for step in found["ways"]), found["ways"])

    def test_a_guest_that_only_a_backup_knows(self):
        """There can be another one with this number now, and maybe of the other kind."""
        kinds = {"qemu": "agent: 1\nostype: l26\n", "lxc": "cmode: shell\nunprivileged: 1\n"}
        mine = ["VM.Config.Options", "VM.Console", AGENT_RIGHT]
        for power in ([], ["VM.PowerMgmt"]):
            seen = []
            for kind, saved in kinds.items():
                item = backup(100, 1, subtype=kind, volid=f"bk:backup/vzdump-{kind}-100-x.tar")
                answers = {
                    "/cluster/resources": [], "/nodes/one/storage": [BACKUPS], SAVED: saved,
                    "/nodes/one/storage/bk/content?backup": [item]}
                rights = {"/vms/100": [*mine, *power], "/storage/bk": WHOLE_STORAGE}
                report = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")
                found = report["guests"][0]["ways"]
                self.assertTrue(all(step["only"].startswith("if it is a ") for step in found))
                self.assertIn("if it is a container and no template", str(found))
                self.assertIn("if it is a virtual machine that runs", str(found))
                seen.append(found)
            self.assertEqual(*seen)

    def test_an_unseen_guest_can_be_on_any_node(self):
        """So it needs a way on each of them, or the condition says on which."""
        start = "give it another start command, which runs as root, and restart it"
        iso = "upload a CD image that opens the disk by itself and start it from that"
        names = [f"n{number}" for number in range(7)]

        def ways(mine, versions, stores=None):
            answers = {"/cluster/resources": [], "/version": {"version": "9.3.1"},
                       "/nodes": [{"node": name} for name in names[:len(versions)]]}
            for number, (name, version) in enumerate(zip(names, versions)):
                answers[f"/nodes/{name}/version"] = {"version": version}
                answers[f"/nodes/{name}/network"] = []
                answers[f"/nodes/{name}/storage"] = [ISOS] if number in (stores or ()) else []
                answers[f"/nodes/{name}/storage/cds/content?iso"] = []
            fake = Fake({"/vms/100": mine, "/storage/cds": ["Datastore.AllocateTemplate", AUDIT,
                                                           "Datastore.AllocateSpace"]},
                        answers=answers)
            return quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]

        mine, new, old = ["VM.Config.Options", "VM.PowerMgmt"], "9.3.1", "8.4.1"
        kind = f"if it is a container and no template and {quenvelt.UNREAD}"
        runs = ", which runs Proxmox VE 9"
        for versions, wheres in (  # one without a version may have the old one
            ([new, None], ["n0", f"n1{runs}"]), ([old, None], [f"n1{runs}"]),
            ([None, None], [f"n0 or n1{runs}"]), ([new, None, new], ["n0 or n2", f"n1{runs}"]),
        ):
            some = f"{quenvelt.UNREAD} and if the guest is on node "
            found = [step["only"].partition(some)[2] for step in ways(mine, versions)]
            self.assertEqual(sorted(found), sorted(wheres), versions)
        for right, reads in (("VM.GuestAgent.FileRead", True), (AGENT_RIGHT, None)):
            for versions in ([new, new], [new, None], [None, None]):
                found = ways([right], versions)
                self.assertEqual({step.get("reads") for step in found}, {reads}, versions)
        for versions, where in (
            ([new], ""), ([new, new], ""), ([old, new], " and if the guest is on node n1"),
            ([new, old, new], " and if the guest is on node n0 or n2"),
            ([new] * 6 + [old], " and if the guest is on node n0 or n1 or n2 or n3 or one of 2 "
                                "others"),
        ):
            found = ways(mine, versions)
            self.assertEqual((how(found), found[0]["only"]), ([start], kind + where), versions)
        self.assertEqual(ways(mine, [old, old]), [])
        mine = ["VM.Config.CDROM", "VM.Config.Disk", "VM.PowerMgmt"]
        for stores, where in (((0, 1), ""), ((1,), " and if the guest is on node n1"), ((), None)):
            found = ways(mine, [new, new], stores)
            self.assertEqual(how(found), [iso] if where is not None else [])
            if found:
                self.assertEqual(found[0]["only"], "if it is a virtual machine and no template and "
                                                   "if its disk is not encrypted and "
                                                   f"{quenvelt.UNREAD}{where}")

    def test_a_scheduled_backup(self):
        """The job runs as root, so nobody asks for a right on the guest."""
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        paths = {"/": ["Sys.Modify"], "/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
        shell = {"cmode": "shell", "unprivileged": 1}

        def ways(*mine, config=shell, kind="lxc", new=new, paths=paths, **more):
            given = {"stores": [BACKUPS, DISKS], "new": new, "paths": paths, **more}
            return self.ways(mine, config, kind, **given)

        for version in ("8.4.1", "9.3.1"):
            for status in ("running", "stopped"):
                found = ways(version=version, guest={"status": status})
                self.assertEqual(how(found), [
                    "back it up with a scheduled job, restore it as a new guest and open that"])
                self.assertNotIn("only", found[0])
                starts = "" if version < "9" else "VM.PowerMgmt, "  # version 8 does not ask
                self.assertEqual(found[0]["needs"], [
                    "Sys.Modify on /", "Datastore.Allocate on /storage/bk",
                    "Datastore.AllocateSpace on /storage/disks",
                    f"VM.Allocate, {starts}VM.Console on a new guest"])
        # With the right on the guest, it can do that itself.
        both = {**paths, "/storage/bk": [*WHOLE_STORAGE, *SPACE]}
        self.assertEqual(how(ways("VM.Backup", paths=both)),
                         ["back it up, restore it as a new guest and open that"])
        self.assertIn("with a scheduled job", ways("VM.Backup")[0]["how"])  # no right for more
        for missing in paths:
            left = {path: mine for path, mine in paths.items() if path != missing}
            self.assertEqual(ways(paths=left), [], missing)
        self.assertEqual(ways(paths={**paths, "/storage/bk": [*SPACE, AUDIT]}), [])
        self.assertEqual(ways(new=["VM.Allocate"]), [])
        self.assertEqual(ways(config={"cmode": "tty"}, version="8.4.1"), [])
        self.assertEqual(ways(stores=[{**BACKUPS, "content": "iso"}, DISKS]), [])
        # The storage has to be on the node where the guest is.
        two = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
               "/nodes/two/storage": [BACKUPS, DISKS], "/nodes/two/storage/bk/content?backup": []}
        self.assertEqual(ways(stores=[DISKS], **two), [])
        self.assertEqual(len(ways(**two)), 1)
        # A backup in a storage for all nodes can be restored on another one.
        far = {**two, "/nodes/two/storage": [{**BACKUPS, "shared": 1}, DISKS]}
        self.assertEqual(ways(stores=[BACKUPS], **two), [])
        self.assertEqual(len(ways(stores=[{**BACKUPS, "shared": 1}], **far)), 1)
        # The other one can be the only node where it can restore. A storage that only this node
        # has does not help then, but the job for the shared one still does.
        own = {"storage": "own", "type": "dir", "content": "backup"}
        near = {**far, "/nodes/two/storage": [{**BACKUPS, "shared": 1}, DISKS],
                "/nodes/one/storage/own/content?backup": []}
        some = {**paths, "/storage/own": SPACE}
        found = ways("VM.Backup", stores=[own, {**BACKUPS, "shared": 1}], paths=some, **near)
        self.assertEqual(how(found), [
            "back it up with a scheduled job, restore it on node two as a new guest and open that"])
        for missing in ("/", "/storage/bk"):
            left = {path: mine for path, mine in some.items() if path != missing}
            found = ways("VM.Backup", stores=[own, {**BACKUPS, "shared": 1}], paths=left, **near)
            self.assertEqual(found, [], missing)
        everywhere = {**own, "shared": 1}
        near["/nodes/two/storage"] = [everywhere, {**BACKUPS, "shared": 1}, DISKS]
        near["/nodes/two/storage/own/content?backup"] = []
        found = ways("VM.Backup", stores=[everywhere, {**BACKUPS, "shared": 1}], paths=some, **near)
        self.assertEqual(
            how(found), ["back it up, restore it on node two as a new guest and open that"])
        # Nobody can back up a guest that is gone.
        gone = {"/cluster/resources": [], "/cluster/nextid": "100", SAVED: "cmode: shell\n",
                "/nodes/one/storage/bk/content?backup": [backup(100, 1, subtype="lxc")]}
        found = ways(**gone)
        self.assertEqual(
            how(found), ["restore its backup with unprivileged=1 as a new guest and open that"])

    def test_settings_in_a_backup(self):
        text = "#a note\nboot: order=scsi0\nnet0: virtio=AA:BB,bridge=vmbr0\nlxc.idmap: u 0\n"
        want = {"boot": "order=scsi0", "net0": "virtio=AA:BB,bridge=vmbr0"}
        self.assertEqual(quenvelt.settings_of(text + "[before]\nboot: order=ide2\n"), want)

    def test_settings_of_a_deleted_guest(self):
        """They are in its backup, and the newest one counts."""
        old = backup(300, 1, volid="bk:backup/vzdump-qemu-300-old.vma")
        listed = {"/nodes/one/storage/bk/content?backup": [old, backup(300, 2)]}
        privs = ["VM.Audit", "VM.Allocate", "VM.Backup", "VM.Console", "VM.PowerMgmt"]
        paths = {"/storage/bk": SPACE, "/storage/disks": SPACE}
        given = {"stores": [BACKUPS, DISKS], "new": privs, **listed}

        def ways(saved, **more):
            return self.examine(paths, {}, **{**given, SAVED: saved, **more})["guests"][1]["ways"]

        plain = "ostype: l26\nscsi0: disks:x\n"
        found = ways(plain)
        self.assertEqual(how(found), ["restore its backup as a new guest and open that"])
        self.assertNotIn("could not be read", found[0]["only"])
        self.assertEqual(how(ways(plain, new=["VM.Clone", *privs])), how(found))  # it is gone
        self.assertEqual(ways(plain + "hostpci0: 0000:01:00.0\n"), [])
        self.assertEqual(ways(plain + "net0: virtio=AA:BB,bridge=vmbr0\n"), [])
        found = ways(plain + "template: 1\n")
        self.assertIn("template=0", found[0]["how"])
        for error in (quenvelt.Refused(403, "no"), quenvelt.NoAnswer("timed out")):
            self.assertIn(quenvelt.UNREAD, ways(error)[0]["only"])
        fake = Fake({}, {"/vms": privs, "/storage": SPACE}, answers={
            "/nodes/one/storage": [BACKUPS, DISKS], SAVED: quenvelt.Refused(596, "timed out"),
            "/nodes/one/storage/bk/content?backup": [backup(n, n) for n in range(300, 320)],
        })
        report = quenvelt.examine(fake, "bob@pve")
        self.assertEqual(len([url for url, _ in fake.asked if url == SAVED]), 1)
        self.assertEqual(len([entry for entry in report["guests"] if entry["ways"]]), 20)
        fake.answers[SAVED] = plain
        fake.asked.clear()
        quenvelt.examine(fake, "bob@pve")
        self.assertIn((SAVED, {"volume": backup(300, 300)["volid"]}), fake.asked)
        both = [backup(300, 9), backup(300, 12), backup(300, 10)]
        fake.answers["/nodes/one/storage/bk/content?backup"] = both
        # An older one is only read if it may be better.
        for text, read in ((plain, (1,)), (plain + "serial0: socket\nvga: serial0\n", (1, 2, 0))):
            fake.answers[SAVED] = text
            fake.asked.clear()
            quenvelt.examine(fake, "bob@pve")
            self.assertEqual([more["volume"] for url, more in fake.asked if url == SAVED],
                             [both[n]["volid"] for n in read])

    def test_ways_that_only_the_settings_of_a_deleted_guest_show(self):
        """They are read although nothing is found without them."""
        make = ["VM.Audit", "VM.Allocate", "VM.PowerMgmt"]
        paths = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
        saved = "bk:backup/vzdump-lxc-300-2026_01_01-01_00_00.tar"
        for version, item, text, more in (
            ("9.3.1", backup(300, 1), "ide2: x:vm-1-cloudinit,media=cdrom", "VM.Config.Cloudinit"),
            ("8.4.1", backup(300, 1, volid=saved), "cmode: shell", "VM.Console"),
        ):
            listed = {"/nodes/one/storage/bk/content?backup": [item], SAVED: text + "\n"}
            found = self.examine(paths, {}, new=[*make, more], stores=[BACKUPS, DISKS],
                                 version=version, **listed)["guests"][1]
            self.assertEqual(found["status"], "deleted")
            want = "restore its backup as a new guest and open that"
            self.assertEqual(how(found["ways"]), [want])
            self.assertEqual(found["ways"][0].get("only"), CLOUD if "cloudinit" in text else None)

    def test_every_right_on_a_guest_that_is_gone(self):
        """There is nothing left that it could give itself a right on."""
        listed = {"/nodes/one/storage/bk/content?backup": [backup(300, 1)], SAVED: "ostype: l26\n"}
        given = {"new": [ADMIN, "VM.Audit", "VM.Backup", *quenvelt.GUEST_RIGHTS], **listed}
        for stores, want in (
            ([BACKUPS], []), ([BACKUPS, DISKS], ["restore its backup as a new guest and open that"])
        ):
            paths = {"/storage/bk": SPACE, "/storage/disks": SPACE}
            found = self.examine(paths, {}, stores=stores, **given)["guests"][1]
            self.assertEqual((found["id"], how(found["ways"])), (300, want))

    def test_a_backup_with_another_name(self):
        """The server lists the number of a guest for it, but does not go by it."""
        item = backup(300, 1, volid="bk:backup/nightly-300-old.vma.zst")
        listed = {"/nodes/one/storage/bk/content?backup": [item, backup(300, 1)], SAVED: ""}
        for right, count in ((SPACE, 1), (WHOLE_STORAGE, 1)):
            report = self.examine({"/storage/bk": right}, {}, new=["VM.Backup"],
                                  stores=[BACKUPS], **listed)
            self.assertEqual(report["backups"][0]["deletable"], count)
        self.assertEqual(how(report["backups"][0]["ways"]),
                         ["delete those without a guest number in their name"])

    def test_a_guest_that_it_may_copy_but_not_see(self):
        for name in ("VM.Backup", "VM.Clone", "VM.Migrate", "VM.Allocate", "VM.Snapshot"):
            fake = Fake({"/vms/100": [name], "/vms/101": ["VM.Audit"]})
            found = quenvelt.examine(fake, "bob@pve")["guests"]
            want = [quenvelt.BLIND] if name != "VM.Snapshot" else []
            self.assertEqual({entry["id"]: entry["unknown"] for entry in found}, {100: want})

    def test_backups_that_it_cannot_see(self):
        """A restore to the old number needs no right on the backup."""
        privs = ["VM.Audit", "VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]
        given = {"paths": {"/pool/p": privs, "/storage/disks": SPACE}, "stores": [BACKUPS, DISKS]}

        def notes(version="9.3.1", **more):
            paths = {**given["paths"], **more.pop("paths", {})}
            found = self.examine(paths, {}, version=version, **{"stores": given["stores"], **more})
            return [note for note in found["notes"] if "name of the backup" in note]

        self.assertIn("as a new guest in the pool p", notes()[0])
        self.assertTrue(notes()[0].endswith("that were deleted"))
        old = "or are off, not protected, and in no pool or in one that comes later in the alphabet"
        self.assertTrue(notes("8.4.1")[0].endswith(old))
        self.assertTrue(notes("8.4.1", new=privs)[0].endswith("were deleted"))
        self.assertEqual(notes(paths={"/storage/bk": WHOLE_STORAGE}), [])  # it sees them all
        self.assertEqual(len(notes(paths={"/storage/bk": SPACE})), 1)
        self.assertEqual(notes(paths={"/storage/bk": SPACE}, new=[*privs, "VM.Backup"]), [])
        audit = {"/storage/bk": [AUDIT]}  # which is not enough to see a backup
        self.assertEqual(len(notes(paths=audit, new=[*privs, "VM.Backup"])), 1)
        self.assertEqual(notes(stores=[BACKUPS]), [])
        self.assertEqual(notes(paths={"/pool/p": privs[:2]}), [])
        self.assertEqual(notes(paths={"/pool/p": [privs[0], *privs[2:]]}), [])

    def test_a_restore_over_the_guest_into_its_own_pool(self):
        """Version 8 asks only for the right to make a guest in the pool."""
        pool = {"/pool/p": ["VM.Allocate", "VM.Console", "Pool.Audit"], "/storage/disks": SPACE}
        config = {"ostype": "l26"}

        def ways(privs=(), version="8.4.1", config=config, **about):
            return self.ways(privs, config, paths=pool, stores=[DISKS], version=version,
                             guest={"status": "stopped", **about})

        newer = "which deletes everything newer than the backup, and open that"
        found = ways()
        self.assertEqual(how(found), [f"restore its backup over itself in the pool p, {newer}"])
        self.assertTrue(found[0]["only"].startswith("if it knows the name of a backup and if"))
        self.assertIn("if it is in no other pool", found[0]["only"])
        self.assertEqual(found[0]["needs"], [
            "Datastore.AllocateSpace on /storage/disks",
            "VM.Allocate, VM.Console on it in the pool p",
        ])
        found = ways(["VM.PowerMgmt"])  # it is off, so nobody has to stop it
        self.assertNotIn("stops", found[0]["only"])
        self.assertNotIn("VM.PowerMgmt", found[0]["needs"][-1])
        seen = {"inherited": {"/pool": ["Pool.Audit"]}, "guest": {"status": "stopped"}}
        found = self.ways([], config, paths=pool, stores=[DISKS], version="8.4.1", **seen)
        self.assertNotIn("in no other pool", found[0]["only"])
        pool["/pool/hidden"] = ["VM.Audit"]  # it may not see what is in this one
        found = self.ways([], config, paths=pool, stores=[DISKS], version="8.4.1", **seen)
        self.assertIn("in no other pool", found[0]["only"])
        del pool["/pool/hidden"]
        self.assertEqual(ways(version="9.3.1"), [])
        for number, only in (("9.2.12", False), ("9.2.13", None), (None, True)):
            listed = [{"Package": "qemu-server", "OldVersion": number}] if number else []
            old = {"/nodes/one/apt/versions": listed, "guest": {"status": "stopped"}}
            power = {"/pool/p": [*pool["/pool/p"], "VM.PowerMgmt"], "/nodes/one": ["Sys.Audit"]}
            found = self.ways([], config, paths={**pool, **power}, stores=[DISKS],
                              version="9.2.1", **old)
            known = ["with qemu-server older than 9.2.13" in step["only"] for step in found]
            self.assertEqual(known, [] if only is None else [only], number)
        self.assertEqual(ways(pool="other"), [])
        found = ways(pool="p2")  # the first pool in the alphabet counts
        self.assertEqual(found[0]["only"].count("pool"), 0)
        # What it may do because of the old pool is lost, apart from the restore itself.
        agent = {"config": {"ostype": "win11"}, "pool": "p2"}
        pool["/pool/p"] += ["VM.Monitor"]
        pool["/pool/p2"] = ["VM.Config.Options"]
        self.assertEqual(ways(["VM.Config.Options"], **agent), [])
        pool["/pool/p2"] = ["VM.Audit"]  # so it has an entry on the guest itself, which stays
        self.assertEqual(len(ways(["VM.Config.Options"], **agent)), 1)
        del pool["/pool/p2"]
        pool["/pool/p"] += ["VM.Config.Options"]
        self.assertEqual(len(ways([], **agent)), 1)
        pool["/pool/p"].remove("VM.Allocate")
        self.assertEqual(ways([], **agent), [])
        self.assertEqual(len(ways(["VM.Allocate"], **agent)), 1)
        pool["/pool/p"] = ["VM.Allocate", "VM.Console", "Pool.Audit"]
        self.assertEqual(ways(pool="p2", version="9.3.1"), [])
        self.assertEqual(ways(template=1), [])
        # It does not see the pools, but the name of one is enough.
        given = {"stores": [DISKS], "version": "8.4.1", "paths": {"/storage/disks": SPACE}}
        for home, words in ((None, "a pool"), ("Kunde", "a pool with a name before Kunde")):
            found = self.ways([], config, inherited={"/pool": ["VM.Allocate", "VM.Console"]},
                              guest={"status": "stopped", "pool": home}, **given)
            want = [f"restore its backup over itself in {words}, {newer}"]
            self.assertEqual(how(found), want)
            self.assertIn("if it knows the name of a pool", found[0]["only"])
            self.assertTrue(found[0]["needs"][-1].endswith("on it in that pool"))
        seen["inherited"]["/pool"] += ["Pool.Allocate", "VM.Allocate", "VM.Console"]
        for home in (None, "Kunde", "7"):
            seen["guest"]["pool"] = home
            found = self.ways([], config, stores=[DISKS], version="8.4.1", **seen,
                              paths={"/storage/disks": SPACE})
            words = f"a new pool with a name before {home}" if home else "a new pool"
            self.assertEqual(how(found), [f"restore its backup over itself in {words}, {newer}"])
            self.assertNotIn("the name of a pool", found[0]["only"])
        self.assertEqual(ways(config={**config, "protection": 1}), [])
        self.assertEqual(ways(config={**config, "hostpci0": "0000:01:00.0"}), [])
        self.assertIn("once somebody stops it", ways(status="running")[0]["only"])
        found = ways(["VM.PowerMgmt"], status="running")
        self.assertNotIn("stops", found[0]["only"])
        self.assertEqual(found[0]["needs"][0], "VM.PowerMgmt")

    def test_a_backup_over_the_guest_into_another_pool(self):
        """For this, the account needs no right to make a guest, on both versions."""
        pool = {"/pool/lab": ["VM.Console", "VM.PowerMgmt", "Pool.Audit"]}
        config = {"ostype": "l26"}

        def ways(privs=("VM.Backup",), config=config, kind="qemu", **more):
            guest = {"status": "stopped", **more.pop("guest", {})}
            paths = {**self.PATHS, **pool, **more.pop("paths", {})}
            return self.ways(list(privs), config, kind, paths, stores=[BACKUPS, DISKS],
                             guest=guest, **{"inherited": {"/pool": ["Pool.Audit"]}, **more})

        for version in ("8.4.1", "9.3.1"):
            found = ways(version=version)
            self.assertEqual(
                how(found), ["back it up, restore it over itself in the pool lab and open that"]
            )
            space = [f"{SPACE[0]} on /storage/{name}" for name in ("bk", "disks")]
            last = ["VM.PowerMgmt, VM.Console on it in the pool lab"]
            if version == "8.4.1":
                last = ["VM.Console on it in the pool lab"]
            self.assertEqual(found[0]["needs"], ["VM.Backup", *space, *last])
            self.assertEqual(
                found[0]["only"], "if neither its boot menu nor its disk has a password"
            )
            self.assertEqual(ways([], version=version), [])
            # With this one it can only take a backup that is there already.
            found = ways(["VM.Allocate"], version=version)
            self.assertIn("which deletes everything newer than the backup", found[0]["how"])
            self.assertTrue(found[0]["only"].startswith("if it knows the name of a backup"))
            self.assertEqual(found[0]["needs"][0], "VM.Allocate")
            # It keeps its place in the pool that comes first in the alphabet.
            self.assertEqual(ways(version=version, guest={"pool": "dev"}), [])
            self.assertEqual(len(ways(version=version, guest={"pool": "prod"})), 1)
            for more in ({"protection": 1}, {"hostpci0": "0000:01:00.0"}):
                self.assertEqual(ways(version=version, config={**config, **more}), [])
            for guest in ({"template": 1}, {"status": "running", "pool": "dev"}):
                self.assertEqual(ways(version=version, guest=guest), [])
            found = ways(version=version, guest={"status": "running"})
            self.assertTrue(found[0]["only"].startswith("once somebody stops it"))
            found = ways(["VM.Backup", "VM.PowerMgmt"], version=version,
                         guest={"status": "running"})
            self.assertNotIn("stops", found[0]["only"])
            self.assertEqual(found[0]["needs"][:2], ["VM.Backup", "VM.PowerMgmt"])
            found = ways(version=version, inherited={})
            self.assertTrue(found[0]["only"].startswith("if it is in no other pool"))
            # Without a pool, it keeps the rights that it has on the guest alone.
            found = ways(["VM.Backup", "VM.Console"], {**config, "cmode": "shell"}, "lxc",
                         version=version, paths={"/pool/lab": ["VM.PowerMgmt", "Pool.Audit"]})
            self.assertEqual(found[0]["only"], "once somebody starts it")
            self.assertIn("over itself in the pool lab", found[1]["how"])
        # While it is restored, it still has the rights of its old pool, but not later.
        net = {"net0": "virtio=AA:BB,bridge=vmbr0"}
        given = {"config": {**config, **net}, "guest": {"pool": "prod"}}
        use = {"/sdn/zones/localnetwork/vmbr1": ["SDN.Use"]}
        for version, paths in (("9.3.1", {}), ("8.4.1", use)):
            old = ["VM.Backup", "VM.Config.Network", "VM.Console"]
            given.update(version=version, paths={**paths, "/pool/prod": old})
            self.assertEqual(ways(**given), [])
            found = ways(["VM.Backup", "VM.Config.Network"], **given)
            self.assertIn("VM.Config.Network", found[0]["needs"])
            self.assertTrue(found[0]["needs"][-1].endswith("VM.Console on it in the pool lab"))
            kept = pool["/pool/lab"]
            pool["/pool/lab"] = ["VM.PowerMgmt", "Pool.Audit"]
            found = ways(["VM.Backup", "VM.Config.Network", "VM.Console"], **given)
            self.assertFalse([step for step in how(found) if "pool lab" in step])
            pool["/pool/lab"] = kept
        # The same for a container, where unique=1 puts the old card back in the end.
        box = {"ostype": "debian", "cmode": "shell", "net0": "name=eth0,bridge=vmbr0"}
        given = {"config": box, "kind": "lxc", "guest": {"pool": "prod"}}
        for version, paths, count in (("9.3.1", {}, 1), ("8.4.1", {}, 0), ("8.4.1", use, 1)):
            found = ways(["VM.Backup", "VM.Config.Network"], version=version, paths=paths, **given)
            self.assertEqual(len(found), count)
        found = ways(["VM.Backup", "VM.Config.Network"], version="9.1.1", paths={}, **given)
        self.assertIn("with pve-container 6.0.14 or later", found[0]["only"])
        pool["/pool/lab"] = [*kept, "VM.Config.Network"]
        found = ways(["VM.Backup"], **given)
        self.assertEqual(found[0]["needs"][-1],
                         "VM.PowerMgmt, VM.Config.Network, VM.Console on it in the pool lab")
        pool["/pool/lab"] = kept
        # What a restore over the guest itself deletes
        both = {"scsi0": "disks:vm-100-disk-0", "scsi1": "disks:vm-100-disk-1,backup=0"}
        found = ways(config={**config, "parent": "old", **both})
        self.assertEqual(
            how(found),
            [
                "back it up, restore it without scsi1 over itself in the pool lab, "
                "which deletes its snapshots, and open that"
            ],
        )
        box = {"ostype": "debian", "cmode": "shell", "mp0": "disks:subvol-100-disk-1,mp=/srv"}
        found = ways(config=box, kind="lxc")
        self.assertEqual(
            how(found),
            [
                "back it up, restore it over itself in the pool lab, "
                "which deletes mp0, and open that"
            ],
        )
        # In a new pool. On version 9, its name starts with a letter.
        pool = {}
        more = {"inherited": {"/pool": ["Pool.Allocate", "Pool.Audit", "VM.Console",
                                        "VM.PowerMgmt"]}}
        for home, version, count in (
            (None, "9.3.1", 1), ("Kunde", "9.3.1", 1), ("7", "9.3.1", 0), ("7", "8.4.1", 1),
        ):
            found = ways(guest={"pool": home}, version=version, **more)
            self.assertEqual(len(found), count)
            for step in found:
                self.assertIn("over itself in a new pool", step["how"])
                self.assertIn("Pool.Allocate", step["needs"][-1])

    def test_a_new_pool_with_every_right(self):
        """Who may hand out every right on all pools can make one, and guests in it."""
        config = {"ostype": "l26"}
        found = self.copy(["VM.Backup"], config, "qemu", inherited={"/pool": [ADMIN]})
        self.assertEqual(
            how(found), ["back it up, restore it as a new guest in a new pool and open that"]
        )
        self.assertEqual(found[0]["needs"][-1], f"{ADMIN} on a new guest in a new pool")

    def test_a_way_that_deletes_no_other_guest(self):
        """It comes first. If something is missing for it, the other one is shown too."""
        user = ["VM.Backup", "VM.Console", "VM.PowerMgmt"]
        paths = {**self.PATHS, "/pool/lab": [*user, "Pool.Audit"], "/vms/101": ["VM.Audit", *user]}
        config = {"ostype": "l26"}
        over = "over guest 101, which is then lost, and open that"
        over = f"back it up, restore it with allow-identity-mismatch=1 {over}"
        itself = "back it up, restore it over itself in the pool lab and open that"
        paths["/pool"] = ["Pool.Audit"]  # so it sees that the guest is in none
        for status, want in (("stopped", [itself]), ("running", [itself, over])):
            listed = {"/cluster/resources": [guest(100, status=status), guest(101)],
                      "/nodes/one/qemu/101/config": config}
            found = self.ways(["VM.Backup"], config, paths=paths, stores=[BACKUPS, DISKS],
                              inherited={"/pool": ["Pool.Audit"]}, **listed)
            self.assertEqual(how(found), want)
            missing = "once somebody stops it" in found[0].get("only", "")
            self.assertEqual(missing, status == "running")
        # The same if it has to know the name of a pool
        del paths["/pool/lab"], paths["/pool"]
        listed["/cluster/resources"] = [guest(100, status="stopped"), guest(101)]
        found = self.ways(["VM.Backup"], config, paths=paths, stores=[BACKUPS, DISKS],
                          inherited={"/pool": user}, **listed)
        self.assertEqual(how(found), [itself.replace("in the pool lab", "in a pool"), over])
        self.assertIn(quenvelt.KNOWS_POOL, found[0]["only"])

    def test_a_way_that_takes_no_name(self):
        """A backup with a name that it must know is worse than its own pool."""
        there = ["Pool.Allocate", "Pool.Audit", "VM.Config.Options"]
        for more in ([], there):
            found = self.copy(["VM.Allocate", "VM.Console", "VM.PowerMgmt"], {},
                              paths={"/pool/lab": ["Pool.Audit", *more]})
            self.assertIn("restore its backup over itself with a new root pass", how(found)[0])
            self.assertIn(quenvelt.KNOWS_BACKUP, found[0]["only"])
            want = "move it into the pool lab and switch its console to a root shell and restart it"
            self.assertEqual(how(found)[1:], [want] if more else [])

    def test_no_backup_over_a_template_or_a_deleted_guest(self):
        """Proxmox VE refuses the first, and there is nothing left of the second."""
        privs = ["VM.Console", "VM.Config.Options", "VM.PowerMgmt", "Pool.Audit"]
        paths = {**self.PATHS, "/pool/lab": privs}
        given = {"stores": [BACKUPS, DISKS], "version": "8.4.1"}
        off = {"status": "stopped"}
        for template, count in ((0, 1), (1, 0)):
            guest = {**off, "template": template}
            found = self.ways(["VM.Backup"], {"ostype": "l26"}, paths=paths, guest=guest, **given)
            self.assertEqual(len(found), count)
        listed = {"/nodes/one/storage/bk/content?backup": [backup(300, 1)], SAVED: "ostype: l26\n"}
        report = self.examine(paths, {}, new=["VM.Audit", "VM.Backup"], **given, **listed)
        self.assertEqual([entry["status"] for entry in report["guests"]], ["running", "deleted"])
        self.assertEqual(report["guests"][1]["ways"], [])

    def test_a_way_that_waits_for_nobody(self):
        """What works after the next restart does not hide a way that works now."""
        pool = {"/pool/lab": ["VM.Console", "VM.PowerMgmt", "Pool.Audit", "Pool.Allocate"]}
        cloud = {"ostype": "l26", "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        privs = ["VM.Config.Cloudinit", "VM.Allocate"]
        found = self.ways(privs, cloud, paths=pool, inherited={"/pool": ["Pool.Audit"]})
        self.assertIn("after its next restart", found[0]["only"])
        self.assertEqual(
            how(found)[1:],
            ["move it into the pool lab and set a new password or SSH key with cloud-init "
             "and restart it"],
        )
        # To read files is less than to take it over.
        files = ["VM.GuestAgent.FileRead", "VM.Allocate"]
        found = self.ways(files, {"agent": 1}, paths=pool, inherited={"/pool": ["Pool.Audit"]})
        self.assertEqual(len(found), 2)
        self.assertIn("move it into the pool lab", found[1]["how"])
        pool["/pool/lab"] = ["Pool.Audit", "Pool.Allocate"]
        found = self.ways(privs, cloud, paths=pool, inherited={"/pool": ["Pool.Audit"]})
        self.assertEqual(len(found), 1)

    def test_the_pool_where_it_can_do_most(self):
        """A pool that adds nothing does not hide the next one, or a new one."""
        privs = ["VM.Allocate", "VM.Config.Options", "VM.Console"]
        less = ["Pool.Audit", "Pool.Allocate"]
        more = [*less, "VM.PowerMgmt"]
        want = "and switch its console to a root shell and restart it"
        for rights, every, name in (
            ({"dev": less, "ops": more}, ["Pool.Audit"], "the pool ops"),
            ({"dev": more, "ops": less}, ["Pool.Audit"], "the pool dev"),
            ({"dev": less}, more, "a new pool"),
        ):
            paths = {f"/pool/{pool}": given for pool, given in rights.items()}
            found = self.ways(privs, {"ostype": "debian"}, "lxc", paths=paths,
                              inherited={"/pool": every})
            self.assertEqual(how(found)[1:], [f"move it into {name} {want}"])

    def test_a_pool_that_does_not_exist(self):
        """An entry for a pool stays when the pool is deleted."""
        config, privs = {"ostype": "l26"}, ["VM.Allocate", "VM.Console", "VM.PowerMgmt"]
        given = {"stores": [BACKUPS, DISKS], "guest": {"status": "stopped"}}
        for audit, count in (("Pool.Audit", 0), ("VM.Audit", 2)):  # as a copy or over itself
            paths = {**self.PATHS, "/pool/gone": [*privs, audit]}
            listed = {"/pools": []}
            found = self.ways(["VM.Backup"], config, paths=paths, **given, **listed)
            self.assertEqual(len(found), count)

    def test_migrate_to_another_cluster(self):
        """This is what an account that balances the load has."""
        mine, disk = ["VM.Migrate"], {"scsi0": "disks:vm-100-disk-0,size=8G"}
        how_to = "migrate it to a Proxmox VE that you control"
        want = f"{how_to}, which stops it here, and open it there"
        reach = "if the node can connect to that one"
        for kind in ("qemu", "lxc"):
            found = self.ways(mine, {}, kind, version="8.4.1")
            self.assertEqual(found, [{"how": want, "needs": mine, "only": reach}])
            self.assertEqual(self.ways(mine, {}, kind), [])
            found = self.ways([*mine, "VM.Config.Disk"], {}, kind)
            self.assertEqual(found[0]["needs"], ["VM.Migrate", "VM.Audit", "VM.Config.Disk"])
            self.assertEqual(found[0]["only"], reach)
            package = "qemu-server older than 9.2.13"
            if kind == "lxc":
                package = "pve-container older than 6.1.15"
            last, since = ("9.2.30", "9.2.31") if kind == "lxc" else ("9.2.28", "9.2.29")
            found = self.ways(mine, {}, kind, version=last)
            self.assertEqual(found[0]["only"], f"{reach} and with {package}")
            self.assertEqual(self.ways(mine, {}, kind, version=since), [])
        found = self.ways([*mine, "VM.Config.Disk"], {}, version="9.2.28")
        self.assertEqual((found[0]["only"], len(found[0]["needs"])), (reach, 3))
        lost = quenvelt.Refused(500, "no such file")
        self.assertEqual(self.ways(mine, lost, version="8.4.1"), [])
        off = self.ways(mine, disk, version="8.4.1", guest={"status": "stopped"})
        self.assertEqual(how(off), [f"{how_to} and open it there"])
        full = [*mine, "VM.Config.Disk"]
        self.assertEqual(self.ways(full, {"cipassword": "***"}), [])
        found = self.ways([*full, "VM.Config.Cloudinit"], {"cipassword": "***"})
        self.assertIn("VM.Config.Cloudinit", found[0]["needs"])
        jobs = {"/cluster/replication": [{"guest": 100}]}
        for more in ({"guest": {"hastate": "started"}}, {"guest": {"template": 1}}, jobs):
            self.assertEqual(self.ways(mine, disk, version="8.4.1", **more), [])
        jobs = {"/cluster/replication": quenvelt.Refused(500, "broken")}
        self.assertEqual(self.ways(mine, disk, version="8.4.1", **jobs)[0]["only"],
                         f"{reach} and if it is not replicated to another node")
        for config, count in (
            ({"parent": "before"}, 0),
            ({"usb0": "host=1-2"}, 0),
            ({"usb0": "host=spice"}, 1),
            ({"serial0": "socket"}, 1),
            ({"serial0": "/dev/ttyS0"}, 0),
            ({"hostpci0": "mapping=card"}, 0),
            ({"ide2": "none,media=cdrom"}, 1),
            ({"ide2": "cdrom,media=cdrom"}, 0),
            ({"ide2": "cds:iso/debian.iso,media=cdrom"}, 0),
            ({"ide2": "disks:vm-100-cloudinit,media=cdrom"}, 1),
            ({"scsi1": "/dev/sdb"}, 0),
            ({"mp0": "volume=/srv,mp=/srv"}, 0),
            ({"mp0": "disks:subvol-100-disk-1,mp=/srv"}, 1),
            ({"rootfs": "tank:basevol-9-disk-0/subvol-100-disk-0"}, 0),
            ({"scsi0": "disks:9/base-9-disk-0.qcow2/100/vm-100-disk-0.qcow2"}, 0),
            ({"description": "/srv/base-9-disk-0/x"}, 1),
            # What the other side takes from nobody but root itself
            ({"args": "-cpu host"}, 0),
            ({"hookscript": "local:snippets/x.pl"}, 0),
            ({"affinity": "0-3"}, 0),
            ({"keephugepages": 1}, 0),
            ({"parallel0": "/dev/parport0"}, 0),
        ):
            self.assertEqual(len(self.ways(mine, config, version="8.4.1")), count, config)
        # The settings that every new container has, and what else it may have
        box = {"arch": "amd64", "cores": 2, "hostname": "web", "memory": 512, "ostype": "debian",
               "net0": "name=eth0,bridge=vmbr0", "rootfs": "disks:vm-100-disk-0,size=8G",
               "swap": 512, "unprivileged": 1}
        for more, count in (
            ({}, 1),
            ({"features": "nesting=1"}, 1),
            ({"features": "nesting=1", "unprivileged": 0}, 0),
            ({"features": "keyctl=1,nesting=1"}, 0),
            ({"features": "nesting=1,keyctl=1"}, 0),
            ({"features": "fuse=1"}, 0),
            ({"unprivileged": 0}, 1),
            ({"hookscript": "local:snippets/x.pl"}, 0),
            ({"dev0": "/dev/dri/renderD128,gid=104"}, 0),
        ):
            for version in ("8.4.1", "9.3.1"):
                found = self.ways(["VM.Migrate", "VM.Config.Disk"], {**box, **more}, "lxc",
                                  version=version)
                self.assertEqual(len(found), count, more)
        cd = {"ide2": "cds:iso/debian.iso,media=cdrom"}
        found = self.ways([*mine, "VM.Config.CDROM"], cd, version="8.4.1")
        self.assertEqual(found[0]["needs"], ["VM.Migrate", "VM.Config.CDROM"])
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        found = self.copy(["VM.Clone", *full], {"agent": 1}, "qemu", new=new)
        self.assertIn("clone it", how(found)[0])
        self.assertEqual(len(found), 1)  # one way to a copy is enough
        # but not one that waits for somebody
        found = self.copy(["VM.Clone", *full], {**box, "cmode": "shell"}, new=[*new, "VM.Console"],
                          inherited={"/sdn/zones/localnetwork": ["SDN.Use"]})
        self.assertEqual(how(found), [want])
        found = self.copy(["VM.Clone"], {**box, "cmode": "shell"}, new=[*new, "VM.Console"],
                          inherited={"/sdn/zones/localnetwork": ["SDN.Use"]})
        self.assertEqual(found[0]["only"], "once somebody stops it")

    def test_a_clone_does_not_go_over_another_guest(self):
        mine = ["VM.Audit", "VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        answers = {
            "/cluster/resources": [guest(100), guest(101)],
            "/nodes/one/qemu/100/config": {},
            "/nodes/one/qemu/101/config": {},
            "/nodes/one/storage": [DISKS],
        }
        rights = {"/vms/100": ["VM.Audit", "VM.Clone"], "/vms/101": mine, "/storage/disks": SPACE}
        report = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")
        self.assertEqual(report["guests"][0]["ways"], [])

    def test_a_shared_storage_carries_a_guest_to_another_node(self):
        """The only storage for disks is on the other node."""
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        for shared in (0, 1):
            store = {**BACKUPS, "shared": shared}
            answers = {
                "/nodes": [{"node": "one"}, {"node": "two"}],
                "/nodes/one/storage": [store],
                "/nodes/two/storage": [store, DISKS],
                "/nodes/one/storage/bk/content?backup": [],
                "/nodes/two/storage/bk/content?backup": [],
                "/cluster/resources": [guest(100)],
                "/nodes/one/qemu/100/config": {},
            }
            rights = {"/storage/bk": SPACE, "/storage/disks": SPACE}
            rights["/vms/100"] = ["VM.Audit", "VM.Backup"]
            report = quenvelt.examine(Fake(rights, {"/vms": new}, answers=answers), "bob@pve")
            self.assertEqual(len(report["guests"][0]["ways"]), shared)
            rights.update({"/storage/bk": WHOLE_STORAGE, "/vms/100": ["VM.Audit"]})
            report = quenvelt.examine(Fake(rights, {"/vms": new}, answers=answers), "bob@pve")
            self.assertEqual(report["guests"][0]["ways"], [])  # there is no backup of it

    def test_the_files_of_another_node(self):
        """The settings of a copy can name files that only the old node has. It does not start
        without them.
        """
        disks, saves = {**DISKS, "shared": 1}, {**BACKUPS, "shared": 1}
        image, menu = "cds:iso/one.iso", "if neither its boot menu nor its disk has a password"
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Options"]

        def look(config, kind="qemu", more=(), stores=(), images=(), saved=None):
            """The way to restore a new backup of guest 100 on the other node."""
            answers = {
                "/nodes": [{"node": "one"}, {"node": "two"}],
                "/nodes/one/storage": [saves, {"storage": "old", "type": "dir",
                                               "content": "images,rootdir"}, *stores],
                "/nodes/two/storage": [saves, DISKS, *stores],
                "/nodes/one/storage/bk/content?backup": [],
                "/nodes/one/storage/cds/content?iso": [{"volid": image}],
                "/nodes/two/storage/cds/content?iso": [{"volid": name} for name in images],
                "/cluster/resources": [guest(100, kind)],
                f"/nodes/one/{kind}/100/config": config,
            }
            for node in ("one", "two"):
                answers[f"/nodes/{node}/network"] = []
            if saved is not None:
                answers["/nodes/one/storage/bk/content?backup"] = [backup(100, 1)]
                answers[SAVED] = saved
            rights = {"/storage/bk": SPACE, "/storage/disks": SPACE,
                      "/storage/cds": [AUDIT] if stores else [],
                      "/vms/100": ["VM.Audit", "VM.Backup"]}
            found = quenvelt.examine(Fake(rights, {"/vms": [*new, *more]}, answers=answers),
                                     "bob@pve")["guests"][0]["ways"]
            found = [step for step in found if "node two" in step["how"]]
            return (found[0]["how"], found[0].get("only"), found[0]["needs"]) if found else None

        base = {"ostype": "l26", "scsi0": "old:100/vm-100-disk-0.raw"}
        cd = {**base, "ide2": f"{image},media=cdrom"}
        self.assertEqual(look(base)[1], menu)
        self.assertEqual(look({**base, "ide2": "none,media=cdrom"})[1], menu)
        self.assertEqual(look(cd)[1], f"if node two has {image} and {menu}")
        # The lists of the storages tell more. With its own right, it can take the CD out.
        self.assertEqual(look(cd, stores=[ISOS], images=[image])[1], menu)
        self.assertIsNone(look(cd, stores=[ISOS], images=["cds:iso/two.iso"]))
        self.assertEqual(look(cd, stores=[{**ISOS, "shared": 1}])[1], menu)
        text, only, needs = look(cd, more=["VM.Config.CDROM"])
        self.assertEqual((text, only), (
            "back it up, restore it on node two as a new guest, take out its CD and open that",
            menu))
        self.assertIn("VM.Config.CDROM", needs[-1])
        # A script or the settings for cloud-init in a file
        script, user = "local:snippets/hook.pl", "local:snippets/user.yaml"
        for kind, more in (("qemu", f" and {menu}"), ("lxc", "")):
            config = {**base, "hookscript": script} if kind == "qemu" else {
                "rootfs": "old:100/vm-100-disk-0.raw", "hookscript": script, "unprivileged": 1}
            self.assertEqual(look(config, kind)[1], f"if node two has {script}{more}")
        drive = {**base, "ide2": "old:vm-100-cloudinit,media=cdrom"}
        self.assertEqual(look({**drive, "cicustom": f"meta={user}"})[1],
                         f"if node two has {user} and {menu}")
        self.assertEqual(look({**base, "cicustom": f"meta={user}"})[1], menu)
        found = look({**drive, "cicustom": f"user={user}", "vga": "none"},
                     more=["VM.Config.Cloudinit"])
        self.assertEqual(found[1], "if cloud-init is installed in it")

    def test_a_storage_of_the_guest_that_does_not_work(self):
        """Nobody can start the guest then, or make a backup of it."""
        mine = ["VM.Audit", "VM.Backup", "VM.Console", "VM.PowerMgmt"]
        menu = "if neither its boot menu nor its disk has a password"
        waits = "once storage old works on node one"

        def look(state, status="stopped", kind="qemu", more=(), saved=False, cd="none", cds=()):
            config = {"ostype": "l26", "scsi0": "old:100/vm-100-disk-0.raw", "agent": 1,
                      "ide2": f"{cd},media=cdrom"}
            if kind == "lxc":
                config = {"rootfs": "old:100/vm-100-disk-0.raw", "unprivileged": 1}
            answers = {
                "/nodes/one/storage": [BACKUPS, DISKS, {**DISKS, "storage": "old", **state},
                                       {**ISOS, **dict(cds)}],
                "/nodes/one/storage/cds/content?iso": [],
                "/nodes/one/storage/bk/content?backup": [backup(100, 1)] if saved else [],
                SAVED: "ostype: l26\nscsi0: old:100/vm-100-disk-0.raw\n",
                "/cluster/resources": [guest(100, kind, status=status)],
                f"/nodes/one/{kind}/100/config": config}
            rights = {"/storage/bk": SPACE, "/storage/disks": SPACE, "/vms/100": [*mine, *more],
                      "/storage/old": [AUDIT], "/storage/cds": [AUDIT]}
            new = {"/vms": ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]}
            found = quenvelt.examine(Fake(rights, new, answers=answers), "bob@pve")
            return {step["how"]: step.get("only") for step in found["guests"][0]["ways"]}

        for kind, start in (("qemu", "restart it and start a root shell from its boot menu"),
                            ("lxc", "back it up and restore it over itself with a new root "
                             "password")):
            only = [menu] if kind == "qemu" else []
            self.assertEqual(look({}, kind=kind)[start], *(only or [None]))
            for state in ({"enabled": 0}, {"active": 0}):
                found = look(state, kind=kind)
                self.assertEqual({*found[start].split(" and ")}, {
                    waits, *(menu.split(" and ") if only else [])})
                self.assertTrue(all(waits in text for how, text in found.items()
                                    if not how.startswith("restore its backup")))
        self.assertEqual(look({"active": 0}, cd="none"), look({"active": 0}))
        found = look({}, cd="cds:iso/one.iso", cds={"active": 0})
        self.assertIn("once storage cds works on node one", found[
            "restart it and start a root shell from its boot menu"])
        # What runs goes on, and a backup that is there already does not need the disk.
        found = look({"active": 0}, "running", more=[AGENT_RIGHT])
        self.assertNotIn(waits, next(text for how, text in found.items() if "agent" in how))
        found = look({"enabled": 0}, saved=True)
        self.assertEqual(found["restore its backup as a new guest and open that"], menu)

    def test_a_storage_that_somebody_removed(self):
        """The settings of a guest can still name it. The server lists all that it may see."""
        mine = ["VM.Audit", "VM.Backup", "VM.Clone", "VM.Console", "VM.PowerMgmt",
                "VM.Config.Options"]
        menu = "if neither its boot menu nor its disk has a password"
        waits = "once storage old works on node one"
        configs = {"qemu": {"ostype": "l26", "scsi0": "old:100/vm-100-disk-0.raw"},
                   "lxc": {"rootfs": "old:100/vm-100-disk-0.raw", "unprivileged": 1}}

        def look(kind, config, sees, status="stopped", **answers):
            found = self.ways(mine, config, kind, paths={
                "/storage/old": sees, "/storage/disks": SPACE, "/storage/bk": SPACE},
                stores=[DISKS, BACKUPS], guest={"status": status},
                new=["VM.Allocate", "VM.Console", "VM.PowerMgmt"], **answers)
            self.assertTrue(found)
            return {step["how"]: step.get("only", "") for step in found}

        for kind, config in configs.items():
            for sees in ([AUDIT], SPACE):
                for how, only in look(kind, config, sees).items():  # a backup has its own disks
                    self.assertEqual(waits in only, not how.startswith("restore its backup"), how)
            # The server does not list what it may not see, and without a list nobody knows.
            failed = {"/nodes/one/storage": quenvelt.Refused(500, "broken")}
            for only in [*look(kind, config, []).values(),
                         *look(kind, config, [AUDIT], **failed).values()]:
                self.assertNotIn(waits, only)
        # The same for a CD, but what runs goes on, and a reset does not read it again.
        config = {**configs["qemu"], "scsi0": "disks:vm-100-disk-0",
                  "ide2": "old:iso/x.iso,media=cdrom"}
        start = "restart it and start a root shell from its boot menu"
        self.assertEqual(look("qemu", config, [AUDIT])[start], f"{menu} and {waits}")
        found = look("qemu", config, [AUDIT], "running")
        self.assertEqual(found[start.replace("restart", "reset")], menu)

    def test_a_storage_that_is_not_for_disks_any_more(self):
        """No virtual machine starts with a disk or CD there, and no container with an image."""
        mine = ["VM.Audit", "VM.Console", "VM.PowerMgmt", "VM.Config.Options"]
        menu = "if neither its boot menu nor its disk has a password"
        start = "restart it and start a root shell from its boot menu"
        waits = "once storage old is for disks of virtual machines again"

        def look(content, config, kind="qemu", status="stopped", *more):
            found = self.ways(
                [*mine, *more], config, kind, paths={"/storage/old": [AUDIT]},
                stores=[{"storage": "old", "type": "dir", "content": content}],
                guest={"status": status}, **{
                    "/nodes/one/storage/old/content?iso": [{"volid": "old:iso/x.iso"}],
                    "/nodes/one/storage/old/content?backup": []})
            return {step["how"]: step.get("only") for step in found}

        disk = {"ostype": "l26", "scsi0": "old:100/vm-100-disk-0.raw"}
        for content, want in (("images", menu), ("images,iso", menu),
                              ("rootdir", f"{menu} and {waits}"), ("iso", f"{menu} and {waits}")):
            self.assertEqual(look(content, disk)[start], want)
        self.assertEqual(look("rootdir", disk, status="running"),
                         {start.replace("restart", "reset"): menu})
        # An unused disk does not matter, but the one for the firmware does.
        for name, want in (("unused0", menu), ("efidisk0", f"{menu} and {waits}")):
            config = {"ostype": "l26", "scsi0": "else:vm-100-disk-0", name: disk["scsi0"]}
            self.assertEqual(look("iso", config)[start], want)
        waits = "once storage old is for disks of containers again"
        for content, volume, want in (
            ("images", "100/vm-100-disk-0.raw", waits), ("rootdir", "100/vm-100-disk-0.raw", None),
            ("images", "vm-100-disk-0", waits), ("images", "subvol-100-disk-0", None),
            ("images", "basevol-90-disk-0/subvol-100-disk-0", None),
            ("images", "100/subvol-100-disk-0.subvol", None),
        ):
            for name in ("rootfs", "mp0"):
                config = {"rootfs": "else:subvol-100-disk-0", "unprivileged": 1}
                config[name] = f"old:{volume},mp=/data" if name == "mp0" else f"old:{volume}"
                found = look(content, config, "lxc", "stopped", "VM.Config.Options")
                self.assertTrue(found)
                for only in found.values():
                    self.assertEqual(only, want, (content, volume, name))
        config = {"ostype": "l26", "scsi0": "else:vm-100-disk-0", "ide2": "old:iso/x.iso"}
        config["ide2"] += ",media=cdrom"
        self.assertEqual(look("images,iso", config)[start], menu)
        self.assertEqual(look("images", config)[start], f"{menu} and if node one has old:iso/x.iso")
        found = look("images", config, "qemu", "stopped", "VM.Config.CDROM")
        self.assertEqual(found[f"take out its CD, {start}"], menu)

    def test_a_device_that_its_node_does_not_have(self):
        """The machine does not start then. It goes on if it runs."""
        mine = ["VM.Audit", "VM.Console", "VM.PowerMgmt"]
        menu = "if neither its boot menu nor its disk has a password"
        start = "restart it and start a root shell from its boot menu"
        waits = f"{menu} and once node one has the device x again"
        bad = {"checks": [{"severity": "error", "message": "not found"}]}
        good, other = {"id": "x", "map": ["node=one,path=1"]}, {"id": "x", "map": ["node=two"]}
        twice = {"id": "x", "map": ["node=one,path=1", "node=one,path=2"]}
        for kind, (name, value) in Mapped.KINDS.items():
            for entries, only in (([good], menu), ([{**good, **bad}], waits), ([other], waits),
                                  ([], waits), ([twice], menu if kind == "pci" else waits)):
                for status in ("stopped", "running"):
                    found = self.ways(
                        mine, {"ostype": "l26", "scsi0": "disks:x", name: value},
                        paths={f"/mapping/{kind}/x": ["Mapping.Audit"]}, guest={"status": status},
                        **{f"/cluster/mapping/{kind}": entries})
                    resets = status == "running" and only == waits
                    how = start.replace("restart", "reset") if resets else start
                    self.assertEqual({step["how"]: step.get("only") for step in found},
                                     {how: menu if resets else only}, (kind, entries, status))

    def test_a_start_reads_more_than_the_disks(self):
        """Its drive for cloud-init and its saved memory can be on a storage of their own."""
        mine = ["VM.Audit", "VM.Console", "VM.PowerMgmt"]
        start = "restart it and start a root shell from its boot menu"
        works = "once storage old works on node one"
        kinds = "once storage old is for disks of virtual machines again"

        def look(config, status="stopped", changes=(), **old):
            old = {"storage": "old", "type": "lvmthin", "content": "images", **old}
            found = self.ways(
                mine, {"ostype": "l26", "scsi0": "disks:vm-100-disk-0", **config},
                paths={"/storage/old": [AUDIT], "/storage/disks": [AUDIT]}, stores=[DISKS, old],
                guest={"status": status}, **{"/nodes/one/qemu/100/pending": list(changes)})
            return {step["how"]: step.get("only", "") for step in found}

        drive = {"ide2": "old:vm-100-cloudinit,media=cdrom"}
        for config in (drive, {"vmstate": "old:vm-100-state-suspend", "lock": "suspended"}):
            for old, waits in (({}, None), ({"active": 0}, works), ({"enabled": 0}, works),
                               ({"content": "rootdir"}, kinds)):
                only = look(config, **old)[start]
                self.assertEqual([one for one in (works, kinds) if one in only],
                                 [waits] if waits else [], (config, old))
        self.assertIn(start.replace("restart", "reset"), look(drive, "running", active=0))
        # It starts with what waits for that, and not with what this takes away.
        for status in ("stopped", "running"):
            for name, value in (*drive.items(), ("scsi1", "old:vm-100-disk-1")):
                for now, change, waits in (({name: value}, {"key": name, "delete": 1}, False),
                                           ({}, {"key": name, "pending": value}, True)):
                    found = look(now, status, [change], active=0)
                    if waits and status == "running":  # a reset does not apply it
                        self.assertNotIn(works, found[start.replace("restart", "reset")])
                    else:
                        self.assertEqual(works in found[start], waits, (status, name, change))

    def test_a_start_with_a_network_that_is_gone(self):
        """A guest that runs has it. The account has to see the networks to know this."""
        seen, unseen = {"/sdn/zones": ["SDN.Audit"]}, {}
        new = {"/cluster/sdn/vnets": [{"vnet": "new", "zone": "z", "type": "vnet"}],
               "/cluster/sdn/vnets?running": [],
               "/nodes/one/network": [{"iface": "vmbr0", "type": "bridge"}]}
        applied = "once the waiting change of the network new is applied"
        for kind, privs, config, value in (
            ("qemu", [AGENT_RIGHT], {"agent": 1}, "virtio=AA:BB:CC:00:00:01,bridge={}"),
            ("lxc", ["VM.Console"], {"cmode": "shell"}, "name=eth0,bridge={}"),
        ):
            for name, status, rights, waits in (
                ("vmbr0", "stopped", seen, None), ("gone0", "running", seen, None),
                ("gone0", "stopped", seen, "if node one has gone0"),
                ("gone0", "stopped", unseen, None),
                ("new", "stopped", seen, applied), ("new", "running", seen, None),
            ):
                found = self.ways([*privs, "VM.PowerMgmt"], {**config, "net0": value.format(name)},
                                  kind, inherited=rights, guest={"status": status}, **new)
                self.assertEqual(len(found), 1)
                only = found[0].get("only", "")
                self.assertEqual([one for one in ("gone0", applied) if one in only],
                                 [one for one in ("gone0", applied) if one in (waits or "")])
                self.assertIn(waits or "", only)

    def test_a_backup_of_a_template(self):
        """The node starts the machine with its disks and CDs for that, but not its devices."""
        base = {"template": 1, "ostype": "l26", "scsi0": "disks:base-100-disk-0", "agent": 1}
        works = "once storage old works on node one"

        def look(**config):
            found = self.examine(
                {"/vms/100": ["VM.Backup"], "/storage/old": [AUDIT], "/storage/disks": SPACE,
                 "/storage/bk": SPACE, "/mapping/usb/x": ["Mapping.Use"]}, {**base, **config},
                new=["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT, "VM.Config.CDROM"],
                stores=[DISKS, BACKUPS, {"storage": "old", "type": "dir", "active": 0,
                                         "content": "images,iso"}],
                guest={"status": "stopped", "template": 1}, **{"/cluster/mapping/usb": [
                    {"id": "x", "map": ["node=one,path=1"], "checks": [
                        {"severity": "error", "message": "not found"}]}]})["guests"][0]["ways"]
            return [step.get("only", "") for step in found if "back it up" in step["how"]]

        self.assertEqual([works in only for only in look()], [False])
        for value in ("old:iso/x.iso,media=cdrom", "old:100/vm-100-cloudinit.qcow2,media=cdrom"):
            self.assertEqual([works in only for only in look(ide2=value)], [True])

    def test_a_backup_does_not_read_every_disk(self):
        """The node only needs the storages of those that are in it, if it starts nothing."""
        works = "once storage old works on node one"
        for kind, disks, extra in (
            ("qemu", {"scsi0": "disks:vm-100-disk-0", "agent": 1}, ("scsi1", "{},backup=0")),
            ("lxc", {"rootfs": "disks:vm-100-disk-0", "unprivileged": 1}, ("mp0", "{},mp=/data")),
        ):
            config = {**disks, extra[0]: extra[1].format("old:vm-100-disk-1")}
            for status in ("running", "stopped"):
                found = self.ways(
                    ["VM.Backup"], config, kind, guest={"status": status},
                    paths={"/storage/old": [AUDIT], "/storage/disks": SPACE, "/storage/bk": SPACE},
                    new=["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT, "VM.Console"],
                    stores=[DISKS, BACKUPS, {**DISKS, "storage": "old", "active": 0}])
                found = [step for step in found if "back it up" in step["how"]]
                self.assertEqual(len(found), 1)
                starts = status == ("stopped" if kind == "qemu" else "running")
                self.assertEqual(works in found[0].get("only", ""), starts, (kind, status))

    def test_a_guest_that_leaves_with_a_storage_that_does_not_work(self):
        """To move it, the node needs every disk, and for a container the right kind of storage."""
        works = "once storage old works on node one"
        kinds = "once storage old is for disks of containers again"
        for kind, name in (("qemu", "scsi0"), ("lxc", "rootfs")):
            for status in ("stopped", "running"):
                for old, waits in (({}, None), ({"active": 0}, works),
                                   ({"content": "images"}, kinds if kind == "lxc" else None)):
                    found = self.ways(
                        ["VM.Migrate", "VM.Config.Disk"], {name: "old:subvol-100-disk-0"}, kind,
                        paths={"/storage/old": [AUDIT]}, guest={"status": status},
                        stores=[{"storage": "old", "type": "zfspool",
                                 "content": "images,rootdir", **old}])
                    found = [step["only"] for step in found if "migrate it" in step["how"]]
                    self.assertEqual(len(found), 1)
                    self.assertEqual([one for one in (works, kinds) if one in found[0]],
                                     [waits] if waits else [], (kind, status, old))

    def test_the_storages_of_other_snapshots(self):
        """To delete a newer snapshot, the node needs its storages, but not those of now."""
        qemu, works = "/nodes/one/qemu/100", "once storage old works on node one"
        system = {"agent": 1, "scsi0": "disks:vm-100-disk-0"}
        disk = {"scsi1": "old:vm-100-disk-1"}

        def look(first, second, **now):
            found = self.ways(
                ["VM.Snapshot", "VM.PowerMgmt", AGENT_RIGHT],
                {"scsi0": "disks:vm-100-disk-0", "parent": "b", **now},
                paths={"/storage/old": [AUDIT], "/storage/disks": [AUDIT]},
                stores=[{**DISKS, "type": "zfspool"}, {**DISKS, "storage": "old", "active": 0}],
                guest={"status": "stopped"}, **{
                    f"{qemu}/snapshot": [{"name": "current", "parent": "b"},
                                         {"name": "a", "snaptime": 1},
                                         {"name": "b", "snaptime": 2, "parent": "a"}],
                    f"{qemu}/snapshot/a/config": {**system, **first},
                    f"{qemu}/snapshot/b/config": second})
            return {step["how"].split(",")[0]: step.get("only", "") for step in found}

        for second, waits in (({"scsi0": system["scsi0"]}, False),
                              ({"scsi0": system["scsi0"], **disk}, True),
                              ({"scsi0": system["scsi0"], "vmstate": "old:vm-100-state-b"}, True)):
            found = look({}, second)
            self.assertEqual(list(found), ["delete its snapshots after a"])
            self.assertEqual([works in only for only in found.values()], [waits], second)
        # What the guest has now does not matter, but what it gets back does.
        for first, waits in (({}, False), (disk, True), ({"vmstate": "old:vm-100-state-a"}, True)):
            found = look(first, {"scsi0": system["scsi0"]}, **disk)
            self.assertEqual([works in only for only in found.values()], [waits], first)

    def test_a_cd_image_that_was_deleted(self):
        """A guest that has it in its settings goes on, but does not start again."""
        mine = ["VM.Audit", "VM.Console", "VM.PowerMgmt"]
        menu = "if neither its boot menu nor its disk has a password"
        waits, image = "if node one has cds:iso/x.iso", "cds:iso/x.iso"
        restart = "restart it and start a root shell from its boot menu"

        def look(*more, images=(), new=(), cds=ISOS, status="running", lock=None, **config):
            config = {"ostype": "l26", "scsi0": "disks:vm-100-disk-0",
                      "ide2": f"{image},media=cdrom", **config}
            found = self.ways(
                [*mine, *more], config, paths={
                    "/storage/cds": [AUDIT], "/storage/disks": SPACE, "/storage/bk": SPACE},
                stores=[DISKS, BACKUPS, cds], guest={"status": status, "lock": lock},
                new=["VM.Allocate", "VM.Console", "VM.PowerMgmt", *new],
                **{"/nodes/one/storage/cds/content?iso": [{"volid": name} for name in images]})
            # Existing boot-menu and backup behavior remains covered here. The separate
            # attached-CD method has its own missing-file and pending-media cases.
            return {step["how"]: (step.get("only"), step["needs"]) for step in found
                    if quenvelt.ATTACHED_CD not in step["how"]}

        self.assertEqual(look(images=[image]), {restart: (menu, ["VM.Console", "VM.PowerMgmt"])})
        # A reset does not read the image again, but a start does.
        reset = restart.replace("restart", "reset")
        self.assertEqual(look(), {reset: (menu, ["VM.Console", "VM.PowerMgmt"])})
        self.assertEqual({how: only for how, (only, _) in look(status="stopped").items()},
                         {restart: f"{menu} and {waits}"})
        agent = "switch on the guest agent, restart it and run commands or set a password as"
        for more, start in (([], agent), (["VM.Config.CDROM"], f"take out its CD, {agent}")):
            found = look(AGENT_RIGHT, "VM.Config.Options", *more, images=["cds:iso/other.iso"])
            only, needs = next(found[how] for how in found if how.startswith(start))
            self.assertEqual((waits in only, "VM.Config.CDROM" in needs), (not more, bool(more)))
        # It can take the CD out. For another CD, there is nothing to take out.
        only, needs = look("VM.Config.CDROM", status="stopped")[f"take out its CD, {restart}"]
        self.assertEqual(only, menu)
        self.assertIn("VM.Config.CDROM", needs)
        found = look("VM.Config.CDROM", status="stopped", lock="suspended")
        self.assertTrue(found)
        for how, (only, _) in found.items():  # nobody changes the settings of such a guest
            self.assertNotIn("take out its CD, re", how)
            self.assertIn(waits, only)
        found = look("VM.Config.CDROM", "VM.Config.Options", images=["cds:iso/other.iso"])
        self.assertNotIn(waits, found["start it from another CD and open its disk"][0])
        # The server starts a guest that is off for its backup, but not for a clone. What comes
        # out of that has the same CD.
        for status, right, how, only in (
            ("stopped", "VM.Backup", "back it up, restore it as a new guest", waits),
            ("running", "VM.Backup", "back it up, restore it as a new guest", None),
            ("stopped", "VM.Clone", "clone it as a new guest", None),
        ):
            # The storage has the image again if the first start works.
            found = look(right, status=status, new=["VM.Config.CDROM"])
            out = "" if only else ", take out its CD"
            self.assertEqual(found[f"{how}{out} and open that"][0],
                             f"{only} and {menu}" if only else menu)
            found = look(right, status=status)
            self.assertEqual(any(how in text for text in found), bool(only))
        # The same if its script or its CD is on a storage that does not work.
        for config in ({}, {"ide2": "none,media=cdrom", "hookscript": "cds:snippets/hook.pl"}):
            for state in ({"active": 0}, {"enabled": 0}):
                found = look("VM.Backup", images=[image], cds={**ISOS, **state}, **config)
                works = "once storage cds works on node one"
                copy = "back it up, restore it as a new guest and open that"
                self.assertEqual({how: only for how, (only, _) in found.items()},
                                 {reset: menu, copy: f"{works} and {menu}"})

    def test_booting_an_attached_cd_that_has_disappeared(self):
        """A reset keeps the open medium; a fresh start must wait for the missing file."""
        config = {"ostype": "win11", "ide2": "cds:iso/x.iso,media=cdrom"}
        mine = ["VM.PowerMgmt", "VM.Console"]
        for status in ("running", "stopped"):
            for extra in ([], ["VM.Config.CDROM"]):
                with self.subTest(status=status, extra=extra):
                    found = self.ways([*mine, *extra], config, stores=[ISOS],
                                      paths={"/storage/cds": [AUDIT]}, guest={"status": status})
                    self.assertEqual(len(found), 1)
                    text = "start it from an attached CD and open its disk"
                    self.assertEqual(found[0]["how"],
                                     ("reset it and " if status == "running" else "") + text)
                    self.assertEqual("if node one has cds:iso/x.iso" in found[0]["only"],
                                     status == "stopped")
                    self.assertNotIn("take out its CD", found[0]["how"])

    def test_a_restore_can_remove_a_missing_cd_before_starting(self):
        """Creation-time start does not hide the right to start after changing the copy."""
        config = {"ostype": "l26", "scsi0": "disks:vm-100-disk-0",
                  "ide2": "cds:iso/recovery.iso,media=cdrom"}
        target = ["VM.Allocate", "VM.Console", "VM.PowerMgmt", "VM.Config.CDROM"]
        answers = {"/nodes/one/storage/bk/content?backup": [backup(100, 1)],
                   SAVED: "\n".join(f"{key}: {value}" for key, value in config.items())}
        for version in ("8.4.21", "9.3.1"):
            for missing in (None, *target):
                with self.subTest(version=version, missing=missing):
                    found = self.copy([], config, "qemu", version=version,
                                      new=[r for r in target if r != missing],
                                      stores=[DISKS, BACKUPS, ISOS],
                                      paths={"/storage/cds": [AUDIT],
                                             "/storage/bk": [AUDIT, "Datastore.Allocate"]},
                                      guest={"status": "stopped"}, **answers)
                    self.assertEqual(bool(found), missing is None, found)
                    if found:
                        self.assertIn("take out its CD", found[0]["how"])
                        self.assertIn("VM.PowerMgmt", str(found[0]["needs"]))
                        self.assertIn("VM.Config.CDROM", str(found[0]["needs"]))
                        self.assertNotIn("cds:iso/recovery.iso", found[0].get("only", ""))

    def test_a_copy_cannot_remove_the_cd_that_it_needs(self):
        """The way into the copy must still exist after taking out a missing medium."""
        image = "cds:iso/recovery.iso"
        config = {"ostype": "win11", "scsi0": "disks:vm-100-disk-0",
                  "ide2": image + ",media=cdrom"}
        target = ["VM.Allocate", "VM.Console", "VM.PowerMgmt", "VM.Config.CDROM"]
        for version in ("8.4.21", "9.3.1"):
            for restored in (False, True):
                for present in (False, True):
                    with self.subTest(version=version, restored=restored, present=present):
                        paths = {"/storage/cds": [AUDIT]}
                        answers = {"/nodes/one/storage/cds/content?iso":
                                   [{"volid": image}] if present else []}
                        if restored:
                            paths["/storage/bk"] = [AUDIT, "Datastore.Allocate"]
                            answers.update({
                                "/nodes/one/storage/bk/content?backup": [backup(100, 1)],
                                SAVED: "\n".join(
                                    f"{key}: {value}" for key, value in config.items()),
                            })
                        found = self.copy([] if restored else ["VM.Clone"], config, "qemu",
                                          new=target, stores=[DISKS, BACKUPS, ISOS], paths=paths,
                                          version=version, guest={"status": "stopped"}, **answers)
                        self.assertEqual(bool(found), present, found)
                        self.assertFalse(any("take out its CD" in s["how"] for s in found))

    def test_a_restore_deletes_the_old_disks_of_a_container(self):
        """Older versions stop if they cannot, and the container is gone then."""
        works = "once storage old works on node one"
        mine = ["VM.Audit", "VM.Backup", "VM.Console", "VM.PowerMgmt", "VM.Allocate",
                "VM.Config.Options"]
        base = {"ostype": "debian", "unprivileged": 1}

        def look(version, state, rootfs="old:vm-101-disk-0", **more):
            """The ways to restore a backup of guest 100 over guest 101, and that over itself."""
            backups = [{"volid": f"bk:backup/vzdump-lxc-{number}-2026_01_01-01_00_00.tar",
                        "vmid": number, "ctime": 1} for number in (100, 101)]
            answers = {
                "/version": {"version": version}, "/cluster/resources": [
                    guest(100, "lxc"), guest(101, "lxc", status="stopped")],
                "/nodes/one/lxc/100/config": {**base, "rootfs": "disks:vm-100-disk-0"},
                "/nodes/one/lxc/101/config": {**base, "rootfs": rootfs, **more},
                "/nodes/one/storage": [DISKS, BACKUPS, {**DISKS, "storage": "old", **state}],
                "/nodes/one/storage/bk/content?backup": backups,
                SAVED: "ostype: debian\nunprivileged: 1\nrootfs: disks:vm-100-disk-0\n"}
            rights = {"/vms/100": ["VM.Audit", "VM.Backup"], "/vms/101": mine,
                      "/storage/disks": SPACE, "/storage/bk": SPACE, "/storage/old": [AUDIT]}
            found = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")["guests"]
            return [[step.get("only", "") for step in guest["ways"] if words in step["how"]]
                    for guest, words in zip(found, ("over guest 101", "restore its backup over"))]

        for version, waits in (("8.4.1", True), ("9.0.3", True), ("9.3.1", False)):
            for state in ({"active": 0}, {"enabled": 0}):
                other, itself = look(version, state)
                self.assertEqual([works in only for only in other], [waits], version)
                self.assertFalse([only for only in itself if (works in only) != waits], version)
                other, _ = look(version, state, "disks:vm-101-disk-0", unused0="old:vm-101-disk-1")
                self.assertEqual([works in only for only in other], [waits], version)
            other, _ = look(version, {})
            self.assertEqual([works in only for only in other], [False], version)

    def test_a_way_that_waits_does_not_hide_another_one(self):
        """The disk of a container is on a storage that does not work, but there is a backup."""
        config = {"ostype": "debian", "rootfs": "old:vm-100-disk-0", "unprivileged": 1}
        found = self.ways(
            ["VM.Backup", "VM.Console", "VM.PowerMgmt", "VM.Config.Options"], config, "lxc",
            paths={"/storage/disks": SPACE, "/storage/bk": SPACE, "/storage/old": SPACE},
            stores=[DISKS, BACKUPS, {**DISKS, "storage": "old", "active": 0}],
            guest={"status": "stopped"}, **{
                "/nodes/one/storage/bk/content?backup": [{
                    "volid": "bk:backup/vzdump-lxc-100-2026_01_01-01_00_00.tar", "vmid": 100,
                    "ctime": 1}],
                SAVED: "ostype: debian\nunprivileged: 1\nrootfs: old:vm-100-disk-0\n"})
        self.assertIn("restore its backup over itself, which deletes everything newer than the "
                      "backup, and open that", how(found))
        self.assertIn("switch its console to a root shell and restart it", how(found))
        # A restart that has to wait does not hide the keys on the console.
        for state, keys in (({}, False), ({"active": 0}, True)):
            found = self.ways(
                ["VM.Console", "VM.PowerMgmt"], {"ostype": "l26", "scsi0": "old:vm-100-disk-0"},
                paths={"/storage/old": [AUDIT]}, stores=[{**DISKS, "storage": "old", **state}])
            self.assertEqual(any("Ctrl+Alt+Del" in text for text in how(found)), keys)

    def test_the_networks_of_another_node(self):
        """A bridge of one node is not there on every other one, and a copy does not start then."""
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        store = {**BACKUPS, "shared": 1}
        use = {f"/sdn/zones/localnetwork/{name}": ["SDN.Use"] for name in ("vmbr0", "vmbr1")}
        rights = {"/storage/bk": SPACE, "/storage/disks": SPACE, **use,
                  "/vms/100": ["VM.Audit", "VM.Backup"]}
        menu = "if neither its boot menu nor its disk has a password"

        def look(config, two, more=(), three=None, **answers):
            nodes = ["one", "two"] + (["zed"] if three else [])
            answers = {
                "/nodes": [{"node": name} for name in nodes],
                "/nodes/one/network": [{"iface": name, "type": "bridge"}
                                       for name in ("vmbr0", "vmbr1")],
                "/nodes/two/network": two,
                "/nodes/zed/network": three,
                "/nodes/one/storage": [store],
                "/nodes/two/storage": [store, DISKS],
                "/nodes/zed/storage": [store, DISKS],
                "/nodes/one/storage/bk/content?backup": [],
                "/cluster/resources": [guest(100)],
                "/nodes/one/qemu/100/config": {"ostype": "l26", **config},
                **answers,
            }
            inherited = {"/vms": [*new, *more]}
            return quenvelt.examine(Fake(rights, inherited, answers=answers), "bob@pve")["guests"][
                0]["ways"]

        def bridges(*names):
            return [{"iface": name, "type": "bridge"} for name in names]

        one = {"net0": "virtio=AA,bridge=vmbr0"}
        both = {"net0": "bridge=vmbr1", "net1": "bridge=vmbr0"}
        for config, there, only in (
            (one, bridges("vmbr0"), menu),
            (one, bridges("vmbr1"), f"if node two has vmbr0 and {menu}"),
            (both, bridges("vmbr0"), f"if node two has vmbr1 and {menu}"),
            (both, [], f"if node two has vmbr0 and vmbr1 and {menu}"),
            ({}, [], menu),
            (one, quenvelt.Refused(500, "broken"), f"if node two has vmbr0 and {menu}"),
        ):
            self.assertEqual(look(config, there)[0]["only"], only)
        # It is better to change the network, if it may do that, or to take a node that has it.
        found = look(one, [], ["VM.Config.Network"])
        self.assertEqual(found[0]["only"], menu)
        self.assertIn("VM.Config.Network", found[0]["needs"][-1])
        self.assertEqual(look(one, [], three=bridges("vmbr0"))[0]["only"], menu)
        self.assertIn("node two has", look(one, [], three=bridges("vmbr1"))[0]["only"])
        # A deleted guest may have run on any node. Its backup says what it needs.
        rights["/storage/bk"], rights["/vms/100"] = WHOLE_STORAGE, []
        gone = {"/cluster/resources": [], "/cluster/nextid": "100",
                "/nodes/one/storage": [{**BACKUPS, "shared": 0}, DISKS],
                "/nodes/one/storage/bk/content?backup": [backup(100, 1)],
                SAVED: "ostype: l26\nnet0: virtio=AA,bridge=vmbr7\n"}
        rights["/sdn/zones/localnetwork/vmbr7"] = ["SDN.Use"]
        unsure = f"if node one has vmbr7 and {menu}"
        for there, only in (
            (bridges("vmbr7"), unsure),
            ([], f"if vmbr7 is a bridge of the node and not a network of a zone and {menu}"),
        ):
            self.assertEqual(look({}, there, **gone)[0]["only"], only)
        rights["/storage/bk"], rights["/vms/100"] = SPACE, ["VM.Audit", "VM.Backup"]
        # The other network has to be there as well. Version 8 does not do without one.
        rights["/sdn/zones/localnetwork/vmbr0"] = rights["/sdn/zones/localnetwork/vmbr7"] = []
        old, change = {"/version": {"version": "8.4.1"}}, ["VM.Config.Network"]
        broken = quenvelt.Refused(500, "broken")
        for there, three, only in (
            (bridges("vmbr1"), None, menu), ([], bridges("vmbr1"), menu),
            (bridges("vmbr0"), None, f"if node two has vmbr1 and {menu}"),
            (broken, None, f"if node two has vmbr1 and {menu}"),
        ):
            found = look(one, there, change, three=three, **old)
            self.assertEqual(found[0]["only"], only)
            self.assertIn("SDN.Use on /sdn/zones/localnetwork/vmbr1", found[0]["needs"])
        self.assertNotIn("SDN.Use", str(look(one, [], change)[0]["needs"]))
        rights["/sdn/zones/localnetwork/vmbr1"] = []
        self.assertEqual(look(one, bridges("vmbr1"), change, **old), [])
        rights.update(use)
        # The guest runs on its own node, so the networks are there, whatever the list says.
        for listed in ([], bridges("vmbr1")):
            found = look(one, bridges("vmbr0"), **{"/nodes/one/network": listed,
                                                   "/nodes/one/storage": [store, DISKS],
                                                   "/nodes/two/storage": [store]})
            self.assertEqual(found[0]["only"], menu)

    def test_backup_on_a_storage_of_another_node(self):
        """A shared storage gives the backup to every node that has it."""
        listed = "/nodes/two/storage/bk/content?backup"
        item = {"volid": "bk:backup/vzdump-qemu-300-x.vma", "vmid": 300, "subtype": "qemu"}
        rights = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Network"]
        for shared in (0, 1):
            store = {**BACKUPS, "shared": shared}
            answers = {
                "/nodes": [{"node": "one"}, {"node": "two"}, {"node": "zed"}],
                "/nodes/one/storage": [store],
                "/nodes/two/storage": [store],
                "/nodes/zed/storage": [store, DISKS],
                "/nodes/one/storage/bk/content?backup": [item] if shared else [],
                "/nodes/zed/storage/bk/content?backup": [item] if shared else [],
                listed: [item],
                "/cluster/nextid": "300",
            }
            report = quenvelt.examine(Fake(rights, {"/vms": new}, answers=answers), "bob@pve")
            self.assertEqual(report["guests"][0]["status"], "deleted")
            self.assertEqual(len(report["guests"][0]["ways"]), shared)

    def test_a_backup_over_the_guest_that_is_off(self):
        """It names the guest that is off, also if this one is on another node."""
        store = {**BACKUPS, "shared": 1}
        item = {"volid": "bk:backup/vzdump-lxc-300-x.tar", "vmid": 300, "subtype": "lxc"}
        config = {"ostype": "debian"}
        mine = ["VM.Audit", "VM.Allocate", "VM.Console", "VM.Config.Options"]
        for states in (("running", "stopped"), ("stopped", "running"), ("running", "running")):
            found = [guest(100, "lxc", status=states[0]),
                     guest(101, "lxc", status=states[1], node="two")]
            answers = {
                "/version": {"version": "8.4.22"},
                "/nodes": [{"node": "one"}, {"node": "two"}],
                "/cluster/resources": found,
                "/nodes/one/lxc/100/config": config,
                "/nodes/two/lxc/101/config": config,
                "/cluster/nextid": "300",
            }
            for node in ("one", "two"):
                answers[f"/nodes/{node}/storage"] = [store, DISKS]
                answers[f"/nodes/{node}/storage/bk/content?backup"] = [item]
            rights = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE,
                      "/vms/100": mine, "/vms/101": mine}
            report = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")
            ways = report["guests"][2]["ways"]
            self.assertEqual(len(ways), 1)
            if "stopped" in states:
                off = 100 + states.index("stopped")
                self.assertIn(f"over guest {off}, which is then lost", ways[0]["how"])
            self.assertEqual("once somebody stops" in ways[0]["only"], "stopped" not in states)

    def test_a_right_on_a_guest_that_no_longer_exists(self):
        """Deleting a guest can leave its permissions behind."""
        for privs, count in ((["VM.Audit", "VM.Console"], 0), (["VM.Console"], 1)):
            report = quenvelt.examine(Fake({"/vms/100": privs}), "bob@pve")
            self.assertEqual(len(report["guests"]), count)
        self.assertEqual(quenvelt.examine(Fake({"/vms/100": []}), "bob@pve")["guests"], [])
        for answer, count in (
            ("100", 0),
            (quenvelt.Refused(400, "x", '{"errors":{"vmid":"guest ID 100 was used before"}}'), 0),
            (quenvelt.Refused(400, "x", "100 is not below the upper boundary 50 of the range"), 0),
            (quenvelt.Refused(400, "x", '{"errors":{"vmid":"VM 100 already exists"}}'), 1),
            (quenvelt.Refused(400, "x", "guest ID 100 is already in use"), 1),
        ):
            fake = Fake({"/vms/100": ["VM.Console"]}, answers={"/cluster/nextid": answer})
            self.assertEqual(len(quenvelt.examine(fake, "bob@pve")["guests"]), count)

    def test_permissions_that_are_not_propagated(self):
        """The account can make an entry that is."""
        answers = {"/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {}}
        for rights, want in (
            ({"/vms": [ADMIN]}, ["give itself every right on it"]),
            ({"/vms": [ADMIN], "/vms/100": ["VM.Audit"]}, []),  # its own entry counts
            ({"/vms": ["VM.Audit"]}, []),
            ({"/nodes": [ADMIN]}, []),
        ):
            report = quenvelt.examine(Fake(rights, answers=answers), "bob@pve")
            self.assertEqual(how(report["guests"][0]["ways"])[:1], want)

    def test_a_right_that_is_propagated_but_taken_away_again(self):
        """The server shows a path with NoAccess like one without any entry: not at all."""
        fake = Fake({"/vms": [ADMIN], "/vms/100": []}, {"/vms": [ADMIN]})
        rights = quenvelt.Rights(fake)
        self.assertEqual(rights.ask("/vms/100"), set())
        self.assertEqual(rights.ask("/vms/101"), {ADMIN})
        for value in (0, "0"):  # then nobody can tell, unless others have a right there
            for others, unsure in ([], True), (["VM.Audit"], False):
                fake = Fake({"/vms": [], "/vms/100": []}, {"/vms": others})
                fake.rights["/vms"] = {ADMIN: value}
                rights = quenvelt.Rights(fake)
                self.assertEqual(rights.ask("/vms/100"), set())
                self.assertEqual(rights.vague, {"/vms/100": "/vms"} if unsure else {})
                self.assertEqual(rights.ask("/vms/101"), set() if unsure else {ADMIN, "VM.Audit"})
        fake.rights["/vms"] = {ADMIN: "1"}
        self.assertEqual(quenvelt.Rights(fake).ask("/vms/100"), set())

    def test_guests_that_it_may_not_list(self):
        words = "the account {} on all guests, but may not list them"
        for rights, above, want in (
            ({"/vms": [ADMIN]}, {}, [words.format("can give itself every right")]),
            ({}, {"/vms": ["VM.Console"]}, [words.format("has rights")]),
            ({}, {"/vms": ["VM.Console", "VM.Audit"]}, []),
            ({}, {"/vms": ["Pool.Audit"]}, []),
            ({"/vms": ["VM.Console"]}, {}, []),
        ):
            fake = Fake(rights, above, answers={"/cluster/resources": []})
            self.assertEqual(quenvelt.examine(fake, "bob@pve")["notes"], want)

    def test_one_question_for_all_guests_without_an_entry(self):
        fake = Fake({"/vms": ["VM.Audit"]}, {"/vms": ["VM.Audit"]})
        rights = quenvelt.Rights(fake)
        for number in range(100, 200):
            self.assertEqual(rights.on("/vms", number), {"VM.Audit"})
        self.assertEqual(len(fake.asked), 2)


def backup(number, when, **more):
    name = f"bk:backup/vzdump-qemu-{number}-2026_01_{when:02}-01_00_00.vma"
    return {"volid": name, "vmid": number, "ctime": when, "node": "one", **more}


class Names(unittest.TestCase):
    """What the account may do on one thing does not count for the others."""

    def test_guests_and_storages_with_any_name(self):
        """The rights that all others have come from a name that nobody uses."""
        paths = {"/vms": range(9 * 10**8, 10**9), "/storage": None, "/pool": None,
                 "/access/groups": None, "/sdn/zones/z/net": range(4095, 10000)}
        for path, numbers in paths.items():
            asked = set()
            for _ in range(20):
                fake = Fake({}, {path: ["VM.Audit"]})
                rights = quenvelt.Rights(fake)
                for _ in range(2):  # the answer counts for all
                    self.assertEqual(rights.below(path), {"VM.Audit"})
                self.assertEqual(rights.on(path, "other"), {"VM.Audit"})
                self.assertEqual(len(fake.asked), 2)
                name = fake.asked[1][1]["path"][len(path) + 1 :]
                self.assertTrue(int(name) in numbers if numbers else name.startswith("unused-"))
                asked.add(name)
            self.assertGreater(len(asked), 15)

    def test_an_entry_of_one_guest(self):
        agent = "VM.GuestAgent.Unrestricted"
        numbers = (100, 999999999)
        for every, one in (([], [agent]), ([agent], [])):
            answers = {f"/nodes/one/qemu/{number}/config": {"agent": 1} for number in numbers}
            answers["/cluster/resources"] = [guest(number) for number in numbers]
            fake = Fake({"/vms/999999999": ["VM.Audit", *one]}, {"/vms": ["VM.Audit", *every]},
                        answers=answers)
            found = {g["id"]: len(g["ways"]) for g in quenvelt.examine(fake, "bob@pve")["guests"]}
            self.assertEqual(found, {100: len(every), 999999999: len(one)})

    def test_an_entry_of_one_storage(self):
        whole = [AUDIT, "Datastore.Allocate"]
        stores = [BACKUPS, {**BACKUPS, "storage": "not-in-use"}]
        rights = {"/storage/not-in-use": [AUDIT, *SPACE], "/vms/100": ["VM.Backup"]}
        fake = Fake(rights, {"/storage": whole}, answers={
            "/nodes/one/storage": stores,
            "/nodes/one/storage/bk/content?backup": [backup(100, 1)],
            "/nodes/one/storage/not-in-use/content?backup": [backup(100, 1)],
        })
        found = quenvelt.examine(fake, "bob@pve")["backups"]
        self.assertEqual({entry["storage"]: entry["deletable"] for entry in found},
                         {"bk": 0, "not-in-use": 1})


class Backups(unittest.TestCase):
    def reach(self, rights, backups, seen=(), kind="dir", vms=()):
        fake = Fake(rights, {"/vms": vms})
        found = quenvelt.Rights(fake)
        store = {"content": {"backup"}, "type": kind, "backups": backups, "unknown": []}
        store["rights"] = found.on("/storage", "bk")
        return quenvelt.backup_reach(found, {"bk": store}, seen)[0]

    def test_a_protected_backup_that_is_the_newest(self):
        """Pruning does not count it, so it keeps one more."""
        prune = "prune, which leaves the newest backup of every guest"
        first = "remove the protection of the newest backups and "
        for protected, how in (((), prune), ((1,), prune), ((3,), first + prune),
                               ((1, 2, 3), first + prune)):
            saved = [backup(100, day, protected=int(day in protected)) for day in (1, 2, 3)]
            found = self.reach({"/storage/bk": WHOLE_STORAGE[:1]}, saved)
            self.assertEqual((found["ways"][0]["how"], found["deletable"]), (how, 2))

    def test_a_number_that_no_guest_can_have(self):
        """A backup server takes any number, a cluster only those from 100."""
        saved = {**backup(10, 1), "volid": "bk:backup/vm/10/2026-01-01T00:00:00Z"}
        store = {"storage": "bk", "type": "pbs", "content": "backup", "shared": 1}
        wrong = quenvelt.Refused(400, "Parameter verification failed.")
        mine = ["VM.Audit", "VM.Console", "VM.PowerMgmt", "VM.Backup"]
        found = quenvelt.examine(Fake({"/storage/bk": SPACE}, {"/vms": mine}, answers={
            "/nodes/one/storage": [store], "/nodes/one/storage/bk/content?backup": [saved],
            ("/cluster/nextid", 10): wrong, "/cluster/nextid": wrong}), "bob@pve")["guests"]
        self.assertEqual([(entry["id"], entry["status"], entry["ways"]) for entry in found],
                         [(10, "deleted", [])])

    def test_a_backup_from_version_3(self):
        """Its settings are in another format, but the server still makes a container of it."""
        name = "bk:backup/vzdump-openvz-100-2014_01_01-01_00_00.tar.gz"
        for more in ({"subtype": "openvz"}, {}):
            self.assertEqual(quenvelt.backup_kind({"volid": name, **more}), "lxc")
        rights = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
        new, listed = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"], "/nodes/one/storage/bk/content"
        fake = Fake(rights, {"/vms": new}, answers={
            "/nodes/one/storage": [BACKUPS, DISKS],
            f"{listed}?backup": [{**backup(100, 1), "volid": name, "subtype": "openvz"}],
            SAVED: 'ONBOOT="yes"\n'})
        found = quenvelt.examine(fake, "bob@pve")["guests"]
        self.assertEqual([entry["type"] for entry in found], ["lxc"])
        self.assertIn(quenvelt.BACKUP_UNREAD, found[0]["unknown"])
        self.assertTrue(found[0]["ways"])
        for step in found[0]["ways"]:
            self.assertIn("could not be read", step["only"])

    def test_the_counts_without_some_storages(self):
        """They are only a part then, and the report says so."""
        broken = quenvelt.Refused(500, "broken")
        for rights, listed, note in (
            ({"/storage/bk": SPACE}, [BACKUPS], None),
            ({"/storage/bk": SPACE}, broken, "the storages of node one are missing here: 500"),
            ({"/storage/x": ["Datastore.Allocate"]}, [],
             "there may be more storages: the account has Datastore.Allocate on /storage/x, but"),
        ):
            fake = Fake(rights, {"/vms": ["VM.Audit"]}, answers={
                "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {},
                "/nodes/one/storage": listed, "/nodes/one/storage/bk/content?backup": []})
            report = quenvelt.examine(fake, "bob@pve")
            least = "at least " if note else ""
            text = quenvelt.show(report)
            self.assertIn(f"Guests it can take over: {least}0 of 1\n", text)
            self.assertIn(f"Backups it can delete: {least}0 of 0", text)
            self.assertEqual([line.startswith(note or "") for line in report["notes"]],
                             [True] * bool(note))

    def test_a_number_with_zeros_in_front(self):
        """A backup server can have it. It is no backup of the guest with that number."""
        def saved(number, day):
            return {"volid": f"bk:backup/vm/{number}/2026-01-0{day}T00:00:00Z", "subtype": "qemu",
                    "vmid": int(number), "ctime": day, "node": "one"}

        both = [saved(number, day) for number in ("100", "00100") for day in (1, 2)]
        for backups, count in ((both, 1), (both[::-1], 1), (both[1:3], 0), (both[2:], 0)):
            entry = self.reach({"/storage/bk": WHOLE_STORAGE}, backups, kind="pbs")
            self.assertEqual((entry["seen"], entry["maybe"]), (len(backups), count))
        # A right on the guest does not count for it, but one on all guests does.
        for rights, vms, count in (({"/vms/100": ["VM.Backup"]}, (), 2), ({}, ["VM.Backup"], 4)):
            entry = self.reach({"/storage/bk": SPACE, **rights}, both, kind="pbs", vms=vms)
            self.assertEqual(entry["maybe"], count)

    def test_a_number_that_the_server_does_not_list(self):
        """No guest can have it, but the server still asks for a right on the guest with it."""
        day = "2026_01_01-00_00_00.vma"
        for name, on_guest, on_storage in (
            (f"vzdump-qemu-0100-{day}", 1, 0), (f"vzdump-qemu-99-{day}", 1, 0),
            ("vzdump-qemu-1234567890-old.vma", 1, 0), ("vzdump-lxc-99-x.tar", 1, 0),
            (f"vzdump-qemu-0-{day}", 0, 1), ("vzdump-qemu-99.vma", 0, 1), ("golden.vma", 0, 1),
            ("copy-99-x.vma", 0, 1), ("vzdump-other-99-x.vma", 0, 1),
        ):
            item = {"volid": f"bk:backup/{name}", "ctime": 1}
            for storage, vms, want in (
                (WHOLE_STORAGE, (), on_storage), (SPACE, ["VM.Backup"], on_guest),
                ([*WHOLE_STORAGE, *SPACE], ["VM.Backup"], 1), (SPACE, (), 0),
            ):
                entry = self.reach({"/storage/bk": storage}, [item], vms=vms)
                self.assertEqual((entry["deletable"], entry["maybe"]), (want, 0), (name, storage))
        # It is not the guest without the zeros, which the server lists.
        rights = {"/storage/bk": SPACE, "/vms/0100": []}
        for name, want in ((f"vzdump-qemu-0100-{day}", 0), (f"vzdump-qemu-100-{day}", 1)):
            item = {"volid": f"bk:backup/{name}", "ctime": 1, "vmid": 100}
            entry = self.reach(rights, [item], seen={100}, vms=["VM.Backup"])
            self.assertEqual(entry["deletable"], want, name)

    def test_the_kind_of_a_backup(self):
        """Only the start of the file name says it, not the storage or what follows the number."""
        date = "2026_01_01-01_00_00"
        for name, kind in (
            ("bk:backup/vzdump-{}-100-" + date + ".tar", None),
            ("vzdump-openvz-old:backup/vzdump-{}-100-" + date + ".tar", None),
            ("vzdump-lxc-old:backup/vzdump-{}-100-" + date + ".tar", None),
            ("bk:backup/vzdump-{}-100-" + date + "-vzdump-openvz-1.tar", None),
            ("bk:backup/vzdump-{}-100-" + date + "-vzdump-lxc-1.tar", None),
            ("vzdump-openvz-old:backup/ct/100/2026-01-01T00:00:00Z", "lxc"),
            ("vzdump-lxc-old:backup/vm/100/2026-01-01T00:00:00Z", "qemu"),
        ):
            for its in ("qemu", "lxc", "openvz") if kind is None else (kind,):
                item, want = {"volid": name.format(its)}, "lxc" if its == "openvz" else its
                for more in ({}, {"subtype": its}, {"subtype": "unknown"}):
                    self.assertEqual(quenvelt.type_of({**item, **more}), its, (name, more))
                    self.assertEqual(quenvelt.backup_kind({**item, **more}), want, (name, more))

    def test_a_number_that_another_guest_had(self):
        """Its old backup changes nothing for the guest that has the number now."""
        old = {**backup(100, 1), "volid": "old:backup/vzdump-lxc-100-2020_01_01-00_00_00.tar",
               "subtype": "lxc"}
        rights = {"/storage/bk": SPACE, "/storage/old": WHOLE_STORAGE, "/storage/disks": SPACE,
                  "/vms/100": ["VM.Audit", "VM.Config.Disk", AGENT_RIGHT, "Permissions.Modify"],
                  "/vms/101": ["VM.Audit", "Permissions.Modify"]}
        for hotplug in ("1", "0"):
            reports = []
            for backups in ([], [old]):
                fake = Fake(rights, answers={
                    "/cluster/resources": [guest(100), guest(101)],
                    "/nodes/one/storage": [BACKUPS, DISKS, {**BACKUPS, "storage": "old"}],
                    "/nodes/one/storage/old/content?backup": backups,
                    **{f"/nodes/one/qemu/{number}/config": {
                        "agent": 1, "ostype": "l26", "hotplug": hotplug,
                        "scsi0": f"disks:vm-{number}-disk-0"} for number in (100, 101)}})
                reports.append(quenvelt.examine(fake, "bob@pve"))
            self.assertEqual([entry["type"] for entry in reports[1]["guests"]],
                             ["qemu", "lxc", "qemu"])
            self.assertEqual(reports[1]["guests"][::2], reports[0]["guests"])
            entry = next(one for one in reports[1]["backups"] if one["storage"] == "bk")
            self.assertIn("it can give itself the right to see and delete those of guests 100, 101",
                          entry["unknown"])

    def test_a_right_on_the_path_above(self):
        """The server also lists a guest because somebody else has an entry on it, or for a pool."""
        see, take, up = ["VM.Audit"], "give itself every right on it", {"/vms": [ADMIN, "VM.Audit"]}
        pool, lab = ["VM.Audit", "VM.Snapshot"], {"/pool/lab": ["VM.Snapshot"]}
        both, more = [*pool, "VM.Clone"], {"/pool/two": ["VM.Clone", "VM.Audit"]}
        only = "if it and its groups have no entry on /vms/100"
        for listed, want, told in (
            ({}, [take], None),  # nobody has an entry
            ({"/vms/100": see}, [take], only),  # the same rights as on others
            ({"/vms/100": pool, **lab}, [take], only),  # these can come from the pool
            ({"/vms/100": both, **lab, **more}, [take], only),  # or from two of them
            ({"/vms/100": both, **lab}, [], None),
            ({"/vms/100": pool}, [], None), ({"/vms/100": ["VM.Backup"]}, [], None),  # its own
        ):
            fake = Fake({**up, **listed}, {"/vms": see}, answers={
                "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {}})
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]
            self.assertEqual((how(found["ways"]), found["unknown"]), (want, []), listed)
            self.assertEqual([step.get("only") for step in found["ways"]], [told] * len(want))
            self.assertEqual([step["needs"] for step in found["ways"]],
                             [[f"{ADMIN} on /vms"]] * len(want))

    def test_a_right_above_that_may_reach_the_backups_of_a_guest(self):
        """An entry for this guest could take it away, and then it cannot delete them."""
        see, whole = ["VM.Audit"], [ADMIN, "VM.Audit"]
        only = "if it and its groups have no entry on /vms/100"
        for listed, sure, maybe, need in (
            ({}, 1, 0, None), ({"/vms/100": see}, 0, 1, f"{ADMIN} on /vms"),
            ({"/vms/100": ["VM.Audit", "VM.Clone"]}, 0, 0, None),  # it has an entry
            ({"/vms/100": ["VM.Backup"]}, 1, 0, None), ({"/vms/100": [ADMIN]}, 1, 0, None),
        ):
            fake = Fake({"/vms": whole, "/storage/bk": [*WHOLE_STORAGE, *SPACE], **listed},
                        {"/vms": see},
                        answers={
                            "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {},
                            "/nodes/one/storage": [BACKUPS],
                            "/nodes/one/storage/bk/content?backup": [backup(100, 1)]})
            found = quenvelt.examine(fake, "bob@pve")["backups"][0]
            self.assertEqual((found["deletable"], found["maybe"]), (sure, maybe), listed)
            if need:
                self.assertEqual(found["ways"], [{"how": "delete them", "only": only, "needs": [
                    need, "Datastore.AllocateSpace on /storage/bk"]}])

    def test_backups_of_a_number_without_a_guest(self):
        """A permission can be there for a guest that nobody finds, and others see its backups."""
        text = "it can give itself the right to see and delete those of guest 150"
        for paths, there, want in (
            ({"/vms/150": [ADMIN]}, [], [text]), ({"/vms/150": ["VM.Backup"]}, [], []),
            ({"/vms/150": [ADMIN]}, [guest(150)], [text]), ({}, [], []),
            ({"/vms/150": [ADMIN, "VM.Backup"]}, [], []),
        ):
            fake = Fake({"/storage/bk": [AUDIT, *SPACE], **paths}, answers={
                "/cluster/resources": there, "/nodes/one/storage": [BACKUPS],
                "/cluster/nextid": "150", "/nodes/one/storage/bk/content?backup": []})
            found = quenvelt.examine(fake, "bob@pve")["backups"][0]["unknown"]
            self.assertEqual(found, want, (paths, there))

    def test_a_volume_for_cloud_init_is_no_disk(self):
        """The server does not copy it into another guest, whatever the settings say."""
        for kind, name, count in (
            ("qemu", "vm-100-cloudinit.qcow2", 0), ("qemu", "vm-100-disk-0.qcow2", 1),
            ("qemu", "vm-100-cloudinit-x.raw", 1), ("lxc", "vm-100-cloudinit.raw", 1),
        ):
            for slot in ("scsi0", "unused0") if kind == "qemu" else ("rootfs", "unused0"):
                mine, shell = ["VM.Audit", "VM.Config.Disk"], ["VM.Console"]
                config = {slot: f"disks:100/{name}"}
                rights = {"/vms/100": mine, "/vms/101": [*mine, *shell, AGENT_RIGHT],
                          "/storage/disks": WHOLE_STORAGE}
                fake = Fake(rights, answers={
                    "/cluster/resources": [guest(100, kind, status="stopped"), guest(101, kind)],
                    "/nodes/one/storage": [DISKS],
                    f"/nodes/one/{kind}/100/config": config,
                    f"/nodes/one/{kind}/101/config": {"agent": 1, "cmode": "shell"}})
                ways = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
                found = [step for step in ways if "attach its disk" in step["how"]]
                self.assertEqual(len(found), count, (kind, name, slot))

    def test_a_backup_in_an_old_format_takes_no_options(self):
        """Version 8 still restores it, but refuses to change any setting with it."""
        name = "bk:backup/vzdump-qemu-300-2012_01_01-01_00_00.{}"
        for ending, saved, option, count in (
            ("tar", "agent: 1\n", None, 1), ("tar", "agent: 1\ntemplate: 1\n", "template=0", 0),
            ("vma", "agent: 1\ntemplate: 1\n", "template=0", 1),
            ("tar", quenvelt.Refused(403, "no"), None, 1),
        ):
            all_guests = {"/vms": ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Options", AGENT_RIGHT]}
            stores = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE}
            item = backup(300, 1, volid=name.format(ending))
            fake = Fake({**all_guests, **stores}, all_guests, answers={
                "/version": {"version": "8.4.1"}, "/nodes/one/storage": [BACKUPS, DISKS],
                "/cluster/nextid": "300", SAVED: saved,
                "/nodes/one/storage/bk/content?backup": [item]})
            ways = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            found = [step["how"] for step in ways if "restore its backup" in step["how"]]
            self.assertEqual(len(found), count, (ending, saved))
            self.assertEqual([option in text for text in found if option], [True] * len(found)
                             if option else [])
        # If it cannot read them, it goes by the settings of now.
        for endings, count in ((["tar"], 0), (["vma"], 1),
                               (["tar", "vma"], 1), (["vma", "tar"], 1)):
            items = [backup(300, n, volid=name.format(end)) for n, end in enumerate(endings, 1)]
            fake = Fake({**all_guests, **stores, "/vms/300": ["VM.Audit"]}, all_guests, answers={
                "/version": {"version": "8.4.1"}, "/nodes/one/storage": [BACKUPS, DISKS],
                "/cluster/resources": [guest(300, status="stopped", template=1)],
                "/nodes/one/qemu/300/config": {"agent": 1, "template": 1},
                "/cluster/nextid": "301", SAVED: quenvelt.Refused(500, "no"),
                "/nodes/one/storage/bk/content?backup": items})
            ways = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            found = [step for step in ways if "restore its backup" in step["how"]]
            self.assertEqual(["template=0" in step["how"] for step in found], [True] * count)

    def test_every_backup_keeps_its_format_and_its_nodes(self):
        """One in an old format is no reason to leave out a newer one, or to trust another node."""
        name, no = "bk:backup/vzdump-qemu-300-2012_01_0{}-01_00_00.{}", quenvelt.Refused(500, "no")
        yes, template = "agent: 1\n", "agent: 1\ntemplate: 1\n"
        old, new, unknown = "8.4.1", "10.0.1", "9.1.1"
        only = "with qemu-server older than 9.2.25"
        for files, shared, saved, one, two, want in (
            # The same settings in both: the one that takes an option counts, also if it is older.
            (["one tar", "one vma"], 0, template, old, old, [("one", True, "")]),
            (["one vma", "one tar"], 0, template, old, old, [("one", True, "")]),
            (["one tar", "two vma"], 0, template, old, old, [("two", True, "")]),
            (["one tar.gz", "one vma"], 0, yes, old, old, [("one", False, "")]),
            # In a shared storage, the version of the node counts that restores it.
            (["one tar"], 1, yes, old, new, [("one", False, "")]),
            (["one tar"], 1, no, new, old, [("two", False, "")]),
            (["one tar"], 1, no, new, new, []),
            (["one tar"], 1, no, new, unknown, [("two", False, only)]),
            (["one tar"], 1, yes, unknown, new, [("one", False, "")]),
            (["one tar"], 0, no, unknown, old, [("one", False, only)]),
            (["one tar"], 0, no, new, old, []),
            (["one vma"], 1, yes, new, new, [("one", False, "")]),
            # Two that it cannot read
            (["one tar", "two vma"], 0, no, old, unknown, [("one", False, "")]),
            (["one tar", "two vma"], 0, no, unknown, unknown, [("two", False, "")]),
        ):
            everywhere = {"/vms": ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Options", AGENT_RIGHT]}
            answers = {"/version": {"version": one}, "/cluster/nextid": "300", "/nodes": [
                {"node": node, "status": "online"} for node in ("one", "two")]}
            for node, version in (("one", one), ("two", two)):
                items = [backup(300, 9 - n, volid=name.format(9 - n, file.split()[1]))
                         for n, file in enumerate(files) if shared or file.startswith(node)]
                answers.update({
                    f"/nodes/{node}/version": {"version": version},
                    f"/nodes/{node}/storage": [{**BACKUPS, "shared": shared}, DISKS],
                    f"/nodes/{node}/vzdump/extractconfig": saved,
                    f"/nodes/{node}/storage/bk/content?backup": items})
            fake = Fake({**everywhere, "/storage/bk": WHOLE_STORAGE, "/storage/disks": SPACE},
                        everywhere, answers=answers)
            found = quenvelt.examine(fake, "bob@pve")["guests"]
            found = [step for step in found[0]["ways"] if "restore" in step["how"]] if found else []
            told = [("two" if "node two" in step["how"] else "one", "template=0" in step["how"],
                     only if only in step.get("only", "") else "") for step in found]
            self.assertEqual(told, want, (files, shared, saved, one, two, found))

    def test_a_disk_in_a_guest_whose_number_another_one_had(self):
        """The settings of the guest of now still count, and not that this one is gone."""
        old = {**backup(101, 1), "volid": "bk:backup/vzdump-lxc-101-2020_01_01-00_00_00.tar",
               "subtype": "lxc"}
        rights = {"/storage/bk": WHOLE_STORAGE, "/storage/disks": WHOLE_STORAGE,
                  "/vms/100": ["VM.Audit"], "/vms/101": ["VM.Audit", "VM.Config.Disk", AGENT_RIGHT]}
        found = []
        for backups in ([], [old]):
            fake = Fake(rights, answers={
                "/cluster/resources": [guest(100), guest(101)],
                "/nodes/one/storage": [BACKUPS, DISKS],
                "/nodes/one/storage/bk/content?backup": backups,
                **{f"/nodes/one/qemu/{number}/config": {
                    "agent": 1, "ostype": "l26", "scsi0": f"disks:vm-{number}-disk-0"}
                   for number in (100, 101)}})
            found.append(quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"])
        self.assertTrue(found[0])
        self.assertEqual(found[1], found[0])

    def test_backups_that_it_can_give_itself(self):
        """It does not see them now, so the report says what is missing in the list."""
        move, start = ["VM.Allocate", "VM.Audit"], "it can give itself the right to see"
        fill = ["Pool.Allocate", "Pool.Audit"]
        moved = "it can see and delete those of guest 100 once it moves it into the pool lab"
        server = {**BACKUPS, "type": "pbs"}
        for rights, below, words in (
            ({"/storage/bk": [AUDIT, "Permissions.Modify"]}, (), [start + " all of them"]),
            ({"/storage/bk": SPACE, "/vms/100": ["Permissions.Modify"]}, (),
             [start + " and delete those of guest 100"]),
            ({"/storage/bk": SPACE}, ["Permissions.Modify"],
             [start + " and delete those of any guest"]),
            ({"/storage/bk": SPACE, "/vms/100": move, "/pool/lab": [*fill, "VM.Backup"]}, (),
             [moved]),
            ({"/storage/bk": SPACE, "/vms/100": move, "/pool/lab": fill}, (), []),
            ({"/storage/bk": SPACE, "/vms/100": move[1:], "/pool/lab": [*fill, "VM.Backup"]}, (),
             []),
            ({"/storage/bk": [AUDIT], "/vms/100": ["Permissions.Modify"]}, (), []),
        ):
            fake = Fake(rights, {"/vms": below}, answers={
                "/cluster/resources": [guest(100)], "/pools": [{"poolid": "lab"}],
                "/nodes/one/storage": [BACKUPS], "/nodes/one/qemu/100/config": {}})
            for storage in (BACKUPS, server):  # a backup server may keep them
                fake.answers["/nodes/one/storage"] = [storage]
                entry = quenvelt.examine(fake, "bob@pve")["backups"][0]
                told = [x for x in entry["unknown"] if x.startswith((start, "it can see"))]
                if storage is server:
                    words = [line.replace(" and delete", "") for line in words]
                self.assertEqual(told, words, rights)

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

    def test_a_backup_that_somebody_renamed(self):
        """Pruning leaves it alone, and it is not the newest one that stays instead of another."""
        whole = {"/storage/bk": ["Datastore.Allocate"]}
        both = {"/storage/bk": SPACE, "/vms/100": ["VM.Backup"]}
        date = "2026_01_0{}-01_00_00"

        def item(day, name):
            return backup(100, day, volid=f"bk:backup/{name.format(date.format(day))}")

        usual = "vzdump-qemu-100-{}.vma.zst"
        self.assertEqual(self.reach(whole, [item(1, usual), item(2, usual)])["deletable"], 1)
        for name in ("vzdump-qemu-100-{}.before-upgrade.vma.zst", "vzdump-qemu-100-{}.vma.zst.vma",
                     "vzdump-qemu-100-{}-old.vma", "my-vzdump-qemu-100-{}.vma",
                     "vzdump-qemu-100-{}.vma.xz", "vzdump-qemu-100-x{}.vma",
                     "vzdump-qemu-99-{}.vma", "vzdump-openvz-100-{}.tar",  # that is another kind
                     "vzdump-qemu-0100-{}.vma"):
            for items in ([item(1, name), item(2, usual)], [item(1, usual), item(2, name)],
                          [item(1, name), item(2, name)][: 1 if "openvz" in name else 2]):
                self.assertEqual(self.reach(whole, items)["deletable"], 0, name)
                # A right on guest 100 is none on 0100.
                count = sum("-0100-" not in one["volid"] for one in items)
                self.assertEqual(self.reach(both, items)["deletable"], count, name)
        for end in ("tgz", "tar", "tar.gz", "tar.lzo", "tar.zst", "tar.bz2", "vma", "vma.bz2"):
            items = [item(1, "vzdump-lxc-100-{}." + end), item(2, "vzdump-lxc-100-{}.tar")]
            self.assertEqual(self.reach(whole, items)["deletable"], 1, end)
        for day, count in (("2026_02_28-23_59_59", 1), ("2026_02_29-01_00_00", 0),
                           ("2024_02_29-01_00_00", 1), ("2026_13_01-01_00_00", 0),
                           ("2026_01_01-24_00_00", 0)):
            items = [item(1, f"vzdump-qemu-100-{day}.vma"), item(9, usual)]
            self.assertEqual(self.reach(whole, items)["deletable"], count, day)

    def test_backups_of_the_same_time(self):
        """Pruning keeps only one of them, such as when somebody packed one again."""
        rights = {"/storage/bk": ["Datastore.Allocate"]}
        names = ("vma", "vma.zst", "vma.gz")
        same = [{**backup(100, 5), "volid": f"bk:backup/vzdump-qemu-100-2026_12_01-00_00_00.{x}"}
                for x in names]
        elsewhere = {**same[0], "node": "two"}
        for backups, count in ((same[:1], 0), (same[:2], 1), (same, 2), ([*same, elsewhere], 2),
                               ([*same, backup(100, 9)], 3), ([backup(100, 9), *same], 3),
                               ([backup(100, 1), *same], 3)):
            self.assertEqual(self.reach(rights, backups)["deletable"], count)
        for old, new in ((1, 0), (0, 1)):  # the newest one stays, in any order
            backups = [backup(100, 1, protected=old), backup(100, 2, protected=new)]
            for order in (backups, backups[::-1]):
                self.assertEqual(self.reach(rights, order)["protected"], old)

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
        entry = self.reach(rights, backups, kind="pbs")
        # The backup server has a list of its own of what the node may do there.
        self.assertEqual((entry["deletable"], entry["maybe"], entry["guests"]), (0, 1, [100]))
        self.assertEqual([step["only"] for step in entry["ways"]],
                         ["if the backup server lets the node delete them"])
        entry = self.reach(rights, backups)
        self.assertEqual((entry["deletable"], entry["maybe"]), (0, 0))

    def test_storage_without_backups(self):
        fake = Fake({"/storage/x": ["Datastore.Allocate"]})
        rights = quenvelt.Rights(fake)
        store = {"content": {"iso"}, "type": "dir", "backups": [], "rights": set()}
        self.assertEqual(quenvelt.backup_reach(rights, {"x": store}), [])

    def test_a_guest_without_rights(self):
        """NoAccess on one guest is not in the first answer of the server."""
        rights = {"/storage/bk": SPACE, "/vms": ["VM.Backup"], "/vms/100": []}
        entry = self.reach(rights, [backup(100, 1), backup(101, 1)], vms=["VM.Backup"])
        self.assertEqual(entry["guests"], [101])

    def test_storages(self):
        entry = {"storage": "nas", "type": "nfs", "content": "backup,iso", "shared": 1}
        own = {**entry, "storage": "own", "shared": 0}
        off = {"node": "off", "status": "offline"}
        answers = {"/nodes": [{"node": "one"}, {"node": "two"}, off]}
        for name in ("one", "two"):
            answers[f"/nodes/{name}/storage"] = [
                entry,
                own,
                {**own, "storage": "z", "active": 0},
                {**own, "storage": "y", "enabled": 0},
                {**entry, "storage": "cds", "content": "iso"},
            ]
            answers[f"/nodes/{name}/storage/cds/content?iso"] = [{"volid": "cds:iso/x.iso"}]
            answers[f"/nodes/{name}/storage/nas/content?backup"] = [{"vmid": 1}]
            answers[f"/nodes/{name}/storage/own/content?backup"] = [{"vmid": 1}]
            answers[f"/nodes/{name}/storage/own/content?iso"] = [{"volid": "own:iso/x.iso"}]
        notes, fake = [], Fake({}, {"/storage": WHOLE_STORAGE}, answers=answers)
        rights = quenvelt.Rights(fake)
        nodes = quenvelt.Nodes(fake, rights, quenvelt.Release("9.3.1"))
        found = quenvelt.read_storages(nodes, rights, notes)
        count = {name: len(storage["backups"]) for name, storage in found.items()}
        self.assertEqual(count, {"nas": 1, "own": 2, "z": 0, "y": 0, "cds": 0})
        self.assertEqual((found["y"]["nodes"], found["cds"]["cds"]), (set(), {None}))
        self.assertEqual(found["own"]["cds"], {"one", "two"})
        self.assertEqual((found["nas"]["shared"], found["own"]["shared"]), (True, False))
        text = " ".join(notes)
        for part in ("storage y", "storage cds"):
            self.assertNotIn(part, text)
        for part in ("node off is offline", "storage nas are missing"):
            self.assertIn(part, text)
        # Every node has files of its own, but one is enough for a storage that they share.
        gone = "it was not read on off: node off is offline"
        self.assertEqual(found["z"]["unknown"], ["it does not work on one and two", gone])
        self.assertEqual((found["own"]["unknown"], found["cds"]["unknown"]), ([gone], []))
        self.assertEqual([gone in text for text in found["nas"]["unknown"]], [])


WHOLE = """\
bob@pve on pve (Proxmox VE 9.3.1)

Full control of Proxmox: MAYBE
  - can put a user into these groups: ops
  - can log in as these users: eve@pve
      but may not see what they are allowed to do
  - can make an API token for these users: amy@ldap
      but only with libpve-access-control older than 9.2.1

Guests it can take over: 2 of 4
  100 web, 101 (deleted)
    - open it (on Mondays)
        with VM.Console, SDN.Use
Guests it can only read from: 1 of 4
  102 (name not visible)
    - read it
Guests where ways may be missing: 1
  103 (name not visible)
    - it rains

Backups it can delete: at least 3 of 7, and maybe 1 more
  a: 3, of guests 100, 101
    - open it (on Mondays)
        with VM.Console, SDN.Use
    1 protected, but it can remove the protection
  a: may have more backups, since it snows
  b: 0 and maybe 1 more
  b: can read the files inside 2 backups (if the backup server lets the node read them), in \
virtual machines only from known file systems

Note: something"""


class Random(unittest.TestCase):
    """Random permissions, against a slow and simple model that tries all that the server allows."""

    ROLES = {
        "Agent": ["VM.Audit", AGENT_RIGHT], "See": ["VM.Audit"], "All": [ADMIN],
        "Change": ["User.Modify"], "Store": [*WHOLE_STORAGE, *SPACE], "Backup": ["VM.Backup"],
        "Fill": ["Sys.Modify", "Sys.Audit"], "Other": [AUDIT, "Pool.Audit"],
    }
    USERS = ("bob@pve", "eve@pve", "ann@ldap")
    PATHS = ("/", "/vms", "/vms/100", "/storage", "/storage/bk", "/pool/lab", "/access",
             "/access/groups", "/access/groups/a", "/access/groups/b", "/access/realm/pve")

    def setUp(self):
        fast = mock.patch.object(quenvelt, "TRIES", 600)  # it has to say if that is not enough
        fast.start()
        self.addCleanup(fast.stop)

    def world(self, chance):
        """An account, and a cluster with a guest and its backups that this account asks."""
        me = chance.choice(("bob@pve", "bob@pve", "bob@pve!t"))
        groups = {name: {user for user in self.USERS if chance.random() < 0.4} for name in "ab"}
        acl = [entry("bob@pve", chance.choice(("PVEAuditor", "Fill", "PVEAuditor")), "/access")]
        acl += [entry(me, acl[0]["roleid"], "/access")] if "!" in me else []
        if chance.random() < 0.6:  # so that it sees the pool and the backups
            acl += [entry(who, role, path) for who in sorted({me, "bob@pve"})
                    for role, path in (("Other", "/pool/lab"), ("Store", "/storage"))]
        names = [*self.USERS[:2], me, "a", "b", "a", "b"]
        roles = [*self.ROLES, "NoAccess", "NoAccess", "PVEUserAdmin", "PVEVMUser", "PVEAuditor"]
        for _ in range(chance.randint(2, 8)):
            new = entry(chance.choice(names), chance.choice(roles), chance.choice(self.PATHS),
                        int(chance.random() < 0.8))
            same = any(all(e[key] == new[key] for key in ("path", "ugid", "roleid")) for e in acl)
            rare = new["path"] == "/" and new["roleid"] == "All"  # nothing is left to do then
            if not same and (not rare or chance.random() < 0.2):
                acl.append(new)
        members = [path for path in ("/vms/100", "/storage/bk") if chance.random() < 0.5]
        limited = {me: chance.randint(0, 1)} if "!" in me else {}
        cluster = Cluster(
            me, acl, self.ROLES, groups, {"lab": members}, limited,
            **{"/version": {"version": "9.3.1"}, "/nodes/one/storage": [BACKUPS],
               "/access/domains": [{"realm": "pve", "type": "pve"},
                                   {"realm": "ldap", "type": "ldap"}],
               "/access/tfa": [], "/cluster/resources": [guest(100)],
               "/nodes/one/qemu/100/config": {"agent": 1, "ostype": "l26"},
               "/nodes/one/storage/bk/content?backup": [backup(100, when) for when in (1, 2)]})
        shown = {"User.Modify", "Sys.Audit"}  # what it takes to see a user, and all of its groups
        sees = [name for name in groups if shown & set(cluster.on(f"/access/groups/{name}"))]
        cluster.answers["/access/users"] = [
            {"userid": user, "groups": ",".join(name for name in groups if user in groups[name])}
            for user in (*self.USERS, "root@pam")
            if user == me or shown & set(cluster.on("/access/groups"))
            or any(user in groups[name] for name in sees)]
        return me, cluster

    def everything(self, cluster, me):
        """All rights on every path of all accounts that it can turn itself into, and how."""
        every = Cluster.BUILT_IN["Administrator"]
        paths = (*self.PATHS, "/access/realm")

        def after(who, groups, acl, filled):
            roles = dict.fromkeys(self.ROLES, every) if filled else self.ROLES
            limited = {**cluster.limited, **{name: 1 for name in who if name.endswith("!new")}}
            some = Cluster(None, acl, roles, groups, cluster.pools, limited)
            return {name: {path: set(some.rights_of(name, path)) for path in paths}
                    for name in who}

        start = (frozenset([me]), {n: frozenset(m) for n, m in cluster.groups.items()}, (), False)
        queue, seen, found = [(start, ())], set(), []
        for (who, groups, extra, filled), did in queue:
            old, first = None, (who, tuple(sorted(groups.items())), extra, filled)
            if first in seen:
                continue
            seen.add(first)
            while old != (extra, filled):  # what it can give itself, until there is no more
                old = extra, filled
                acl = [e for e in cluster.acl if (e["path"], e["ugid"]) not in extra
                       and (e["type"] != "group" or e["ugid"] in groups)]
                acl += [entry(name, "Administrator", path) for path, name in extra]
                rights = after(who, groups, acl, filled)
                for name in who:
                    filled = filled or "Sys.Modify" in rights[name]["/access"]
                    more = {(path, one) for path in paths if ADMIN in rights[name][path]
                            for some in who for one in (some, some.partition("!")[0])}
                    extra = tuple(sorted({*extra, *more}))
            state = (who, tuple(sorted(groups.items())), extra, filled)
            if state in seen and state != first:
                continue
            seen.add(state)
            found += [(did, some) for some in rights.values()]
            if any(ADMIN in some["/"] for some in rights.values()) or len(did) > 2:
                continue
            for name in who:
                there, users = rights[name], [*self.USERS, *(n for n in who if "new" in n)]
                whole = "User.Modify" in there["/access/groups"]
                mine = [g for g in groups
                        if whole or "User.Modify" in there[f"/access/groups/{g}"]]
                changes = [set(some) for size in range(len(mine) + 1)
                           for some in itertools.combinations(mine, size)]
                makes = "Realm.AllocateUser" in there["/access/realm/pve"]
                for user in users:
                    if not whole and not any(user in groups[g] for g in mine):
                        continue
                    now = {g for g in groups if user in groups[g]}
                    for some in [c for c in changes if c or whole] + [now | c for c in changes]:
                        new = {g: groups[g] | {user} if g in some else groups[g] - {user}
                               for g in groups}
                        queue.append(((who, new, extra, filled), (*did, f"{user} in {some}")))
                    if makes and "!" not in name and user.endswith("@pve"):
                        new = (who | {user}, groups, extra, filled)
                        queue.append((new, (*did, f"password of {user}")))
                    if extra and "!" not in user:  # it only has the rights that it gives to it
                        new = (who | {f"{user}!new"}, groups, extra, filled)
                        queue.append((new, (*did, f"token of {user}")))
                for some in changes if makes else ():
                    new = {g: groups[g] | {"new@pve"} if g in some else groups[g] for g in groups}
                    if some or whole:
                        queue.append(((who | {"new@pve"}, new, extra, filled), (*did, "new user")))
                if "Group.Allocate" in there["/access/groups"]:
                    for old in [g for g in groups if name.partition("!")[0] in groups[g]]:
                        new = {g: groups[g] for g in groups if g != old}
                        queue.append(((who, new, extra, filled), (*did, f"no {old}")))
                if "Realm.Allocate" in there["/access/realm"]:  # so any login server lets it in
                    none = {g: groups[g] - {"ann@ldap"} for g in groups}
                    for user, new in (("ann@ldap", groups), ("ann@ldap", none), ("n@ldap", groups)):
                        queue.append(((who | {user}, new, extra, filled), (*did, f"as {user}")))
        return found

    def test_the_rights_of_every_account(self):
        """The rights that it works out itself, and if they go further down."""
        for seed in range(500):
            me, cluster = self.world(random.Random(seed))
            world = quenvelt.read_world(cluster, me, quenvelt.Rights(cluster))
            listed = {account["userid"] for account in cluster.answers["/access/users"]}
            hidden = me.partition("!")[0] not in listed
            if world is None:  # a token may not see in which groups its user is
                self.assertTrue(hidden or "Sys.Audit" not in cluster.on("/access"), seed)
            for name in {me, *listed} - {me if hidden else None} if world else ():
                for path in self.PATHS:
                    # Of the others, it cannot know which rights a hidden pool gives or takes.
                    pools = {n: m for n, m in cluster.pools.items() if n in world.names}
                    want = Cluster(None, cluster.acl, self.ROLES, cluster.groups, pools,
                                   cluster.limited).rights_of(name, path)
                    if path != "/pool/lab" or pools:
                        got = world.privs(name, path)
                        got = {right: int(stays) for right, stays in got.items()}
                        self.assertEqual(got, want, (seed, name, path))

    def test_an_answer_that_does_not_come(self):
        """The report then says the same as if the server had refused to answer this question."""

        class Failing:
            host = "pve.example.com"

            def __init__(self, server, question=None, error=None):
                self.server, self.question, self.error, self.count = server, question, error, 0
                self.asked = []

            def get(self, where, **params):
                self.asked.append((where, params))
                if (where, params) == self.question:
                    self.count += 1
                    raise self.error
                return self.server.get(where, **params)

        seen = collections.Counter()
        for seed in range(10):
            me, cluster = self.world(random.Random(seed))
            first = Failing(cluster)
            quenvelt.examine(first, me)
            own = [params for where, params in first.asked if where == "/access/permissions"]
            self.assertLess(len(own), 25)  # it does not ask again after every change
            for question in (asked for asked in first.asked if not asked[0].startswith("/nodes/")):
                texts = []
                for error in (quenvelt.Refused(500, "broken"), quenvelt.NoAnswer("broken")):
                    server = Failing(cluster, question, error)
                    try:
                        text = quenvelt.show(quenvelt.examine(server, me))
                    except (quenvelt.Refused, quenvelt.NoAnswer) as end:
                        self.assertIs(end, error)
                        text = "the end"
                    self.assertLessEqual(server.count, 1)  # it can take long until it gives up
                    texts.append(re.sub("500 broken", "broken", text))
                self.assertEqual(*texts, (seed, question))
                seen[question[0], texts[0] == "the end"] += 1
        for question in ("/access/tfa", "/pools", "/cluster/sdn/vnets", "/cluster/replication"):
            self.assertGreater(seen[question, False], 0, question)
            self.assertEqual(seen[question, True], 0, question)
        self.assertEqual(seen["/version", False], 0)

    def test_every_change(self):
        """What it says is possible, and what it does not say is not."""
        seen = collections.Counter()
        for seed in range(110):
            me, cluster = self.world(random.Random(seed))
            report, found = cluster.examine(), self.everything(cluster, me)
            full = any(ADMIN in rights["/"] for _, rights in found)
            says = [step for step in report["full_control"] if "only" not in step]
            known = not report["unknown"] and "Pool.Audit" in cluster.on("/pool/lab")
            with self.subTest(seed=seed, me=me, acl=cluster.acl, groups=cluster.groups,
                              pools=cluster.pools, limited=cluster.limited):
                self.assertLessEqual(bool(says), full)
                seen["full", full] += 1
                if full:
                    self.assertTrue(report["full_control"] or report["unknown"])
                    continue
                opens = any(
                    {AGENT_RIGHT, ADMIN} & rights["/vms/100"]
                    or {"VM.Console", "VM.PowerMgmt"} <= rights["/vms/100"]  # its boot menu
                    for _, rights in found)
                ways = report["guests"][0]["ways"] if report["guests"] else []
                ways = [step for step in ways if not step.get("reads")]
                sure = [step for step in ways if "is in no pool" not in step.get("only", "")
                        and "not in the pool" not in step.get("only", "")]
                self.assertLessEqual(bool(sure), opens, ways)
                seen["guest", opens] += 1
                if known and report["guests"]:
                    self.assertEqual(bool(ways), opens, ways)
                if known and report["backups"] and report["backups"][0]["seen"] == 2:
                    count = 0
                    for old in (False, True):
                        count += any(
                            {"Datastore.AllocateSpace", ADMIN} & rights["/storage/bk"]
                            and {"VM.Backup", ADMIN} & rights["/vms/100"]
                            or old and {"Datastore.Allocate", ADMIN} & rights["/storage/bk"]
                            for _, rights in found)
                    entry_ = report["backups"][0]
                    self.assertEqual(entry_["deletable"] + entry_["maybe"], count, entry_["ways"])
                    seen["backups", count] += 1
        self.assertGreater(min(seen.values()), 5, seen)


class Versions(unittest.TestCase):
    """Every node may have another version, and not every account sees the packages."""

    def test_order(self):
        """As dpkg sorts them."""
        names = ["9.2~rc1", "9.2", "9.2-1", "9.2-2~bpo", "9.2-2", "9.2a", "9.2+pve1", "9.2.9",
                 "9.2.11", "10.0", "1:1.0"]
        self.assertEqual(sorted(names[::-1], key=quenvelt.order), names)
        self.assertEqual(quenvelt.order("9.02"), quenvelt.order("9.2"))
        for same in ("9.2-0", "9.2-00", "0:9.2"):
            self.assertEqual(quenvelt.order(same), quenvelt.order("9.2"), same)
        names = ["9.2~~", "9.2~", "9.2-0~~a", "9.2-0~test1", "9.2-0", "9.2-0a", "9.2-0+a",
                 "9.2-0.1"]
        self.assertEqual(sorted(names[::-1], key=quenvelt.order), names)

    def test_nodes_of_both_versions(self):
        """The guest agent asks for another privilege in Proxmox VE 8, and both nodes check it."""
        write = "write any file as root or SYSTEM with the guest agent"
        run = "run commands or set a password as root or SYSTEM with the guest agent"

        def report(asked, version, *mine, root=(), agent=quenvelt.NoAnswer("late"), **more):
            rights = {"/vms": ["VM.Audit", *mine], "/": [*root]}
            return quenvelt.examine(Fake(rights, rights, answers={
                "/version": {"version": asked}, "/nodes/one/version": {"version": asked},
                "/nodes/two/version": {"version": version},
                "/nodes": [{"node": "one"}, {"node": "two"}],
                **{f"/nodes/{node}/{end}": [] for node in ("one", "two")
                   for end in ("storage", "network")},
                "/cluster/resources": [guest(100, node="two", status="running")],
                "/nodes/two/qemu/100/config": {"agent": 1, "vga": "none"},
                "/nodes/two/qemu/100/agent/info": agent, **more}), "bob@pve")

        allows = "if the agent runs in the guest and allows it"
        new, old = ("9.3.1", "8.4.10"), ("8.4.10", "9.3.1")
        for (asked, version), right, words, name in (
            (new, f"{quenvelt.AGENT}FileWrite", write, "VM.Monitor"),
            (new, AGENT_RIGHT, run, "VM.Monitor"), (old, "VM.Monitor", run, AGENT_RIGHT),
        ):
            for node in (asked, version):
                step = report(asked, node, right)["guests"][0]["ways"][0]
                self.assertEqual((step["how"], step["needs"]), (words, [right]))
                also = f" and if it also has {name} on node two, which runs Proxmox VE {node[0]}"
                self.assertEqual(step["only"], allows + also * (node != asked), (asked, node))
        step = report(*new, "Permissions.Modify")["guests"][0]["ways"][0]
        self.assertNotIn("only", step)
        # Without any of them, it says that the other node may show one that this one does not know.
        for (asked, version), agent, name in ((new, 1, "VM.Monitor"), (old, 1, AGENT_RIGHT),
                                              (new, 0, None), (("9.3.1", "9.2.1"), 1, None)):
            found = report(asked, version, "VM.Console", **{
                "/nodes/two/qemu/100/config": {"agent": agent, "vga": "none"}})["guests"][0]
            self.assertEqual((found["ways"], found["unknown"]), ([], [] if name is None else [
                f"node two runs Proxmox VE {version[0]}, and only there it shows if the account "
                f"has {name} on it. Connect to that node as well"]))
        self.assertEqual(report(*new, "Permissions.Modify")["guests"][0]["unknown"], [])
        # In version 8, an answer of the agent takes the same privilege. In version 9, it does not.
        says = {"result": {"supported_commands": [{"name": "guest-exec", "enabled": True}]}}
        for (asked, version), right, sure in ((new, AGENT_RIGHT, True), (old, "VM.Monitor", False)):
            step = report(asked, version, right, agent=says)["guests"][0]["ways"][0]
            self.assertEqual("only" not in step, sure)
            self.assertEqual(step["needs"], [right] + ["VM.Monitor"] * sure)
        # The monitor needs this privilege as well, which gives full control there.
        for asked, version, root, count in ((*new, ["Sys.Modify"], 1), (*new, [], 0),
                                            ("9.3.1", "9.2.1", ["Sys.Modify"], 0)):
            found = report(asked, version, AGENT_RIGHT, root=root)
            self.assertEqual((found["full_control"], len(found["unknown"])), ([], count))
        found = report(*new, AGENT_RIGHT, root=["Sys.Modify"])["unknown"][0]
        self.assertTrue(found.startswith("node two runs Proxmox VE 8, and only there it shows if"))
        found = report("8.4.10", "8.4.10", "VM.Monitor", root=["Sys.Modify"])
        self.assertEqual((len(found["full_control"]), found["unknown"]), (1, []))

    def test_a_node_that_is_off(self):
        """What takes this node has to wait until somebody starts it."""
        folder, start = ["Mapping.Modify", "Mapping.Use"], "once somebody starts node two again"

        def report(rights, version="9.3.1", off=True, status="unknown", **more):
            lost = quenvelt.Refused(595, "No route to host")
            return quenvelt.examine(Fake(rights, rights, answers={
                "/version": {"version": version}, "/nodes/one/version": {"version": version},
                "/nodes/two/version": lost if off else {"version": version},
                "/nodes": [{"node": "one"},
                           {"node": "two", "status": "offline" if off else "online"}],
                **{f"/nodes/{node}/{end}": [] for node in ("one", "two")
                   for end in ("storage", "network")},
                "/cluster/resources": [guest(100, node="two", status=status)],
                "/nodes/two/qemu/100/config": {"agent": 1}, **more}), "bob@pve")

        # A folder of the node
        mine = ["VM.Audit", "VM.Config.Disk", "VM.PowerMgmt", AGENT_RIGHT]
        rights = {"/mapping/dir": folder, "/vms": mine}
        for off, status in ((False, "running"), (True, "unknown")):
            found = report(rights, off=off, status=status)["full_control"]
            self.assertTrue(found[0]["how"].startswith("share a folder of node two"))
            self.assertIn("if it gets into guest 100", found[0]["only"])
            self.assertEqual(found[0]["only"].count(start), off)
        # The monitor of a guest there, and of a new one
        rights = {"/": ["Sys.Modify"], "/vms": ["VM.Audit", "VM.Monitor", "VM.PowerMgmt"]}
        step = report(rights, version="8.4.10")["full_control"][0]
        self.assertTrue(step["how"].endswith("node two with the monitor of guest 100"))
        self.assertTrue(step["only"].endswith(start))
        rights["/vms"] = ["Permissions.Modify", "VM.Allocate", "VM.PowerMgmt"]
        step = report(rights)["full_control"][0]
        self.assertTrue(step["only"].endswith(start), step)
        self.assertIn("if node two runs Proxmox VE 8", step["only"])
        # Nobody can connect to it to make a token there.
        rights = {"/access/groups": ["User.Modify"]}
        self.assertEqual(report(rights)["maybe"]["tokens"], [])
        self.assertEqual(report(rights, **{"/nodes/two/version": quenvelt.NoAnswer("late")},
                                off=False)["maybe"]["tokens"], ["root@pam"])

    def test_a_copy_of_a_disk_is_not_the_guest(self):
        """Who starts one in a new guest gets into that, but not into the guest it came from."""
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        # It may not clone the whole guest, as it has no right on its network.
        config = {"ostype": "l26", "scsi0": "hidden:vm-100-disk-0",
                  "net0": "virtio=AA:BB,bridge=vmbr0"}
        for mine, folder in itertools.product(
            (["VM.Clone"], ["VM.Clone", "VM.Config.Disk", "VM.PowerMgmt"]), (True, False)
        ):
            rights = {"/vms/100": ["VM.Audit", *mine], "/vms/300": new,
                      "/storage/disks": [AUDIT, *SPACE]}
            top = {"/mapping/dir": ["Mapping.Modify", "Mapping.Use"] if folder else []}
            report = quenvelt.examine(Fake({**rights, **top}, top, answers={
                "/nodes/one/storage": [DISKS], "/nodes/one/qemu/100/config": config,
                "/cluster/resources": [guest(100, status="running")],
                "/cluster/nextid?300": "300"}), "bob@pve")
            found = report["guests"][0]["ways"]
            self.assertTrue(found[0]["how"].startswith("start a copy of its disk as the new guest"))
            self.assertNotIn("copy", found[0])  # this mark is only for the program itself
            self.assertEqual(len(report["full_control"]), int(folder))
            for step in report["full_control"]:
                self.assertIn("with the new guest 300", step["how"])
                self.assertNotIn("with guest 100", step["how"])
                self.assertIn("VM.Clone on guest 100", step["needs"])
                self.assertIn("boot menu", step["only"])
            self.assertEqual(report["unknown"], [])

    def test_a_token_that_only_an_older_node_makes(self):
        """The node that it asks refuses a token for another user, but node two does not."""
        def fake(version, two, *more, factors=()):
            acl = [entry("bob@pve", "Users", "/access/groups"), entry("bob@pve", "PVEAuditor")]
            return Cluster("bob@pve", [*acl, *more], {"Users": ["User.Modify"]}, **{
                "/access/tfa": factors,
                "/version": {"version": version}, "/nodes": [{"node": "one"}, {"node": "two"}],
                "/nodes/one/version": {"version": version}, "/nodes/two/version": {"version": two},
                **{f"/nodes/{node}/{what}": [] for node in ("one", "two")
                   for what in ("storage", "network")}, "/cluster/resources": []})

        found = fake("9.3.1", "8.4.10").examine()["full_control"][0]
        self.assertEqual(found["how"], "make an API token for root@pam")
        self.assertEqual(found["only"], "if you connect to node two, which is older")
        self.assertEqual(fake("9.3.1", "9.3.1").examine()["full_control"], [])
        self.assertNotIn("only", fake("8.4.10", "8.4.10").examine()["full_control"][0])
        # A way with another condition does not hide that one, but a certain way does.
        eve = (entry("eve@pve", "Administrator"),
               entry("bob@pve", "PVEUserAdmin", "/access/realm/pve"))
        password = ("set a new password for eve@pve, who can do everything",
                    "if eve@pve has no second factor")
        token = "make an API token for root@pam", "if you connect to node two, which is older"
        broken = quenvelt.Refused(500, "broken")
        for two, factors, want in (("8.4.10", broken, [password, token]),
                                   ("9.3.1", broken, [password]),
                                   ("8.4.10", (), [(password[0], None)])):
            found = fake("9.3.1", two, *eve, factors=factors).examine()["full_control"]
            self.assertEqual([(step["how"], step.get("only")) for step in found], want)

    def test_a_pool_that_denies_a_token(self):
        """NoAccess can be for the token itself. One without limits only has that of its user."""
        acl = [entry("bob@pve", "PVEAuditor"), entry("bob@pve!own", "NoAccess", "/pool/p"),
               entry("bob@pve!all", "NoAccess", "/pool/p"), entry("bob@pve", "NoAccess", "/pool/q")]
        limits = {"bob@pve!own": True, "bob@pve!all": False}
        world = quenvelt.World(acl, Cluster.BUILT_IN, {}, limits)
        for name, want in (("bob@pve", "q"), ("bob@pve!own", "pq"), ("bob@pve!all", "q")):
            self.assertEqual([pool for pool in "pq" if world.is_denied(name, pool)], list(want))

    # From these releases on, Proxmox VE needs at least these packages (debian/control).
    NEEDS = {
        "libpve-access-control": {
            (8, 4, 0): "8.2.0", (8, 4, 19): "8.2.3", (9, 0, 0): "9.0.3", (9, 1, 14): "9.1.1",
            (9, 2, 26): "9.2.0", (9, 2, 31): "9.2.2", (9, 2, 34): "9.2.3"},
        "libpve-guest-common-perl": {(8, 4, 0): "5.1.4", (9, 2, 27): "6.0.8", (9, 2, 37): "6.0.13"},
        "pve-container": {(8, 4, 0): "5.2.5", (9, 1, 12): "6.1.6", (9, 2, 31): "6.1.24",
                          (9, 2, 33): "6.1.25"},
        "qemu-server": {
            (8, 4, 0): "8.3.11", (9, 0, 0): "9.0.10", (9, 0, 12): "9.0.26", (9, 1, 13): "9.1.11",
            (9, 1, 15): "9.1.13", (9, 2, 29): "9.2.17", (9, 2, 31): "9.2.19",
            (9, 2, 33): "9.2.21"},
    }

    def test_the_release_of_every_rule(self):
        """It is the first one that cannot be there without the package."""
        found = []
        for value in vars(quenvelt).values():
            for rule in value.values() if isinstance(value, dict) else [value]:
                if isinstance(rule, quenvelt.Rule):
                    found.append(rule)
                    needs = self.NEEDS[rule.package].items()
                    sure = [release for release, package in needs
                            if quenvelt.order(package) >= quenvelt.order(rule.version)]
                    self.assertEqual(rule.release, min(sure, default=(10,)), rule)
        self.assertGreater(len(found), 20)

    def test_the_order_of_the_answers_does_not_matter(self):
        """The server lists the permissions, the groups and the realms in a random order."""
        acl = [entry("bob@pve", "PVEAuditor"), entry("bob@pve", "PVEUserAdmin", "/access"),
               entry("bob@pve", "PVEAuditor", "/access"), entry("b", "Administrator"),
               entry("a", "Administrator"), entry("a", "PVEVMAdmin", "/vms")]
        realms = [{"realm": name, "type": "pve"} for name in ("a1", "b1")]
        users = [{"userid": name} for name in ("bob@pve", "eve@b1", "eve@a1")]
        reports = [quenvelt.examine(
            Cluster("bob@pve", acl[::way], {}, {name: [] for name in "ab"[::way]},
                    **{"/access/domains": realms[::way], "/access/users": users[::way]}),
            "bob@pve") for way in (1, -1)]
        self.assertTrue(reports[0]["full_control"])
        self.assertEqual(*reports)

    def test_conditions_that_exclude_each_other(self):
        since, before = "with qemu-server 9.2.25 or later", "with qemu-server older than {}"
        for only, want in (
            (f"{since} and {before.format('9.1.10')}", True),
            (f"{before.format('9.2.25')} and if it runs and {since}", True),
            (f"{since} and {before.format('9.2.26')}", False),
            (f"{since} and with pve-container older than 6.1.1", False),
            (since, False),
            ("", False),
        ):
            self.assertEqual(quenvelt.never(only), want, only)

    def test_the_disk_with_the_system(self):
        """Proxmox tries the boot order, and then the disks in its own order."""
        disks = {"sata0": "a:1", "virtio1": "a:2", "scsi10": "a:3", "scsi2": "a:4"}
        cds = {"ide0": "none,media=cdrom", "ide2": "a:vm-1-cloudinit,media=cdrom"}
        for more, want in (
            ({}, "scsi2"),
            ({"boot": "order=ide0;virtio1;scsi2"}, "virtio1"),
            ({"boot": "order=net0"}, "scsi2"),
            ({"boot": "c", "bootdisk": "sata0"}, "sata0"),
        ):
            self.assertEqual(quenvelt.system_disk({**disks, **cds, **more}), want)
        self.assertIsNone(quenvelt.system_disk(cds))

    def test_a_condition_is_only_there_once(self):
        self.assertEqual(quenvelt.also("if a", None, "if b", "if a"), "if a and if b")
        self.assertEqual(quenvelt.also("if a and if c", "once b and c", "if c"),
                         "if a and if c and once b and c")

    def test_a_pool_that_denies_a_storage(self):
        """A storage can be in several pools, a guest in one. So a guest would leave that one."""
        acl = [entry("bob@pve", "PVEAuditor", "/storage"), entry("bob@pve", "PVEAuditor", "/vms"),
               entry("bob@pve", "PVEVMUser", "/pool/mine"), entry("bob@pve", "NoAccess", "/pool/p")]
        inside = {"/storage/bk": {"mine"}, "/vms/100": {"mine"}}
        world = quenvelt.World(acl, Cluster.BUILT_IN, {}, pools=inside)
        for path, others, want in (
                ("/storage/bk", ["p", "q"], ["p"]), ("/vms/100", ["p", "q"], ["p", "q"]),
                ("/storage/bk", ["q"], []), ("/storage/bk", [], [])):
            world.maybe_in = {path: others}
            self.assertEqual(world.denying("bob@pve", path), want, path)

    def test_a_server_that_does_not_say_its_version(self):
        report = quenvelt.examine(Fake({}, answers={"/version": {}}), "bob@pve")
        self.assertEqual(report["version"], "unknown")
        self.assertIn("Proxmox VE unknown", quenvelt.show(report))

    def test_only_a_container_restarts_when_it_moves(self):
        rights = {"/vms/100": ["VM.Audit", "VM.Migrate", "VM.Config.Cloudinit", "VM.Console"],
                  "/storage/disks": SPACE}
        config = {"ide2": "disks:vm-100-cloudinit,media=cdrom", "ostype": "l26"}
        report = quenvelt.examine(Fake(rights, answers={
            "/nodes": [{"node": "one"}, {"node": "two"}],
            **{f"/nodes/{node}/{what}": answer for node in ("one", "two")
               for what, answer in (("storage", [{**DISKS, "shared": 1}]), ("network", []),
                                    ("version", {"version": "9.3.1"}))},
            "/cluster/resources": [guest(100, status="running")],
            "/nodes/one/qemu/100/config": config}), "bob@pve")
        self.assertNotIn("moving it", str(report["guests"]))

    def test_the_packages_of_a_cluster(self):
        """It connects to one of the nodes, but does not know to which of them."""
        rule = quenvelt.OPENID_GROUPS

        def known(packages, rights=("one", "two"), states=("online", "online")):
            fake = Fake({f"/nodes/{node}": ["Sys.Audit"] for node in rights}, answers={
                "/nodes": [{"node": node, "status": state}
                           for node, state in zip(("one", "two"), states)],
                **{f"/nodes/{node}/apt/versions": [{"Package": rule.package, "OldVersion": is_}]
                   for node, is_ in packages.items()}})
            release = quenvelt.Nodes(fake, quenvelt.Rights(fake), "8.3.5").release()
            conditions.append((release.since(rule), release.before(rule)))
            return release.has(rule)

        conditions = []
        new = f"with {rule.package} {rule.version} or later"
        old = f"with {rule.package} older than {rule.version}"
        same = {"one": "8.2.1", "two": "8.2.1"}
        self.assertIs(known(same), True)
        self.assertIs(known({"one": "8.2.0", "two": "8.2.0"}), False)
        self.assertIsNone(known({"one": "8.2.0", "two": "8.2.1"}))
        self.assertIsNone(known(same, rights=["one"]))
        self.assertIsNone(known({"one": "8.2.1"}))
        self.assertIs(known(same, rights=["one"], states=("online", "offline")), True)
        self.assertEqual(conditions, [
            (None, old), (new, None), ("if it connects to node two", "if it connects to node one"),
            ("if it connects to node one", old), ("if it connects to node one", old), (None, old),
        ])
        # Different versions count as the same if both have the rule, or none of them.
        self.assertIs(known({"one": "8.2.1", "two": "8.3.0"}), True)
        self.assertIs(known({"one": "8.1.0", "two": "8.2.0"}), False)

    def one_guest(self, mine, config, kind="qemu", waits=(), **more):
        """The ways into a running guest on the only node. waits are changes for its next start."""
        rights = {"/vms": ["VM.Audit", *mine], "/storage": ["Datastore.Audit", SPACE[-1]]}
        path = f"/nodes/one/{kind}/100"
        pending = [{"key": name, "pending": value} for name, value in dict(waits).items()]
        return quenvelt.examine(Fake(rights, rights, answers={
            f"{path}/config": config, f"{path}/pending": pending,
            "/cluster/resources": [guest(100, kind, status="running")], **more,
        }), "bob@pve")["guests"][0]["ways"]

    def test_a_screen_that_comes_with_the_next_restart(self):
        """Ctrl+Alt+Del restarts the system in the guest, but does not apply what waits."""
        keys = "press Ctrl+Alt+Del on its console"
        found = self.one_guest(["VM.Console"], {"vga": "std"})
        self.assertTrue(found[0]["how"].startswith(keys))
        self.assertNotIn(quenvelt.LATER, found[0]["only"])
        found = self.one_guest(["VM.Console"], {"vga": "none"}, waits={"vga": "std"})
        self.assertTrue(found[0]["how"].startswith(keys))
        self.assertTrue(found[0]["only"].endswith(quenvelt.LATER))
        mine = ["VM.Console", "VM.PowerMgmt"]
        found = self.one_guest(mine, {"vga": "none"}, waits={"vga": "std"})
        self.assertTrue(found[0]["how"].startswith("restart it and start a root shell"))
        self.assertNotIn(quenvelt.LATER, found[0]["only"])

    def test_a_cd_on_the_serial_port(self):
        """Somebody has to choose the CD in the boot menu, which may not show up there."""
        cd = {"/nodes/one/storage": [{"storage": "i", "type": "dir", "content": "iso"}],
              "/nodes/one/storage/i/content?iso": [{"volid": "i:iso/a.iso"}]}
        mine = ["VM.Console", "VM.PowerMgmt", "VM.Config.CDROM"]
        for config, shows in (({}, False), ({"vga": "serial0", "serial0": "socket"}, True)):
            found = [step for step in self.one_guest(mine, {"ostype": "win11", **config}, **cd)
                     if "from another CD" in step["how"]]
            self.assertEqual(len(found), 1)
            self.assertEqual("on the serial port" in found[0]["only"], shows)

    def test_an_agent_with_odd_answers(self):
        """The system in the guest writes them, so they may be anything."""
        allows = "if the agent runs in the guest and allows it"
        for name in (None, 5, ["guest-exec"], {"a": 1}):
            says = {"result": {"supported_commands": [{"name": name, "enabled": True}]}}
            self.assertEqual(self.one_guest(
                [AGENT_RIGHT], {"agent": 1}, **{"/nodes/one/qemu/100/agent/info": says}), [])
        for says in ({"result": {"supported_commands": [None]}}, {"result": None}, [], "x"):
            found = self.one_guest(
                [AGENT_RIGHT], {"agent": 1}, **{"/nodes/one/qemu/100/agent/info": says})
            self.assertEqual([step["only"] for step in found], [allows])

    def test_a_privileged_backup_of_an_unprivileged_container(self):
        """Without an option, it would take Sys.Modify on / to get such a container."""
        old = backup(100, 1, volid="bk:backup/vzdump-lxc-100-2026_01_01-01_00_00.tar")
        lost, plain = quenvelt.Refused(403, "no"), "rootfs: disks:x\n"
        for right, storage, now, saved, asks in (
            ("VM.Allocate", [AUDIT], 1, plain, True), ("VM.Backup", [AUDIT], 1, plain, True),
            ("VM.Allocate", [AUDIT], 1, plain + "unprivileged: 1\n", False),
            ("VM.Allocate", [AUDIT], 0, plain, False),
            ("VM.Allocate", [AUDIT], 0, plain + "unprivileged: 1\n", False),
            ("VM.Allocate", [AUDIT], 1, lost, True), ("VM.Allocate", [], 1, plain, True),
            ("VM.Backup", SPACE, 1, plain, False),  # a new one is as the container is now
        ):
            rights = {"/vms": ["VM.Audit", right, "VM.PowerMgmt", "VM.Console"],
                      "/storage/disks": SPACE, "/storage/bk": ["Datastore.Allocate", *storage]}
            found = quenvelt.examine(Fake(rights, rights, answers={
                "/nodes/one/storage": [BACKUPS, DISKS], SAVED: saved,
                "/nodes/one/storage/bk/content?backup": [old],
                "/nodes/one/lxc/100/config": {"rootfs": "disks:y", "unprivileged": now},
                "/cluster/resources": [guest(100, "lxc", status="running")],
            }), "bob@pve")["guests"][0]["ways"][0]["how"]
            self.assertIn("over itself with a new root password", found)
            self.assertEqual("unprivileged=1" in found, asks, (right, storage, now, saved))

    def test_a_disk_of_a_guest_whose_node_is_off(self):
        """Nobody can stop a guest there."""
        disks = [{**DISKS, "type": "rbd", "shared": 1}]
        mine = ["VM.Audit", "VM.Config.Disk", "VM.PowerMgmt"]
        rights = {"/vms/100": [*mine, AGENT_RIGHT], "/vms/200": mine, "/storage/disks": [AUDIT]}
        volumes = [{"volid": f"disks:vm-{number}-disk-0", "vmid": number, "content": "images"}
                   for number in (100, 200)]
        for state, start in (("online", 0), ("offline", 1)):
            report = quenvelt.examine(Fake(rights, answers={
                "/nodes": [{"node": "one"}, {"node": "two", "status": state}],
                "/nodes/one/storage": disks, "/nodes/two/storage": disks, "/nodes/two/network": [],
                "/nodes/two/version": {"version": "9.3.1"},
                "/nodes/one/storage/disks/content": volumes,
                "/nodes/one/qemu/100/config": {"agent": 1, "scsi0": "disks:vm-100-disk-0"},
                "/nodes/two/qemu/200/config": {"scsi0": "disks:vm-200-disk-0"},
                "/cluster/resources": [guest(100, status="running"), guest(
                    200, node="two", status="unknown" if start else "running")]}), "bob@pve")
            found = report["guests"][1]["ways"][0]
            self.assertTrue(found["how"].startswith("stop it, attach its disk to guest 100"))
            self.assertEqual(found["only"].count("once somebody starts node two again"), start)

    def test_rule(self):
        rule = quenvelt.Rule("x", "9.2.11", (9, 2, 29))
        for text, installed, want in (
            ("8.4.22", "9.9", False), ("9.2.29", None, True), ("9.2.28", None, None),
            ("9.2.28", "9.2.11", True), ("9.2.28", "9.2.9", False), ("9.3.1", "9.2.9", True),
            ("9.2.28", "9.2.11~rc1", False), ("10.0.1~rc1", None, True), ("", None, None),
        ):
            packages = {"x": installed} if installed else {"y": "1"}
            release = quenvelt.Release(text, lambda: packages)
            self.assertIs(release.has(rule), want, (text, installed))
            self.assertEqual(release.since(rule), None if want else "with x 9.2.11 or later")
            older = None if want is False else "with x older than 9.2.11"
            self.assertEqual(release.before(rule), older)
        # The packages of other nodes only count if those of this one are not visible.
        others = {"two": {"x": "9.2.9"}}
        for packages, want in (({"x": "9.2.11"}, True), ({}, False)):
            release = quenvelt.Release("9.2.28", packages.copy, others.copy)
            self.assertIs(release.has(rule), want)

    def examine(self, rights, version="9.3.1", **answers):
        nodes = [{"node": "one", "status": "online"}, {"node": "two", "status": "online"}]
        answers = {name.replace("__", "/"): value for name, value in answers.items()}
        given = {"/version": {"version": version}, "/nodes": nodes, "/nodes/two/network": [],
                 "/nodes/two/storage": [], **answers.pop("more", {})}
        fake = Fake(rights, answers=given)
        self.fake = fake
        return quenvelt.examine(fake, "bob@pve")

    def test_every_guest_by_its_node(self):
        """A right that is enough on 8 but not on 9, whichever node is asked."""
        drive = {"ide2": "disks:vm-1-cloudinit,media=cdrom"}
        rights = {f"/vms/{n}": ["VM.Audit", "VM.Config.Network", "VM.PowerMgmt"] for n in (1, 2)}
        for first, second, want in (("8.4.1", "9.3.1", [1, 0]), ("9.3.1", "8.4.1", [0, 1])):
            for entry in ("8.4.1", "9.3.1"):
                more = {
                    "/nodes/one/version": {"version": first},
                    "/nodes/two/version": {"version": second},
                    "/cluster/resources": [guest(1), guest(2, node="two")],
                    "/nodes/one/qemu/1/config": drive, "/nodes/two/qemu/2/config": drive,
                }
                found = self.examine(rights, entry, more=more)["guests"]
                self.assertEqual([len(entry["ways"]) for entry in found], want)

    def test_packages(self):
        """Two nodes with the same release, but with packages of another age."""
        drive = {"ide2": "disks:vm-1-cloudinit,media=cdrom"}
        rights = {f"/vms/{n}": ["VM.Audit", "VM.Config.Network", "VM.PowerMgmt"] for n in (1, 2)}
        old = {"/nodes/two/version": {"version": "9.2.20"}, "/nodes/one/version": {}}
        for sees, listed, want in (
            (["Sys.Audit"], [{"Package": "qemu-server", "OldVersion": "9.2.10"}], [None]),
            (["Sys.Audit"], [{"Package": "qemu-server", "OldVersion": "9.2.11"}], []),
            (["Sys.Audit"], [{"Package": "qemu-server", "Version": "9.2.11"}], ["older"]),
            (["Sys.Audit"], quenvelt.Refused(500, "x"), ["older"]),
            ([], [{"Package": "qemu-server", "OldVersion": "9.2.11"}], ["older"]),
        ):
            more = {**old, "/cluster/resources": [guest(2, node="two")],
                    "/nodes/two/qemu/2/config": drive, "/nodes/two/apt/versions": listed}
            found = self.examine({**rights, "/nodes/two": sees}, more=more)["guests"][0]["ways"]
            self.assertEqual(len(found), len(want))
            if want:
                self.assertEqual("older than 9.2.11" in found[0].get("only", ""), bool(want[0]))
            asked = [url for url, _ in self.fake.asked if "apt" in url]
            self.assertEqual(len(asked), len(sees))

    def test_a_node_that_does_not_say_its_version(self):
        """Then a way that only one version has gets a condition, whichever node is asked."""
        drive = {"ide2": "disks:vm-2-cloudinit,media=cdrom"}
        rights = {"/vms/2": ["VM.Audit", "VM.Config.Network", "VM.PowerMgmt"]}
        more = {"/cluster/resources": [guest(2, node="two")], "/nodes/one/version": {},
                "/nodes/two/qemu/2/config": drive}
        errors = [quenvelt.Refused(500, "x"), quenvelt.Refused(403, "x"), {}, {"version": None}]
        for error in errors:
            for entry in ("8.4.1", "9.3.1"):
                more["/nodes/two/version"] = error
                found = self.examine(rights, entry, more=more)["guests"][0]["ways"]
                self.assertEqual([step["only"] for step in found], [
                    f"if node two runs Proxmox VE 9 and {CLOUD} and with qemu-server older than "
                    "9.2.11",
                    f"if node two runs Proxmox VE 8 and {CLOUD}",
                ])
        # What works with both needs no condition for the version.
        rights["/vms/2"].append("VM.Config.Cloudinit")
        self.assertEqual(self.examine(rights, more=more)["guests"][0]["ways"][0]["only"], CLOUD)
        # A node that does not answer at all is not asked for anything else.
        more["/nodes/two/version"] = quenvelt.NoAnswer("timed out")
        found = self.examine(rights, more=more)["guests"][0]
        self.assertEqual(found["ways"][0]["only"],
                         f"if it has a cloud-init drive and {CLOUD} and {quenvelt.UNREAD}")
        self.assertTrue(found["unknown"][0].startswith(quenvelt.UNSEEN))

    def test_which_of_the_nodes_it_matters_for(self):
        """Other nodes that do not say their version have nothing to do with a way."""
        old, unknown = "if node one runs Proxmox VE 8", quenvelt.Refused(500, "x")
        three = [{"node": name} for name in ("gate", "one", "two")]
        empty = {f"/nodes/{name}/{end}": [] for name in ("gate", "one", "two")
                 for end in ("storage", "network")}
        root = {"/": ["Sys.Modify"]}

        def monitor(rights, gate, one, two, listed=(guest(100, node="one"),)):
            report = self.examine({**root, **rights}, "9.3.1", more={
                "/nodes": three, **empty, "/cluster/resources": list(listed),
                **{f"/nodes/{name}/version": {"version": version} if version else unknown
                   for name, version in (("gate", gate), ("one", one), ("two", two))}})
            return [step for step in report["full_control"] if "with the monitor of" in step["how"]]

        mine = {"/vms/100": ["VM.Audit", "VM.Monitor"]}
        for gate, two in (("9.3.1", None), ("9.3.1", "9.3.1"), ("9.3.1", "8.4.21"), (None, None)):
            found = monitor(mine, gate, None, two)
            self.assertEqual([step.get("only") for step in found], [old], (gate, two))
        self.assertEqual([step.get("only") for step in monitor(mine, None, "8.4.21", None)], [None])
        self.assertEqual(monitor(mine, None, "9.3.1", None), [])
        # It can be on any of them.
        hidden = {"/vms/100": ["VM.Monitor"]}
        for gate, two in (("9.3.1", None), (None, None), ("9.3.1", "8.4.21")):
            found = monitor(hidden, gate, None, two, ())
            self.assertEqual([step["only"] for step in found], [
                "if it is a virtual machine that runs and if this node has version 8"])
            self.assertIn("on the node of guest 100", found[0]["how"])

    def test_a_way_that_one_of_the_nodes_is_enough_for(self):
        nodes = quenvelt.Nodes(Fake({}, answers={
            "/nodes": [{"node": "a"}, {"node": "b"}, {"node": "c"}],
            **{f"/nodes/{name}/version": quenvelt.Refused(500, "x") for name in "abc"}}))

        def found(works):
            def find():
                return [quenvelt.way("x")] * works(*(nodes.release(name) < (9,) for name in "abc"))

            return [step.get("only") for step in nodes.either(find)]

        for works, only in (
            (lambda a, b, c: a or b or c, "if node a or node b or node c runs Proxmox VE 8"),
            (lambda a, b, c: a and b, "if node a and node b run Proxmox VE 8"),
            (lambda a, b, c: b, "if node b runs Proxmox VE 8"),
            (lambda a, b, c: not c, "if node c runs Proxmox VE 9"),
            (lambda a, b, c: not (a or b), "if node a and node b run Proxmox VE 9"),
            (lambda a, b, c: a and (b or c), "if node a and node b and node c run Proxmox VE 8"),
            (lambda a, b, c: True, None),
        ):
            self.assertEqual(found(works), [only])
        self.assertEqual(nodes.old, set())
        # With more of them, it does not look if one of them is enough.
        with mock.patch.object(quenvelt, "UNSURE_NODES", 2):
            self.assertEqual(found(lambda a, b, c: a or b or c),
                             ["if node a and node b and node c run Proxmox VE 8"])

    def test_a_node_that_only_shows_its_packages(self):
        """They say how old it is, also if the node does not."""
        mine = ["VM.Audit", "VM.Config.Network", "VM.PowerMgmt"]
        rights = {"/vms/2": mine, "/nodes/two": ["Sys.Audit"]}
        more = {"/cluster/resources": [guest(2, node="two")],
                "/nodes/two/qemu/2/config": {"ide2": "disks:vm-2-cloudinit,media=cdrom"}}
        older = f"{CLOUD} and with qemu-server older than 9.2.11"

        def conditions(packages):
            more["/nodes/two/apt/versions"] = packages if isinstance(packages, Exception) else [
                {"Package": name, "OldVersion": version} for name, version in packages.items()]
            found = self.examine(rights, "9.3.1", more=more)["guests"][0]["ways"]
            return [step["only"] for step in found]

        for error in (quenvelt.Refused(500, "x"), quenvelt.Refused(403, "x"), {}):
            more["/nodes/two/version"] = error
            for packages, want in (
                ({"pve-manager": "8.4.21", "qemu-server": "8.4.10"}, [CLOUD]),
                ({"pve-manager": "9.2.5"}, [older]),
                ({"pve-manager": "9.2.5", "qemu-server": "9.2.10"}, [CLOUD]),
                ({"pve-manager": "9.3.1", "qemu-server": "9.2.26"}, []),
                # The answer always has the first one. But if not, the others count.
                ({"qemu-server": "9.2.26"}, []), ({"qemu-server": "9.2.10"}, [CLOUD]),
                (quenvelt.Refused(403, "x"), [f"if node two runs Proxmox VE 9 and {older}",
                                              f"if node two runs Proxmox VE 8 and {CLOUD}"]),
            ):
                self.assertEqual(conditions(packages), want, (error, packages))

    def test_many_nodes_that_do_not_say_their_version(self):
        """It tries many of them at once, or this would take too long."""
        names = [f"n{number:03}" for number in range(100)]
        nodes = quenvelt.Nodes(Fake({}, answers={
            "/nodes": [{"node": name} for name in names],
            **{f"/nodes/{name}/version": quenvelt.Refused(403, "x") for name in names}}))
        tries = []

        def find():
            old = {name for name in names if nodes.release(name) < (9,)}
            tries.append(old)
            return [quenvelt.way("x")] * ({"n007", "n093"} <= old) + [quenvelt.way("y")]

        self.assertEqual([(step["how"], step.get("only")) for step in nodes.either(find)], [
            ("y", None), ("x", "if node n007 and node n093 run Proxmox VE 8")])
        self.assertLess(len(tries), 35)

    def test_the_packages_of_a_single_node(self):
        """The rights are those on its real name, also if this is the node that it asks."""
        rights = {"/vms/1": ["VM.Audit", "VM.Config.Network", "VM.PowerMgmt"]}
        listed = [{"Package": "qemu-server", "OldVersion": "9.2.10"}]
        more = {"/nodes": [{"node": "one"}], "/cluster/resources": [guest(1)],
                "/nodes/one/qemu/1/config": {"ide2": "disks:vm-1-cloudinit,media=cdrom"},
                "/nodes/one/apt/versions": listed, "/nodes/localhost/apt/versions": listed}
        for place, sure in (("one", True), ("localhost", False), ("two", False)):
            found = self.examine({**rights, f"/nodes/{place}": ["Sys.Audit"]}, "9.2.20", more=more)
            self.assertEqual(found["guests"][0]["ways"][0]["only"] == CLOUD, sure, place)

    def test_another_node_that_may_be_older(self):
        """Nobody can say yes or no if a node does not tell the version of its package."""
        rights = {"/access/groups": ["User.Modify"]}
        more = {"/access/groups": [{"groupid": "a", "users": "root@pam"}],
                "/access/users": [{"userid": "root@pam"}, {"userid": "bob@pve"}]}
        listed = {"Package": "libpve-access-control"}
        for version in (quenvelt.Refused(500, "x"), quenvelt.Refused(403, "x"), {},
                        quenvelt.NoAnswer("timed out"), {"version": "?"}, {"version": "9.2.20"}):
            more["/nodes/two/version"] = version
            report = self.examine(rights, more=more)
            self.assertEqual(report["full_control"], [])
            self.assertEqual(report["maybe"]["tokens"], ["root@pam"])
            text = quenvelt.show(report)
            self.assertIn("Full control of Proxmox: MAYBE", text)
            self.assertIn("but only if you connect to node two and it has libpve-access-control "
                          "older than 9.2.1", text)
        # The version of the package settles it, and so does an older node.
        rights["/nodes/two"] = ["Sys.Audit"]
        for package, count in (("9.2.0", 1), ("9.2.1", 0)):
            more["/nodes/two/apt/versions"] = [{**listed, "OldVersion": package}]
            report = self.examine(rights, more=more)
            self.assertEqual(len(report["full_control"]), count)
            self.assertEqual(report["maybe"]["tokens"], [])
        more["/nodes"] = [{"node": name} for name in ("one", "three", "two")]
        more.update({"/nodes/three/version": {}, "/nodes/three/storage": [],
                     "/nodes/three/network": []})
        need = "and it has libpve-access-control older than 9.2.1"
        self.assertEqual(self.examine(rights, more=more)["maybe"]["only"],
                         f"if you connect to node three {need}")
        more["/nodes/two/apt/versions"] = []
        self.assertEqual(self.examine(rights, more=more)["maybe"]["only"],
                         f"if you connect to one of the nodes three, two {need}")
        more["/nodes/two/version"] = {"version": "8.4.1"}
        found = self.examine(rights, more=more)["full_control"]
        self.assertEqual(found[0]["only"], "if you connect to node two, which is older")
        # Without the right to change users, the version of the others does not matter.
        more["/nodes/two/version"] = {}
        self.assertFalse(any(self.examine({}, more=more)["maybe"].values()))

    def test_another_node_may_be_older(self):
        """Only version 8 lets an account make a token for others, on whichever node it asks."""
        rights = {"/access/groups": ["User.Modify"]}
        more = {"/access/groups": [{"groupid": "a", "users": "root@pam"}],
                "/access/users": [{"userid": "root@pam"}, {"userid": "bob@pve"}],
                "/nodes/one/version": {"version": "9.3.1"},
                "/nodes/two/version": {"version": "8.4.1"}}
        found = self.examine(rights, more=more)["full_control"]
        self.assertEqual(how(found), ["make an API token for root@pam"])
        self.assertEqual(found[0]["only"], "if you connect to node two, which is older")
        found = self.examine(rights, "8.4.1", more=more)["full_control"]
        self.assertNotIn("only", found[0])
        more["/nodes/two/version"] = {"version": "9.3.1"}
        self.assertEqual(self.examine(rights, more=more)["full_control"], [])


class Waiting(unittest.TestCase):
    """Settings of a guest that runs, which wait for its next start."""

    INFO = "/nodes/one/qemu/100/agent/info"
    storage = ()

    def ways(self, mine, now, changes, kind="qemu", agent=None, **given):
        """changes has the new value of settings, or None for one that goes away. agent has the
        commands that the agent allows, or what the server says instead."""
        if isinstance(agent, list):
            commands = [{"name": f"guest-{name}", "enabled": 1} for name in agent]
            agent = {"result": {"supported_commands": commands}}
        listed = [{"key": name, "value": value} for name, value in now.items()]
        for name, value in changes.items():
            entry = next((entry for entry in listed if entry["key"] == name), None)
            if entry is None:
                entry = {"key": name}
                listed.append(entry)
            entry.update({"delete": 1} if value is None else {"pending": value})
        stores, more, paths = (given.pop(name, {}) for name in ("stores", "more", "paths"))
        answers = {
            "/cluster/resources": [guest(100, kind, **given)],
            f"/nodes/one/{kind}/100/pending": listed, f"/nodes/one/{kind}/100/config": now,
            "/nodes/one/storage": stores, "/nodes/one/storage/bk/content?backup": [],
            self.INFO: agent or quenvelt.Refused(500, "timeout"), **more,
        }
        rights = {"/vms/100": ["VM.Audit", *mine], "/storage/bk": SPACE,
                  "/storage/disks": self.storage, "/sdn": ["SDN.Audit"], **paths}
        self.fake = Fake(rights, {"/sdn": rights["/sdn"]}, answers=answers)
        return quenvelt.examine(self.fake, "bob@pve")["guests"][0]["ways"]

    AGENT_WAYS = "run commands or set a password as root or SYSTEM with the guest agent"
    APPLIED = "restart it, which applies its waiting changes, and " + AGENT_WAYS

    def test_agent(self):
        off, on = {"agent": 0}, {"agent": 1}
        found = self.ways([AGENT_RIGHT, "VM.PowerMgmt"], off, on)
        self.assertEqual(how(found), [self.APPLIED])
        self.assertEqual(found[0]["needs"], [AGENT_RIGHT, "VM.PowerMgmt"])
        found = self.ways([AGENT_RIGHT], off, on)
        self.assertEqual(how(found), [self.AGENT_WAYS])
        self.assertTrue(found[0]["only"].endswith(" and after its next restart"))
        found = self.ways([AGENT_RIGHT, "VM.Backup"], off, on, stores=[BACKUPS])
        want = "restart it with a backup, which applies its waiting changes, and "
        self.assertEqual(how(found), [want + self.AGENT_WAYS])
        self.assertEqual(found[0]["needs"][1:], ["VM.Backup", SPACE[0] + " on /storage/bk"])
        # A backup does not restart a guest in high availability.
        for state in ("started", "stopped", "x"):
            found = self.ways([AGENT_RIGHT, "VM.Backup"], off, on, stores=[BACKUPS], hastate=state)
            self.assertTrue(found[0]["only"].endswith(" and after its next restart"))
        found = self.ways([AGENT_RIGHT, "VM.Backup"], off, on, stores=[BACKUPS], hastate="ignored")
        self.assertEqual(how(found), [want + self.AGENT_WAYS])  # it is as if it was not in it
        # The other way round, it works now, whatever comes later.
        for changes in ({"agent": 0}, {"agent": None}):
            found = self.ways([AGENT_RIGHT, "VM.PowerMgmt"], on, changes)
            self.assertEqual(how(found), [self.AGENT_WAYS])
            self.assertNotIn("restart", found[0]["only"])
            self.assertEqual(self.ways([AGENT_RIGHT], on, changes, status="stopped"), [])
        found = self.ways([AGENT_RIGHT, "VM.PowerMgmt"], off, on, status="stopped")
        self.assertEqual(how(found), [self.AGENT_WAYS])

    def test_a_machine_that_goes_on_from_its_memory(self):
        """What waits for a start is not applied when it resumes, but at the start after that."""
        off, on, allows = {"agent": 0}, {"agent": 1}, "if the agent runs in the guest and allows it"
        waits, later = "once somebody resumes it, as it is suspended", quenvelt.LATER
        state = {"vmstate": "disks:vm-100-state-suspend"}
        for now, changes, power, want in (
            (on, off, True, (self.AGENT_WAYS, allows)),
            (on, {"agent": None}, True, (self.AGENT_WAYS, allows)),
            (on, off, False, (self.AGENT_WAYS, f"{waits} and {allows}")),
            (off, on, True, (self.APPLIED, allows)),
            (off, on, False, (self.AGENT_WAYS, f"{waits} and {allows} and {later}")),
        ):
            mine = [AGENT_RIGHT, *(["VM.PowerMgmt"] if power else [])]
            for more, lock in (({"lock": "suspended", **state}, {"lock": "suspended"}),
                               ({"lock": "suspended"}, {"lock": "suspended"}), (state, {})):
                found = self.ways(mine, {**now, **more}, changes, status="stopped", **lock)
                only = want[1] if lock else want[1].replace(waits, "once somebody starts it")
                self.assertEqual([(step["how"], step["only"]) for step in found], [(want[0], only)])
                self.assertEqual(found[0]["needs"], mine)
            # Any other lock does not mean that it has a memory to go on from.
            found = self.ways(mine, now, changes, status="stopped", lock="mounted")
            self.assertEqual(len(found), int(now is off))
        # The changes could not be read, but what it has now is still what counts.
        unread, lock = quenvelt.Refused(500, "timeout"), {"lock": "suspended"}
        found = self.ways([AGENT_RIGHT, "VM.PowerMgmt"], {**on, **lock}, {}, status="stopped",
                          more={"/nodes/one/qemu/100/pending": unread}, **lock)
        self.assertEqual([step["only"] for step in found], [allows])

    def test_a_drive_that_goes_away(self):
        drive = {"ide2": "disks:vm-100-cloudinit,media=cdrom", "ostype": "win11"}
        mine = ["VM.Config.Cloudinit", "VM.PowerMgmt"]
        self.assertEqual(len(self.ways(mine, drive, {})), 1)
        self.assertEqual(self.ways(mine, drive, {"ide2": None}), [])
        found = self.ways(mine, {"ostype": "win11"}, {"ide2": drive["ide2"]})
        self.assertEqual(how(found), ["set a new password or SSH key with cloud-init and "
                                      "restart it"])

    def test_withdraw_a_change(self):
        """This takes any right to change the settings of a virtual machine, not that one."""
        mine, on = [AGENT_RIGHT, "VM.PowerMgmt", "VM.Config.CPU"], {"agent": 1, "cores": 1}
        want = "withdraw its waiting change of {}, " + self.AGENT_WAYS
        for changes in ({"agent": 0}, {"agent": None}, {"agent": 0, "cores": 2}):
            found = self.ways(mine, on, changes, status="stopped")
            self.assertEqual(how(found), [want.format("agent")])
            self.assertEqual(found[0]["needs"], [AGENT_RIGHT, "VM.Config.CPU", "VM.PowerMgmt"])
            self.assertEqual(self.ways(mine[:2], on, changes, status="stopped"), [])
        # It works now, or without that.
        self.assertEqual(how(self.ways(mine, on, {"agent": 0})), [self.AGENT_WAYS])
        for changes in ({"cores": 2}, {"agent": "1,type=isa"}):
            found = self.ways(mine, on, changes, status="stopped")
            self.assertEqual(how(found), [self.AGENT_WAYS])
        # Another system comes with the next start.
        mine = ["VM.Console", "VM.PowerMgmt", "VM.Config.CPU"]
        now, later = {"ostype": "l26"}, {"ostype": "win11"}
        shell = "restart it and start a root shell from its boot menu"
        self.assertEqual(how(self.ways(mine, now, later)),
                         [f"withdraw its waiting change of ostype, {shell}"])
        self.assertEqual(how(self.ways(mine, later, now)), [shell])
        # A reset does not apply it.
        self.assertEqual(how(self.ways(mine[:2], now, later)), [shell.replace("restart", "reset")])
        self.assertEqual(self.ways(mine[:2], now, later, status="stopped"), [])
        # While it is off, each way has to wait for a start, and not only one that names it.
        mine = ["VM.Config.Cloudinit", "VM.Config.CDROM"]
        want = ("withdraw its waiting change of ostype, add a cloud-init drive, set a new password "
                "or SSH key with cloud-init")
        for more in ([], ["VM.Console"]):
            found = self.ways([*mine, *more], now, later, status="stopped", stores=[
                {"storage": "disks", "type": "lvmthin", "content": "images"}])
            self.assertIn(want, how(found))
        # One change helps after the restart, and the other one is in the way of something else.
        mine = ["VM.GuestAgent.FileRead", "VM.Config.Cloudinit", "VM.Config.CDROM"]
        self.storage = ["Datastore.AllocateSpace"]
        stores = [BACKUPS, {"storage": "disks", "type": "lvmthin", "content": "images"}]
        now = {"ostype": "l26", "agent": 0, "scsi0": "disks:vm-100-disk-0"}
        for right, again in (("VM.PowerMgmt", "restart it"),
                             ("VM.Backup", "restart it with a backup")):
            found = self.ways([*mine, right], now, {"ostype": "win10", "agent": 1}, stores=stores)
            texts = how(found)
            self.assertTrue(any(text.startswith("withdraw its waiting change of ostype, ")
                                for text in texts), texts)
            self.assertTrue(any(text.startswith(f"{again}, which applies its waiting changes, "
                                                "and read any file") for text in texts), texts)
            for step in found:
                self.assertIsInstance(step.get("only", ""), str)
        # Not in a container, where it takes the same right as the change
        found = self.ways(["VM.Console", "VM.Config.CPU"], {"cmode": "shell"}, {"cmode": "tty"},
                          "lxc", status="stopped")
        self.assertEqual(found, [])

    def test_attached_cd_with_a_pending_ejection(self):
        """Reset can retain the open CD, but cannot apply a new screen at the same time."""
        rights = ["VM.Console", "VM.PowerMgmt"]
        current = {"ostype": "win11", "ide2": "cds:iso/recovery.iso,media=cdrom"}
        pending = {"ide2": "none,media=cdrom"}
        found = self.ways(rights, current, pending)
        self.assertEqual(how(found), [
            "reset it and start it from an attached CD and open its disk"])
        self.assertEqual(self.ways(rights, current, pending, status="stopped"), [])
        self.assertEqual(self.ways([*rights, "VM.Config.HWType"],
                                   {**current, "vga": "none"}, pending), [])
        found = self.ways(rights, current, pending, status="unknown", more={
            "/nodes/one/qemu/100/status/current": quenvelt.Refused(403, "hidden")})
        self.assertEqual(how(found), [
            "reset it and start it from an attached CD and open its disk"])
        self.assertIn("if it runs now", found[0]["only"])

    def test_a_pending_cd_needs_its_file_but_reset_keeps_the_current_one(self):
        rights = ["VM.Console", "VM.PowerMgmt"]
        image = "cds:iso/recovery.iso,media=cdrom"
        current = {"ostype": "win11", "ide2": "none,media=cdrom"}
        for status in ("running", "stopped"):
            found = self.ways(rights, current, {"ide2": image}, status=status,
                              stores=[ISOS], paths={"/storage/cds": [AUDIT]})
            self.assertEqual(len(found), 1)
            self.assertIn("if node one has cds:iso/recovery.iso", found[0]["only"])
            self.assertNotIn("reset", found[0]["how"])
            self.assertNotIn("boot", found[0])  # internal settings stay out of the public result
        found = self.ways(rights, {**current, "ide2": image, "cores": 1}, {"cores": 2},
                          stores=[ISOS], paths={"/storage/cds": [AUDIT]})
        reset = next(s for s in found if s["how"].startswith("reset it and "))
        self.assertNotIn("if node one has cds:iso/recovery.iso", reset["only"])
        self.assertNotIn("boot", reset)

    def test_pending_os_type_keeps_distinct_software_conditions(self):
        """Neither Cloudbase-Init nor cloud-init can stand in for the other."""
        mine = ["VM.Config.Cloudinit", "VM.Config.CDROM"]
        for current, pending in (("l26", "win11"), ("win11", "l26")):
            for status in ("running", "stopped"):
                for power in ([], ["VM.PowerMgmt"]):
                    with self.subTest(current=current, pending=pending, status=status, power=power):
                        found = self.ways([*mine, *power], {"ostype": current},
                                          {"ostype": pending}, status=status)
                        self.assertTrue(any(
                            quenvelt.CLOUD_INIT in s.get("only", "") for s in found))
                        self.assertTrue(any(quenvelt.CLOUDBASE in s.get("only", "") for s in found))
                        self.assertTrue(any(
                            s["how"].startswith("withdraw its waiting change of ostype")
                            for s in found))
                        self.assertEqual(len(found), 2)

    def test_console_of_a_container(self):
        shell = "open its console, which is a root shell"
        for changes, power, want in (
            ({}, [], []),
            ({"cmode": "shell"}, ["VM.PowerMgmt"],
             ["restart it, which applies its waiting changes, and " + shell]),
            ({"cmode": "shell"}, [], [shell]),
        ):
            found = self.ways(["VM.Console", *power], {"cmode": "tty"}, changes, "lxc")
            self.assertEqual(how(found), want)
        self.assertEqual(found[0]["only"], "after its next restart")

    def test_move_a_container_to_restart_it(self):
        """A running one cannot move without that. This takes no right on the other node."""
        shell = "open its console, which is a root shell"
        move = "restart it by moving it to node two"
        two, disk = [{"node": "one"}, {"node": "two"}], {"rootfs": "disks:vm-100-disk-0"}

        def ways(*mine, nodes=two, there=(DISKS,), now=(), changes=(), bridge="vmbr1", also=(),
                 **given):
            more = {"/nodes": nodes, "/nodes/two/storage": list(there), **dict(also)}
            self.storage = given.pop("storage", SPACE)
            for node, name in (("one", "vmbr1"), ("two", bridge)):
                more[f"/nodes/{node}/network"] = [{"iface": name, "type": "bridge"}]
            return self.ways(mine, {"cmode": "tty", **disk, **dict(now)}, dict(changes), "lxc",
                             stores=[DISKS], more=more, **given)

        mine, changes = ["VM.Console", "VM.Migrate"], {"cmode": "shell"}
        found = ways(*mine, changes=changes)
        self.assertEqual(found, [{
            "how": f"{move}, which applies its waiting changes, and {shell}",
            "needs": mine, "only": "if node two can run it"}])
        found = ways("VM.Config.Options", "VM.Migrate")
        self.assertEqual(found[0]["how"], "give it another start command, which runs as root, "
                                          f"and {move}")
        self.assertEqual(found[0]["only"], "if node two can run it")
        self.assertIn("(backup)", ways(*mine, changes=changes, lock="backup")[0]["only"])
        # A move that needs even more is no easier than to wait. That works with both versions.
        off = [{"node": "one"}, {"node": "two", "status": "offline"}]
        found = ways("VM.Config.Options", "VM.Migrate", nodes=off, storage=())
        found = {step["how"].partition(", which runs as root")[2]: step["only"] for step in found}
        self.assertEqual(found[""], "after its next restart")
        self.assertIn("once somebody starts node two again", found[f", and {move}"])
        script = "local:snippets/hook.pl"  # which the other node may not have
        found = ways(*mine, changes=changes, now={"hookscript": script})
        self.assertEqual(found[0]["only"], f"if node two can run it and if node two has {script}")
        # Without another node that has its storage and its network, somebody else restarts it.
        for case in ({"nodes": two[:1]}, {"there": ()}, {"now": {"mp0": "/srv/x,mp=/x"}},
                     {"bridge": "vmbr2", "now": {"net0": "name=eth0,bridge=vmbr1"}}):
            found = ways(*mine, changes=changes, **case)
            self.assertEqual(how(found), [shell], case)
            self.assertEqual(found[0]["only"], "after its next restart")
        found = ways(*mine, changes=changes, now={"net0": "name=eth0,bridge=vmbr1"})
        self.assertEqual(how(found), [f"{move}, which applies its waiting changes, and {shell}"])
        # It may not see its storage or network, so nobody knows.
        found = ways(*mine, changes=changes, storage=(), there=())
        self.assertEqual(found[0]["only"], "if node two can run it")
        found = ways(*mine, changes=changes, now={"mp0": "/srv/x,mp=/x,shared=1"})
        self.assertEqual(found[0]["only"], "if node two can run it")
        # The other node has to be new enough, unless the packages of this one are old.
        listed, need = "/nodes/one/apt/versions", "if node one has pve-container older than 6.1.25"
        for one, two, package, count, only in (
            ("9.3.1", "9.2.32", None, 0, ""), ("9.3.1", "9.2.33", None, 1, ""),
            ("9.2.1", "9.2.1", "6.1.24", 1, ""), ("9.2.1", "9.2.1", "6.1.25", 0, ""),
            ("9.2.1", "9.2.1", None, 1, f" and {need}"), ("8.4.1", "8.4.1", None, 1, ""),
        ):
            packages = [{"Package": "pve-container", "OldVersion": package}] if package else []
            found = ways(*mine, changes=changes, paths={"/nodes/one": ["Sys.Audit"]}, also={
                "/version": {"version": one}, "/nodes/one/version": {"version": one},
                "/nodes/two/version": {"version": two}, listed: packages})
            self.assertEqual(how(found)[0].startswith(move), bool(count), (one, two, package))
            if count:
                self.assertEqual(found[0]["only"], f"if node two can run it{only}")
        found = ways(*mine, "VM.PowerMgmt", changes=changes)
        self.assertTrue(found[0]["how"].startswith("restart it, which"))
        self.assertEqual(ways("VM.Console", changes=changes)[0]["only"], "after its next restart")
        # A virtual machine moves without a restart.
        found = self.ways([AGENT_RIGHT, "VM.Migrate"], {"agent": 0}, {"agent": 1})
        self.assertTrue(found[0]["only"].endswith("after its next restart"))

    def test_a_backup_has_the_settings_of_now(self):
        """Proxmox VE leaves what is waiting out of a backup, and of a clone."""
        rights = {"/vms/100": ["VM.Audit", "VM.Clone"], "/storage/disks": SPACE,
                  "/vms": ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]}
        for now, later, count in ((1, 0, 1), (0, 1, 0)):
            answers = {
                "/cluster/resources": [guest(100)], "/nodes/one/storage": [DISKS],
                "/nodes/one/qemu/100/config": {"agent": now},
                "/nodes/one/qemu/100/pending": [{"key": "agent", "value": now, "pending": later}],
            }
            fake = Fake(rights, {"/vms": rights["/vms"]}, answers=answers)
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            self.assertEqual(len(found), count)

    def test_a_server_that_does_not_say(self):
        """Then it goes by the settings of now, and says so."""
        for error in (quenvelt.Refused(501, "not implemented"), quenvelt.Refused(596, "too slow")):
            for on in (1, 0):
                fake = Fake({"/vms/100": ["VM.Audit", AGENT_RIGHT]}, answers={
                    "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/pending": error,
                    "/nodes/one/qemu/100/config": {"agent": on},
                })
                found = quenvelt.examine(fake, "bob@pve")["guests"][0]
                self.assertEqual(len(found["ways"]), on)
                self.assertEqual(found["unknown"], [quenvelt.LATER_UNREAD])
                self.assertNotIn("waiting change", str(found["ways"]))  # the agent is there now
            # What it takes a restart for may be gone by then.
            now, waits = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}, "if no waiting change of "
            for status, mine, known in (
                ("running", ["VM.PowerMgmt"], CLOUD),
                ("running", [], f"{CLOUD} and after its next restart"),
                ("stopped", ["VM.PowerMgmt"], CLOUD),
                ("stopped", [], f"{CLOUD} and once somebody starts it"),
            ):
                for answer in (error, []):
                    fake = Fake({"/vms/100": ["VM.Audit", "VM.Config.Cloudinit", *mine]}, answers={
                        "/cluster/resources": [guest(100, status=status)],
                        "/nodes/one/qemu/100/config": now, "/nodes/one/qemu/100/pending": answer})
                    found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
                    want = [f"{waits}it prevents it" if answer else None, known]
                    want = want[::-1] if status == "stopped" else want
                    self.assertEqual([step.get("only") for step in found],
                                     [" and ".join(filter(None, want)) or None])

    def test_it_asks_only_if_it_matters(self):
        """This saves one request for almost every guest."""
        for mine, count in (([], 0), (["VM.GuestAgent.Audit"], 0), ([AGENT_RIGHT], 1),
                            (["VM.GuestAgent.FileRead"], 1), (["VM.Config.CDROM"], 1),
                            (["VM.Config.Options", "VM.Console"], 1)):
            self.ways(mine, {"agent": 1}, {}, "qemu" if len(mine) < 2 else "lxc")
            asked = [url for url, _ in self.fake.asked if url.endswith("/pending")]
            self.assertEqual(len(asked), count, mine)
        # The agent has said that the account gets in now.
        self.ways([AGENT_RIGHT], {"agent": 1}, {}, agent=["exec"])
        self.assertNotIn("/nodes/one/qemu/100/pending", [url for url, _ in self.fake.asked])

    def test_what_the_agent_does_not_allow(self):
        """Then a drive for cloud-init that waits for the next start is the way in."""
        drive = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        init = "VM.Config.Cloudinit", "VM.PowerMgmt"

        def ways(allows, later, *mine, now=1):
            return self.ways([AGENT_RIGHT, *mine], {"agent": now}, later, agent=allows)

        want = "set a new password or SSH key with cloud-init and restart it"
        read = "read any file with the guest agent"
        for allows, more in (([], []), (["file-open", "file-read"], [read])):
            found = ways(allows, drive, *init)
            self.assertEqual(how(found), [*more, want])
            self.assertEqual(found[-1]["needs"], [*init])
            self.assertNotIn("reads", found[-1])
            self.assertEqual([url for url, _ in self.fake.asked].count(self.INFO), 1)
            # Without this right, or if no drive is waiting, there is none.
            self.assertEqual(how(ways(allows, drive, "VM.PowerMgmt")), more)
            self.assertEqual(how(ways(allows, {"memory": 4096}, *init)), more)
            self.assertEqual(how(ways(allows, {}, *init)), more)
        found = ways(["exec"], drive, *init)
        self.assertEqual(how(found), ["run commands as root or SYSTEM with the guest agent"])
        # A password that may not open the guest does not hide it, nor an agent that is silent.
        off = quenvelt.Refused(500, "QEMU guest agent is not running")
        for allows in (["set-user-password"], off, quenvelt.NoAnswer("timed out")):
            found = ways(allows, drive, *init)
            self.assertEqual(len(found), 2)
            self.assertEqual(found[1]["how"], want)
        # An agent that is switched on with the next start has not said anything yet.
        found = ways(AssertionError("asked"), {"agent": 1}, "VM.PowerMgmt", now=0)
        self.assertIn("with the guest agent", found[0]["how"])
        self.assertIn("if the agent runs in the guest and allows it", found[0]["only"])


class Roots(unittest.TestCase):
    """From a virtual machine to its node, which is full control."""

    FOLDER = ["Mapping.Modify", "Mapping.Use"]
    INSIDE = ["VM.Config.Disk", "VM.PowerMgmt", AGENT_RIGHT]

    def report(self, rights, version="9.3.1", new=(), config=None, stores=(), **more):
        status = more.pop("status", "running")
        answers = {
            "/version": {"version": version}, "/nodes/one/storage": list(stores),
            "/cluster/resources": [guest(100, more.pop("kind", "qemu"), status=status)],
            "/nodes/one/qemu/100/config": config or {
                "agent": 1, "memory": "2048", "scsi0": "x:vm-100-disk-0"},
            "/nodes/one/lxc/100/config": {"cmode": "shell"},
            **{f"/nodes/one/storage/{store['storage']}/content?{content}": []
               for store in stores for content in store["content"].split(",")},
        }
        self.fake = Fake({"/vms": list(new), **rights}, {"/vms": new, **more.pop("down", {})},
                         answers={**answers, **more})
        report = quenvelt.examine(self.fake, "bob@pve")
        self.text = quenvelt.show(report)
        return report

    def control(self, *args, **more):
        return self.report(*args, **more)["full_control"]

    def monitor(self, *mine, whole=("Sys.Modify",), **more):
        rights = {"/": list(whole), "/vms/100": ["VM.Audit", *mine]}
        return self.control(rights, more.pop("version", "8.4.1"), **more)

    def test_the_monitor_of_version_8(self):
        """The one right on the guest and the other one on / are both needed."""
        want = "run commands as root on node one with the monitor of "
        found = self.monitor("VM.Monitor")
        self.assertEqual(found, [{"how": want + "guest 100",
                                  "needs": ["Sys.Modify on /", "VM.Monitor on guest 100"]}])
        self.assertIn("Full control of Proxmox: YES", self.text)
        self.assertIn("because of the full control above", self.text)
        self.assertEqual(self.monitor("VM.Monitor", whole=()), [])
        # Nobody but root starts a guest that is locked, but the lock of a running one is no matter.
        for status, lock, only in (("stopped", "backup", "once it is not locked any more (backup)"),
                                   ("stopped", "suspended", None), ("running", "backup", None)):
            found = self.monitor("VM.Monitor", "VM.PowerMgmt", **{
                "/cluster/resources": [guest(100, status=status, lock=lock)]})
            self.assertEqual(found[0].get("only"), only)
        self.assertEqual(self.monitor("VM.Console"), [])
        self.assertEqual(self.monitor("VM.Monitor", kind="lxc"), [])
        self.assertEqual(self.monitor("VM.Monitor", version="9.0.3"), [])
        template = {"/cluster/resources": [guest(100, status="stopped", template=1)]}
        self.assertEqual(self.monitor("VM.Monitor", "VM.PowerMgmt", **template), [])
        # One that is off has to be started.
        found = self.monitor("VM.Monitor", "VM.PowerMgmt", status="stopped")
        self.assertEqual(found[0]["needs"][1:],
                         ["VM.Monitor on guest 100", "VM.PowerMgmt on guest 100"])
        self.assertNotIn("only", found[0])
        found = self.monitor("VM.Monitor", status="stopped")
        self.assertEqual(found[0]["only"], "once somebody starts it")
        self.assertEqual(found[0]["needs"], ["Sys.Modify on /", "VM.Monitor on guest 100"])
        self.assertIn("Full control of Proxmox: MAYBE", self.text)
        self.assertNotIn("because of the full control above", self.text)
        self.assertIn("change settings of the whole cluster", self.text)
        found = self.monitor("VM.Monitor", "VM.PowerMgmt")
        self.assertEqual(found[0]["needs"], ["Sys.Modify on /", "VM.Monitor on guest 100"])
        # It does not know what a guest is that the server does not list.
        rights = {"/": ["Sys.Modify"], "/vms/300": ["VM.Monitor"]}
        found = self.control(rights, "8.4.1")
        self.assertEqual(how(found), [want + "guest 300"])
        self.assertEqual(found[0]["only"], "if it is a virtual machine that runs")
        self.assertEqual(self.control(rights, "9.3.1"), [])
        # Whoever hands out rights on it can take this one as well.
        self.assertIn(f"{ADMIN} on guest 100", self.monitor(ADMIN)[0]["needs"])
        # A new one needs no disk, and the server starts it without another right.
        new = ["VM.Allocate", "VM.Monitor"]
        found = self.monitor(new=new)
        self.assertEqual(how(found), [want + "a new guest"])
        self.assertEqual(found[0]["needs"], [
            "Sys.Modify on /", "VM.Allocate, VM.Monitor on a new guest"])
        self.assertEqual(self.monitor(new=[*new, "VM.PowerMgmt"])[0]["needs"], found[0]["needs"])
        for missing in new:
            self.assertEqual(self.monitor(new=[right for right in new if right != missing]), [])
        self.assertEqual(self.monitor(new=[ADMIN])[0]["needs"][1], f"{ADMIN} on a new guest")
        # In a pool, the rights of the pool count for the new guest.
        pool = {"/": ["Sys.Modify"], "/pool/lab": [*new, "Pool.Audit"]}
        found = self.control(pool, "8.4.1", **{"/pools": [{"poolid": "lab"}]})
        self.assertIn("on a new guest in the pool lab", found[0]["needs"][-1])
        self.assertEqual(self.monitor(new=new, version="9.0.3"), [])

    def test_a_guest_that_is_gone(self):
        """The backup of a former guest is no guest that it can start."""
        listed = "/nodes/one/storage/bk/content?backup"
        item = {**backup(100, 1), "subtype": "qemu"}
        whole = ["Datastore.Audit", "Datastore.Allocate"]
        rights = {"/": ["Sys.Modify"], "/storage/bk": whole}
        for power in ([], ["VM.PowerMgmt"]):
            new = ["VM.Monitor", *power]
            given = {"stores": [BACKUPS], listed: [item], SAVED: "scsi0: x:vm-100-disk-0\n"}
            for left in (
                {"/cluster/resources": [], "/cluster/nextid": "100"},
                {"kind": "lxc"},  # a container has this number now
            ):
                there = ["VM.Audit"] if "kind" in left else []
                found = self.control(rights, "8.4.1", new=new + there, **left, **given)
                self.assertEqual(found, [], (power, left))
                self.assertIn("Full control of Proxmox: no", self.text)
            # It is there, but the server does not list it.
            refused = quenvelt.Refused(400, "x", "VM 100 already exists")
            hidden = {"/cluster/resources": [], "/cluster/nextid": refused, **given}
            found = self.control(rights, "8.4.1", new=new, **hidden)
            self.assertEqual(len(found), 1)
            only = f"if it is a virtual machine {'and no template' if power else 'that runs'}"
            self.assertEqual(found[0]["only"], only)
            hidden.update({"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/storage": []})
            for version, more in (("8.4.1", ""), ("9.3.1", " and if this node has version 8")):
                hidden["/nodes/two/version"] = {"version": version}
                found = self.control(rights, "8.4.1", new=new, **hidden)
                self.assertEqual(found[0]["only"], only + more)
                want = "run commands as root on the node of guest 100 with the monitor of guest 100"
                self.assertEqual(how(found), [want])

    def test_a_number_that_is_free(self):
        """Somebody may only create guests with a few numbers."""
        want = "run commands as root on node one with the monitor of a new guest"
        new = ["VM.Allocate", "VM.Monitor"]

        def ask(mine=new, free="300", number=300, **more):
            rights = {"/": ["Sys.Modify"], f"/vms/{number}": mine}
            return self.control(rights, "8.4.1", **{"/cluster/nextid": free}, **more)

        self.assertEqual(ask(), [{"how": want, "needs": [
            "Sys.Modify on /", "VM.Allocate, VM.Monitor on the new guest 300"]}])
        for missing in new:
            self.assertEqual(ask([right for right in new if right != missing]), [], missing)
        self.assertEqual(ask([ADMIN])[0]["needs"][1], f"{ADMIN} on the new guest 300")
        # The number is taken. With VM.Audit, the server would list the guest.
        taken = quenvelt.Refused(400, "x", "VM 300 already exists")
        self.assertEqual(how(ask(free=taken)), [want.replace("a new guest", "guest 300")])
        self.assertEqual(how(ask([*new, "VM.Audit"])), [want])
        self.assertNotIn("new guest", str(ask(["VM.Audit", *new], number=100, free=taken)))
        # The rights on all of them are enough.
        none = {"/cluster/resources": [], "/cluster/nextid": "300"}
        found = self.control({"/": ["Sys.Modify"], "/vms/300": new}, "8.4.1", new=new, **none)
        self.assertEqual(found[0]["needs"][1], f"{', '.join(new)} on a new guest")

    def test_a_node_that_does_not_say_its_version(self):
        found = self.monitor("VM.Monitor", version="")
        self.assertIn("if ", found[0]["only"])
        self.assertIn("runs Proxmox VE 8", found[0]["only"])

    def test_read_the_memory(self):
        """Version 9 only lets it look at a guest, but this includes the memory."""
        def ways(*mine, whole=("Sys.Modify",), **more):
            rights = {"/": list(whole), "/vms/100": ["VM.Audit", *mine]}
            report = self.report(rights, **{"version": "9.0.3", **more})
            self.assertEqual(report["full_control"], [])
            return report["guests"][0]["ways"]

        windows = {"ostype": "win11"}
        for right in ("Sys.Audit", "Sys.Modify"):
            self.assertEqual(ways(right, config=windows), [{
                "how": "read its memory with the monitor of QEMU",
                "needs": [right, "Sys.Modify on /"], "reads": True}])
        self.assertIn("only read from: 1 of 1", self.text)
        self.assertEqual(ways(), [])
        self.assertEqual(ways("Sys.Audit", whole=()), [])
        self.assertEqual(ways("Sys.Audit", status="stopped"), [])
        self.assertEqual(ways("Sys.Audit", kind="lxc"), [])
        self.assertEqual(ways("Sys.Audit", version="8.4.1"), [])
        # Another way is enough.
        self.assertEqual(len(ways("Sys.Audit", "VM.GuestAgent.FileRead", config={
            **windows, "agent": 1})), 1)

    def test_press_the_keys_of_a_guest(self):
        """The monitor of version 9 can also reset it and press its keys."""
        def ways(*mine, whole=("Sys.Modify",), system="l26", **more):
            rights = {"/": list(whole), "/vms/100": ["VM.Audit", *mine]}
            report = self.report(rights, **{"config": {"ostype": system}, **more})
            return report["guests"][0]["ways"]

        menu = "neither its boot menu nor its disk has a password"
        want = {"how": "reset it and type a root shell into its boot menu with the monitor of QEMU",
                "needs": ["Sys.Audit", "Sys.Modify on /"], "only": f"if {menu}"}
        self.assertEqual(ways("Sys.Audit")[1:], [want])
        self.assertIn("Guests it can take over: 1 of 1", self.text)
        self.assertEqual(ways("Sys.Audit", system="other")[1]["only"],
                         f"if it runs Linux, and {menu}")
        self.assertEqual(len(ways("Sys.Audit", system="win11")), 1)
        for case in ({"whole": ()}, {"status": "stopped"}, {"kind": "lxc"}, {"version": "8.4.1"}):
            self.assertEqual(ways("Sys.Audit", **case), [], case)
        self.assertEqual(ways(), [])
        # The console is as good, and the agent is better if it only takes one condition.
        self.assertEqual(how(ways("Sys.Audit", "VM.Console", "VM.PowerMgmt")),
                         ["restart it and start a root shell from its boot menu"])
        found = ways("Sys.Audit", "VM.GuestAgent.FileRead", config={"agent": 1, "ostype": "l26"})
        self.assertEqual(how(found), ["read any file with the guest agent", want["how"]])

    def folder(self, *mine, top=FOLDER, down=None, **more):
        rights = {"/mapping/dir": list(top), "/vms/100": ["VM.Audit", *mine]}
        down = {"/mapping/dir": top if down is None else down}
        return self.control({**rights, **more.pop("rights", {})}, down=down, **more)

    def test_a_guest_that_it_only_gets_into_with_its_disk(self):
        """A better way that takes it to another server does not hide this one."""
        disk = ["VM.Audit", "VM.Config.Disk", "VM.PowerMgmt"]
        answers = {"/pools": [], "/cluster/resources": [guest(100), guest(200)],
                   "/nodes/one/qemu/100/config": {"scsi0": "disks:vm-100-disk-0",
                                                  "memory": 2048, "hotplug": "disk,memory"},
                   "/nodes/one/qemu/200/config": {"scsi0": "disks:vm-200-disk-0"}}
        want = "share a folder of node one, such as /etc, with guest 200, "
        for more, first in (([], "stop it, attach its disk to guest 100"), (["VM.Migrate"], "mig")):
            rights = {"/vms/100": [*disk, "VM.Console"], "/vms/200": [*disk, *more],
                      "/storage/disks": ["Datastore.Allocate"], "/mapping/dir": self.FOLDER}
            fake = Fake(rights, {"/mapping/dir": self.FOLDER}, answers=answers)
            report = quenvelt.examine(fake, "bob@pve")
            ways = report["guests"][1]["ways"]
            self.assertEqual([step["how"].startswith(first) for step in ways], [True], more)
            self.assertEqual([step["how"].startswith(want) for step in report["full_control"]],
                             [True], more)

    def test_share_a_folder_of_the_node(self):
        """QEMU opens it as root. So root in the guest can change every file in it."""
        want = ("share a folder of node one, such as /etc, with guest 100, {}start it and change "
                "it as root in there")
        for version in ("8.4.1", "9.3.1"):
            agent = "VM.Monitor" if version[0] == "8" else AGENT_RIGHT
            mine = ["VM.Config.Disk", "VM.PowerMgmt", agent]
            found = self.folder(*mine, version=version)
            self.assertEqual(how(found), [want.format("re")])
            self.assertEqual(found[0]["needs"], [
                "Mapping.Modify on /mapping/dir", "Mapping.Use on /mapping/dir",
                f"VM.Config.Disk, {agent}, VM.PowerMgmt on guest 100"])
            self.assertEqual(found[0]["only"], "if it gets into guest 100")
            for missing in mine:
                left = [right for right in mine if right != missing]
                found = self.folder(*left, version=version)
                if missing == "VM.PowerMgmt":
                    self.assertIn("after its next restart", found[0]["only"])
                    self.assertNotIn("None", str(found))
                    self.assertIn("Full control of Proxmox: MAYBE", self.text)
                else:
                    self.assertEqual(found, [], missing)
        self.assertEqual(self.folder("VM.Config.Disk", "VM.PowerMgmt", "VM.Monitor",
                                     version="8.3.5"), [])
        # It has to add the folder and to use it.
        for top, down in ((["Mapping.Use"], None), (["Mapping.Modify"], None), ([], None),
                          (["Mapping.Modify"], ["Mapping.Audit"]), (["Mapping.Use"], self.FOLDER)):
            self.assertEqual(self.folder(*self.INSIDE, top=top, down=down), [], (top, down))
        self.assertEqual(len(self.folder(*self.INSIDE, top=["Mapping.Modify"],
                                         down=["Mapping.Use"])), 1)
        found = self.folder(*self.INSIDE, top=[ADMIN])
        self.assertIn(f"{ADMIN} on /mapping/dir", found[0]["needs"])
        # Or to change one that is there
        listed = {"/cluster/mapping/dir": [{"id": "share"}]}
        for there, count in ((self.FOLDER, 1), (["Mapping.Use"], 0), (["Mapping.Modify"], 0)):
            found = self.folder(*self.INSIDE, top=[], rights={"/mapping/dir/share": there},
                                **listed)
            self.assertEqual(len(found), count)
        self.assertEqual(self.folder(*self.INSIDE, top=[], rights={"/mapping/pci/x": self.FOLDER}),
                         [])
        # A guest that is off, a container and one whose files it can only read
        found = self.folder(*self.INSIDE, status="stopped")
        self.assertEqual(how(found), [want.format("")])
        self.assertEqual(found[0]["only"], "if it gets into guest 100")
        # Version 8 starts it with a restore, but then it has the settings of the backup.
        stores = [BACKUPS, DISKS]
        found = self.folder("VM.Config.Disk", "VM.Monitor", "VM.Backup", status="stopped",
                            version="8.4.1", stores=stores,
                            rights={"/storage/bk": SPACE, "/storage/disks": SPACE})
        self.assertEqual(how(found), [want.format("")])
        self.assertTrue(found[0]["only"].startswith("once somebody starts it"))
        self.assertEqual(self.folder(*self.INSIDE, "VM.Console", kind="lxc"), [])
        self.assertEqual(self.folder("VM.Config.Disk", "VM.PowerMgmt", "VM.GuestAgent.FileRead"),
                         [])

    def test_a_folder_on_a_node_of_an_unknown_version(self):
        """Version 8.4 can do it as well, so the condition is not version 9."""
        want, inside = "if node one runs Proxmox VE 8.4 or later", "if it gets into guest 100"
        config = {"ostype": "l26", "ide2": "x:vm-100-cloudinit,media=cdrom", "memory": 2048,
                  "numa": 1}
        mine = ["VM.Config.Disk", "VM.PowerMgmt", "VM.Config.Cloudinit"]
        for lost in (quenvelt.Refused(403, "no"), quenvelt.Refused(500, "broken"), {}):
            found = self.folder(*mine, config=config, **{
                "/version": {}, "/nodes/one/version": lost})
            self.assertEqual([step["only"] for step in found], [f"{want} and {inside}"], lost)
        for version, count in (("8.3.9", 0), ("8.4.0", 1), ("9.3.1", 1)):
            found = self.folder(*mine, config=config, version=version)
            self.assertEqual([step["only"] for step in found], [inside] * count, version)

    def test_a_restart_for_a_folder_applies_what_waits(self):
        """The way into a guest that works now may not work any more after its restart."""
        commands = {"result": {"supported_commands": [{"name": "guest-exec", "enabled": 1}]}}
        now = {"agent": 1, "ostype": "l26", "memory": 2048}
        back, late = "withdraw its waiting change of agent, ", "if no waiting change of guest 100"
        for version, agent in (("8.4.1", "VM.Monitor"), ("9.3.1", AGENT_RIGHT)):
            for power in (True, False):
                mine = ["VM.Config.Disk", agent, *["VM.PowerMgmt"] * power]
                for waits, words, only in (
                    ({}, "", ""), ({"description": "x"}, "", ""), ({"agent": 0}, back, ""),
                    (None, "", f"{late} prevents it"),
                ):
                    pending = quenvelt.Refused(500, "broken")
                    if waits is not None:
                        listed = {name: {"key": name, "value": now[name]} for name in now}
                        for name, value in waits.items():
                            listed.setdefault(name, {"key": name})["pending"] = value
                        pending = list(listed.values())
                    found = self.folder(*mine, version=version, config=now, **{
                        "/nodes/one/qemu/100/pending": pending,
                        "/nodes/one/qemu/100/agent/info": commands})
                    case = version, power, waits
                    self.assertIn(f"with guest 100, {words}restart it and", found[0]["how"], case)
                    wait = "" if power else quenvelt.LATER
                    want = " and ".join(filter(None, (only, wait)))
                    self.assertEqual(found[0].get("only", ""), want, case)

    def test_a_folder_needs_a_size_of_the_memory(self):
        """Older versions take it from the settings, where it can be missing."""
        want = "share a folder of node one, such as /etc, with {} and change it as root in there"
        since = "with qemu-server 9.2.16 or later"
        memory, cpu = "VM.Config.Memory", "VM.Config.CPU"
        given = " with memory=2048", " with numa=1", ""
        config = {"agent": 1, "scsi0": "x:vm-100-disk-0"}
        cases = (
            ((), "8.4.1", []), ((memory,), "8.4.1", [0]), ((cpu,), "9.1.13", [1]),
            ((memory, cpu), "8.4.1", [0]), ((), "9.2.29", [2]), ((memory,), "9.3.1", [2]),
            ((), "9.2.10", [2]), ((memory,), "9.2.10", [0]),
        )
        for more, version, which in cases:
            agent = "VM.Monitor" if version[0] == "8" else AGENT_RIGHT
            mine = ["VM.Config.Disk", "VM.PowerMgmt", agent, *more]
            packages = {} if version != "9.2.10" else {
                "/nodes/one/apt/versions": quenvelt.Refused(403, "no")}
            found = self.folder(*mine, version=version, config=config, **packages)
            self.assertEqual(how(found), [
                want.format(f"guest 100{given[n]}, restart it") for n in which], (more, version))
            for step in found:
                self.assertEqual(since in step["only"], version == "9.2.10" and which == [2])
                self.assertEqual(any(right in step["needs"][-1] for right in more), which != [2])
        for extra, count in (({"memory": 512}, 1), ({"numa": 1}, 1), ({"numa": 0}, 0),
                             ({"memory": "current=512"}, 0), ({"memory": "512"}, 1),
                             ({"memory": "current=512", "numa": 1}, 1)):
            found = self.folder("VM.Config.Disk", "VM.PowerMgmt", "VM.Monitor", version="8.4.1",
                                config={**config, **extra})
            self.assertEqual(how(found), [want.format("guest 100, restart it")] * count)
        # It starts with the changes that wait until then. Any right to change settings is enough
        # to withdraw one of these.
        mine = ["VM.Config.Disk", "VM.PowerMgmt", "VM.Monitor"]
        for now, waits, back in (
            ({}, {"memory": 512}, ""), ({"memory": 512}, {"memory": None}, "memory"),
            ({}, {"numa": 1}, ""), ({"numa": 1}, {"numa": 0}, "numa"), ({}, {"cores": 2}, None),
            ({"numa": 1}, {"numa": None, "cores": 2}, "numa"),
            ({"numa": 1, "memory": 512}, {"memory": None}, ""), ({"numa": 1}, {"cores": 2}, ""),
            ({"numa": 1, "memory": 512}, {"memory": None, "numa": 0}, "memory"),
            ({"memory": 512}, {"memory": "current=512"}, "memory"),
            ({"memory": "current=512"}, {"memory": 512}, ""),
        ):
            now = {**config, **now}
            keys = sorted({*now, *waits})
            listed = [{"key": key, **({"value": now[key]} if key in now else {}),
                       **({} if key not in waits else {"delete": 1} if waits[key] is None else
                          {"pending": waits[key]})} for key in keys]
            for status in ("running", "stopped"):
                found = self.folder(*mine, version="8.4.1", config=now, status=status,
                                    **{"/nodes/one/qemu/100/pending": listed})
                starts = "restart it" if status == "running" else "start it"
                words = f" with revert={back}" if back else ""
                self.assertEqual(how(found), [] if back is None else [
                    want.format(f"guest 100{words}, {starts}")], (now, waits, status))
        # The same for a new guest, which has no settings yet
        cds, new = {**BACKUPS, "storage": "cds", "content": "iso"}, [
            "VM.Allocate", "VM.Config.Disk", "VM.Config.CDROM", "VM.PowerMgmt"]
        rights = {"/storage/cds": ["Datastore.AllocateTemplate", "Datastore.AllocateSpace"]}
        for more, version, which in cases:
            found = self.folder(new=[*new, *more], stores=[cds], rights=rights, version=version,
                                **{"/nodes/one/apt/versions": quenvelt.Refused(403, "no")})
            self.assertEqual(how(found), [want.format(f"a new guest{given[n]}") for n in which])
            self.assertEqual([step.get("only") for step in found],
                             [since if version == "9.2.10" and which == [2] else None] * len(which))
        found = self.folder(new=[ADMIN], stores=[cds], rights=rights, version="8.4.1")
        self.assertEqual(how(found), [want.format("a new guest with memory=2048")])
        # Nobody knows its settings, and so this can be missing.
        unread = {"/nodes/one/qemu/100/config": quenvelt.Refused(500, "broken")}
        mine = ["VM.Config.Disk", "VM.PowerMgmt", "VM.Monitor"]
        for version, agent, more, size, only in (
            ("8.4.1", "VM.Monitor", (), "", True), ("9.3.1", AGENT_RIGHT, (), "", False),
            ("8.4.1", "VM.Monitor", (memory,), " with memory=2048", False),
        ):
            found = self.folder("VM.Config.Disk", "VM.PowerMgmt", agent, *more, version=version,
                                **unread)
            self.assertEqual(how(found), [want.format(f"guest 100{size}, restart it")])
            self.assertEqual("if its settings have the size of its memory" in found[0]["only"],
                             only)

    def test_a_folder_and_an_old_backup_with_the_same_number(self):
        """The guest that has the number now counts, and not one that is gone."""
        old = backup(100, 1, subtype="lxc", volid="bk:backup/vzdump-lxc-100-x.tar")
        given = {"stores": [BACKUPS], "/nodes/one/storage/bk/content?backup": [old],
                 SAVED: "cmode: tty\nunprivileged: 1\n", "rights": {"/storage/bk": WHOLE_STORAGE}}
        mine = ["VM.Config.Disk", "VM.PowerMgmt", "VM.Config.Cloudinit"]
        config = {"ostype": "l26", "ide2": "x:vm-100-cloudinit,media=cdrom", "memory": 2048}
        for hotplug, count in (("disk", 1), ("disk,memory", 0)):
            found = self.folder(*mine, config={**config, "hotplug": hotplug}, **given)
            self.assertEqual([step["only"] for step in found],
                             ["if it gets into guest 100"] * count)

    def test_a_folder_and_hotplug_of_memory(self):
        """No version starts a virtual machine with both."""
        want = "share a folder of node one, such as /etc, with {} and change it as root in there"
        hardware, unread = "VM.Config.HWType", "if it has no hotplug of memory"
        config = {"agent": 1, "memory": 512, "numa": 1, "scsi0": "disks:vm-100-disk-0"}
        for version, agent in (("8.4.1", "VM.Monitor"), ("9.3.1", AGENT_RIGHT)):
            mine = ["VM.Config.Disk", "VM.PowerMgmt", agent]
            for features, blocks in (("memory", True), ("disk,network,usb,memory,cpu", True),
                                     ("disk;memory", True), ("1", False), ("0", False), (1, False),
                                     ("disk,network,usb,cpu", False)):
                now = {**config, "hotplug": features}
                found = self.folder(*mine, version=version, config=now)
                self.assertEqual(how(found), [] if blocks else [
                    want.format("guest 100, restart it")], (version, features))
                found = self.folder(*mine, hardware, version=version, config=now)
                words = " with hotplug=1" if blocks else ""
                self.assertEqual(how(found), [want.format(f"guest 100{words}, restart it")])
                self.assertEqual(hardware in found[0]["needs"][-1], blocks)
            # One that waits, and one that goes away with the restart
            on, off = {"key": "hotplug", "value": "memory"}, {"key": "hotplug", "value": "disk"}
            others = [{"key": key, "value": value} for key, value in config.items()]
            for entry, words in (({**on, "pending": "disk"}, ""), ({**on, "delete": 1}, ""),
                                 ({**off, "pending": "memory"}, " with revert=hotplug")):
                now = {**config, "hotplug": entry["value"]}
                found = self.folder(*mine, version=version, config=now,
                                    **{"/nodes/one/qemu/100/pending": [*others, entry]})
                self.assertEqual(how(found), [want.format(f"guest 100{words}, restart it")])
            # It cannot say what waits.
            broken = {"/nodes/one/qemu/100/pending": quenvelt.Refused(500, "x")}
            now = {**config, "hotplug": "disk"}
            found = self.folder(*mine, version=version, config=now, **broken)
            self.assertEqual(how(found), [want.format("guest 100, restart it")])
            self.assertIn("if no waiting change of guest 100 prevents it", found[0]["only"])
            self.assertIn("Full control of Proxmox: MAYBE", self.text)
            # A clone keeps it.
            given = {"stores": [DISKS], "rights": {"/storage/disks": SPACE}, "version": version}
            new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", agent]
            now = {**config, "hotplug": "memory"}
            self.assertEqual(self.folder("VM.Clone", config=now, new=new, **given), [])
            found = self.folder("VM.Clone", config=now, new=[*new, hardware], **given)
            self.assertEqual(how(found), [want.format("a clone of guest 100 with hotplug=1")])
            # Nobody knows its settings.
            broken = {"/nodes/one/qemu/100/config": quenvelt.Refused(500, "broken")}
            found = self.folder(*mine, version=version, **broken)
            self.assertEqual(how(found), [want.format("guest 100, restart it")])
            self.assertIn(unread, found[0]["only"])
            found = self.folder(*mine, hardware, "VM.Config.CPU", version=version, **broken)
            words = "hotplug=1 and numa=1" if version[0] == "8" else "hotplug=1"
            self.assertEqual(how(found), [want.format(f"guest 100 with {words}, restart it")])
            self.assertNotIn(unread, found[0]["only"])
        # An older version needs both changes.
        now = {**config, "hotplug": "memory", "memory": "current=512", "numa": 0}
        mine = ["VM.Config.Disk", "VM.PowerMgmt", "VM.Monitor", hardware]
        self.assertEqual(self.folder(*mine, version="8.4.1", config=now), [])
        found = self.folder(*mine, "VM.Config.Memory", version="8.4.1", config=now)
        words = "with hotplug=1 and memory=2048"
        self.assertEqual(how(found), [want.format(f"guest 100 {words}, restart it")])

    def test_a_folder_after_an_older_state(self):
        """What counts is if it starts with the settings that it gets back."""
        want = "share a folder of node one, such as /etc, with {} and change it as root in there"
        good = {"agent": 1, "memory": 512, "numa": 1, "scsi0": "disks:vm-100-disk-0"}
        bad, off = {**good, "hotplug": "memory"}, {"agent": 0}
        qemu = "/nodes/one/qemu/100"
        for now, then, fine in ((good, bad, False), (bad, good, True), (good, good, True)):
            for version, agent in (("8.4.1", "VM.Monitor"), ("9.3.1", AGENT_RIGHT)):
                mine = ["VM.Config.Disk", "VM.PowerMgmt", agent]
                more = {f"{qemu}/snapshot": [{"name": "old", "snaptime": 5}],
                        f"{qemu}/snapshot/old/config": then,
                        # What waits is lost.
                        f"{qemu}/pending": [{"key": "hotplug", "value": 1, "pending": "memory"}]}
                found = self.folder(*mine, "VM.Snapshot.Rollback", version=version,
                                    config={**now, **off}, **more)
                self.assertEqual(how(found), [want.format("guest 100, restart it")] * fine)
                if fine:
                    self.assertIn("VM.Snapshot.Rollback", found[0]["needs"][-1])
                    self.assertEqual(found[0]["only"], "if it gets into guest 100")
                found = self.folder(*mine, "VM.Snapshot.Rollback", "VM.Config.HWType",
                                    version=version, config={**now, **off}, **more)
                words = "guest 100, restart it" if fine else "guest 100 with hotplug=1, restart it"
                self.assertEqual(how(found), [want.format(words)])
                # The same with a backup
                lines = "".join(f"{name}: {value}\n" for name, value in then.items())
                found = self.folder(
                    *mine, "VM.Backup", version=version, config={**now, **off},
                    stores=[DISKS, BACKUPS],
                    rights={"/storage/disks": SPACE, "/storage/bk": ["Datastore.Allocate", AUDIT]},
                    **{"/nodes/one/storage/bk/content?backup": [backup(100, 1)], SAVED: lines})
                self.assertEqual(how(found), [want.format("guest 100, restart it")] * fine)
                # The agent runs now as well.
                info = {"result": {"supported_commands": [
                    {"name": "guest-exec", "enabled": 1}, {"name": "guest-exec-status",
                                                           "enabled": 1}]}}
                found = self.folder(*mine, "VM.Snapshot.Rollback", version=version, config=now,
                                    **{**more, f"{qemu}/pending": [], f"{qemu}/agent/info": info})
                self.assertEqual(how(found), [want.format("guest 100, restart it")] * (
                    fine or now is good))

    def test_change_an_older_state_for_a_folder(self):
        """It may set the size of the memory, but not switch off that this can change."""
        now = {"agent": 1, "memory": 512, "numa": 1, "hotplug": "memory"}
        old, qemu = {"agent": 1}, "/nodes/one/qemu/100"
        info = {"result": {"supported_commands": [{"name": name, "enabled": 1} for name in (
            "guest-exec", "guest-exec-status")]}}
        for right, setting in (("Memory", "memory=2048"), ("CPU", "numa=1"), ("Network", None)):
            found = self.folder(
                *["VM.Config.Disk", "VM.PowerMgmt", "VM.Monitor", "VM.Snapshot.Rollback"],
                f"VM.Config.{right}", version="8.4.1", config=now,
                **{f"{qemu}/snapshot": [{"name": "old", "snaptime": 5}], f"{qemu}/pending": [],
                   f"{qemu}/snapshot/old/config": old, f"{qemu}/agent/info": info})
            self.assertEqual(how(found), [
                "share a folder of node one, such as /etc, with guest 100 with "
                f"{setting}, restart it and change it as root in there"] * bool(setting))

    def test_share_it_with_a_copy(self):
        """It may not change the guest itself, but a clone of it."""
        want = ("share a folder of node one, such as /etc, with a clone of guest 100{} and change "
                "it as root in there")
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", AGENT_RIGHT]
        config = {"agent": 1, "scsi0": "disks:vm-100-disk-0"}
        given = {"stores": [DISKS], "rights": {"/storage/disks": SPACE}, "new": new}
        found = self.folder("VM.Clone", config=config, **given)
        self.assertEqual(how(found), [want.format("")])
        self.assertEqual(found[0]["needs"][2:], [
            "VM.Clone on guest 100", "Datastore.AllocateSpace on /storage/disks",
            f"VM.Allocate, VM.PowerMgmt, {AGENT_RIGHT}, VM.Config.Disk on a clone of guest 100"])
        self.assertEqual(found[0]["only"], "if the agent runs in the guest and allows it")
        self.assertEqual(self.folder(config=config, **given), [])
        for missing in new:
            less = [right for right in new if right != missing]
            self.assertEqual(self.folder("VM.Clone", config=config, **{**given, "new": less}), [])
        # A clone has the size of its memory from the guest.
        given["new"] = [right for right in new if right != AGENT_RIGHT] + ["VM.Monitor"]
        for size, more, words in (({}, [], None), ({}, ["VM.Config.Memory"], " with memory=2048"),
                                  ({"memory": 512}, [], "")):
            more = {**given, "new": given["new"] + more}
            found = self.folder("VM.Clone", version="8.4.1", config={**config, **size}, **more)
            self.assertEqual(how(found), [] if words is None else [want.format(words)])

    def test_share_it_with_an_older_copy(self):
        """A clone of now lets it in, but does not start with a folder. An older one does."""
        config = {"agent": 1, "memory": 512, "numa": 1, "scsi0": "disks:vm-100-disk-0"}
        bad, off, qemu = {**config, "hotplug": "memory"}, {"agent": 0}, "/nodes/one/qemu/100"
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt"]
        for version, agent in (("8.4.1", "VM.Monitor"), ("9.3.1", AGENT_RIGHT)):
            for now, newer, old, fine in (
                (bad, bad, config, True), ({**bad, **off}, bad, config, True),
                ({**bad, **off}, config, bad, True), (config, bad, bad, True),
                (bad, bad, bad, False), (bad, bad, {**config, **off}, False),
            ):
                stores = [{**DISKS, "type": "lvmthin"}]
                found = self.folder("VM.Clone", version=version, config=now, stores=stores,
                                    rights={"/storage/disks": SPACE}, new=[*new, agent], **{
                    f"{qemu}/snapshot": [{"name": name, "snaptime": when}
                                         for name, when in (("a", 5), ("b", 6))],
                    f"{qemu}/snapshot/a/config": old, f"{qemu}/snapshot/b/config": newer})
                self.assertEqual(how(found), [
                    "share a folder of node one, such as /etc, with a clone of guest 100 and "
                    "change it as root in there"] * fine, (now, newer, old))
                if fine and now is not config:
                    self.assertNotIn("snapshot", found[0]["only"])

    def test_share_it_with_a_copy_in_a_pool(self):
        """Any new guest lets it in, but only in the pool may it change what is in the way."""
        config = {"ostype": "l26", "memory": 512, "numa": 1, "scsi0": "disks:vm-100-disk-0",
                  "ide2": "disks:vm-100-cloudinit,media=cdrom", "hotplug": "memory"}
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Config.Cloudinit"]
        for more, fine in ((["VM.Config.HWType"], True), ([], False)):
            found = self.folder("VM.Clone", config=config, stores=[DISKS], new=new, rights={
                "/storage/disks": SPACE, "/pool/lab": [*new, "Pool.Audit", *more],
            }, **{"/pools": [{"poolid": "lab"}]})
            self.assertEqual(len(found), int(fine))
            if fine:
                self.assertIn("VM.Config.HWType", " ".join(found[0]["needs"]))

    def test_which_folders_it_can_change(self):
        """A permission stays when somebody deletes what it is for."""
        share, sure = "/mapping/dir/share", "if it gets into guest 100"
        there, gone = {"/cluster/mapping/dir": [{"id": "share"}]}, {"/cluster/mapping/dir": []}

        def ask(top, own, listed, **more):
            found = self.folder(*self.INSIDE, top=top, rights={share: own}, **listed, **more)
            return [(step["needs"][:2], step["only"]) for step in found]

        both = [f"Mapping.Modify on {share}", f"Mapping.Use on {share}"]
        self.assertEqual(ask([], self.FOLDER, there), [(both, sure)])
        self.assertEqual(ask([], self.FOLDER, gone), [])
        still = f"if the folder mapping share is still there and {sure}"
        self.assertEqual(ask([], self.FOLDER, {}), [(both, still)])
        for one in self.FOLDER:  # both of them are needed
            self.assertEqual(ask([], [one], {}), [])
        self.assertEqual(ask([], [ADMIN], gone), [
            ([f"{ADMIN} on {share}",
              f"VM.Config.Disk, {AGENT_RIGHT}, VM.PowerMgmt on guest 100"], still)])
        # Whoever may add folders can delete this one and add it again.
        new = ["Mapping.Modify on /mapping/dir", f"Mapping.Use on {share}"]
        for listed in (there, gone, {}):
            found = ask(["Mapping.Modify"], ["Mapping.Use"], listed, down={"/mapping/dir": []})
            self.assertEqual(found, [(new, sure)])
            self.assertEqual(ask(["Mapping.Modify"], ["Mapping.Audit"], listed,
                                 down={"/mapping/dir": []}), [])
        # One without an entry of its own can have more rights than what is above it.
        for listed, count in ((there, 1), (gone, 0)):
            found = self.folder(*self.INSIDE, top=["Mapping.Audit"], down=self.FOLDER, **listed)
            self.assertEqual([step["needs"][:2] for step in found], [both] * count)

    def test_share_it_with_a_new_guest(self):
        """The CD or the disk image of the account is root in there."""
        new = ["VM.Allocate", "VM.Config.Disk", "VM.Config.CDROM", "VM.PowerMgmt"]
        cds = {**BACKUPS, "storage": "cds", "content": "iso"}
        given = {"stores": [cds], "rights": {"/storage/cds": [
            "Datastore.AllocateTemplate", "Datastore.AllocateSpace"]}}
        want = ("share a folder of node one, such as /etc, with a new guest and change it as root "
                "in there")
        found = self.folder(new=new, **given)
        self.assertEqual(found, [{"how": want, "needs": [
            "Mapping.Modify on /mapping/dir", "Mapping.Use on /mapping/dir",
            "Datastore.AllocateTemplate on /storage/cds", "Datastore.AllocateSpace on /storage/cds",
            "VM.Allocate, VM.Config.Disk, VM.Config.CDROM, VM.PowerMgmt on a new guest",
        ]}])
        for missing in new:
            left = [right for right in new if right != missing]
            self.assertEqual(self.folder(new=left, **given), [], missing)
        self.assertEqual(self.folder(new=new, version="8.3.5", **given), [])
        self.assertEqual(self.folder(new=new), [])
        # With a CD image of somebody else, it needs the console.
        given["rights"] = {"/storage/cds": [AUDIT]}
        given["/nodes/one/storage/cds/content?iso"] = [{"volid": "cds:iso/x.iso"}]
        self.assertEqual(self.folder(new=new, **given), [])
        found = self.folder(new=[*new, "VM.Console"], **given)
        self.assertEqual(found[0]["only"], "if one of the CD images starts Linux")
        self.assertIn("VM.Console", found[0]["needs"][-1])
        # A disk image needs no right for a CD, but space.
        images = {**DISKS, "content": "images,import"}
        given = {"stores": [images], "rights": {"/storage/disks": [
            "Datastore.AllocateTemplate", "Datastore.AllocateSpace"]}}
        found = self.folder(new=["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt"], **given)
        self.assertEqual(how(found), [want])
        self.assertNotIn("only", found[0])
        found = self.folder(new=[ADMIN], **given)
        self.assertEqual(found[0]["needs"][-1], f"{ADMIN} on a new guest")


class OlderBackups(unittest.TestCase):
    """The newest backup of a guest is not always the one that helps."""

    MINE = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]

    def examine(self, items, texts, config=None, stores=(BACKUPS,), **more):
        """items has the backups of every storage, and texts what is in them, by their name."""
        rights = {"/vms": self.MINE, "/vms/100": ["VM.Audit"], "/storage/disks": SPACE}
        rights.update({f"/storage/{store['storage']}": WHOLE_STORAGE for store in stores})
        rights.update({"/nodes/one": ["Sys.Audit"]} if "/nodes/one/apt/versions" in more else {})
        self.fake = Fake(rights, {"/vms": self.MINE}, answers={
            "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": config or {},
            "/nodes/one/storage": [*stores, DISKS], **items, **more,
        })
        get, self.read = self.fake.get, []

        def read(url, **params):
            if not url.endswith("/extractconfig"):
                return get(url, **params)
            self.read.append((url.split("/")[2], params["volume"]))
            text = texts[self.read[-1]] if self.read[-1] in texts else texts[params["volume"]]
            if isinstance(text, Exception):
                raise text
            return text

        self.fake.get = read
        return quenvelt.examine(self.fake, "bob@pve")["guests"]

    LISTED = "/nodes/one/storage/bk/content?backup"
    # Its boot menu may have a password, and it may not be on this port.
    SERIAL = "ostype: l26\nserial0: socket\nvga: serial0\n"

    def test_an_older_one_helps(self):
        on, off = "agent: 1\n", "agent: 0\n"
        new, old = backup(100, 3), backup(100, 1)
        items = {self.LISTED: [old, new]}
        for first, second, want in ((on, off, "restore its backup as"), (off, off, None),
                                    (off, on, f"restore its backup {old['volid']} as")):
            found = self.examine(items, {new["volid"]: first, old["volid"]: second})[0]
            self.assertEqual(len(found["ways"]), int(bool(want)))
            if want:
                self.assertTrue(found["ways"][0]["how"].startswith(want), found["ways"])
            self.assertEqual(found["unknown"], [])

    def test_a_format_that_is_gone(self):
        """Old backups of virtual machines were tar files. New versions refuse them."""
        for name, version, only in (
            ("vma.zst", "9.2.26", None), ("tar.gz", "9.2.26", False), ("tgz", "9.2.25", False),
            ("tar", "9.2.24", None), ("tar", None, "with qemu-server older than 9.2.25"),
        ):
            for error in (None, quenvelt.Refused(500, "not a vma file")):
                item = backup(100, 1)
                item["volid"] = item["volid"].replace("vma", name)
                packages = {"/nodes/one/apt/versions": [
                    {"Package": "qemu-server", "OldVersion": version}]} if version else {}
                self.MINE = [*OlderBackups.MINE, "VM.Console"]
                found = self.examine({self.LISTED: [item]}, {
                    item["volid"]: error or "agent: 1\nostype: l26\n"}, **packages)[0]["ways"]
                self.assertEqual(len(found), int(only is not False), (name, version))
                if error and only:
                    # With another file that it cannot read, nobody knows which of them helps.
                    new = backup(100, 2)
                    more = self.examine({self.LISTED: [item, new]}, {
                        item["volid"]: error, new["volid"]: error})[0]["ways"]
                    self.assertNotIn("older than", more[0]["only"])
                if error and only:  # a file that could be read has no such problem
                    self.assertIn(only, found[0]["only"])
                elif found:
                    self.assertNotIn("older than 9.2.25", found[0].get("only", ""))

    def test_the_newest_cannot_be_read(self):
        new, old = backup(100, 3), backup(100, 1)
        items = {self.LISTED: [old, new]}
        for error in (quenvelt.Refused(403, "no"), quenvelt.Refused(500, "broken")):
            found = self.examine(items, {new["volid"]: error, old["volid"]: "agent: 1\n"})[0]
            self.assertIn(old["volid"], found["ways"][0]["how"])
            self.assertNotIn("could not be read", found["ways"][0]["only"])
            self.assertEqual(found["unknown"], [quenvelt.BACKUP_UNREAD])
            # Only the settings of now are left to go by.
            for config, count in (({"agent": 1}, 1), ({}, 0)):
                found = self.examine(items, dict.fromkeys((new["volid"], old["volid"]), error),
                                     config)[0]
                self.assertEqual(len(found["ways"]), count)
                self.assertEqual(found["unknown"], [quenvelt.BACKUP_UNREAD])
                if count:
                    self.assertIn(quenvelt.SAME, found["ways"][0]["only"])

    def test_how_many_it_reads(self):
        items = {self.LISTED: [backup(100, day) for day in range(1, 21)]}
        texts = {item["volid"]: "ostype: win11\nagent: 0\n" for item in items[self.LISTED]}
        found = self.examine(items, texts)[0]
        self.assertEqual((len(self.read), found["ways"]), (6, []))
        self.assertEqual(found["unknown"], ["14 older backups of it in storage bk were not read"])
        # Every way into a virtual machine has a condition. So one is enough, but not two.
        for text, mine, read in (("agent: 1\n", self.MINE, 1),
                                 (self.SERIAL, [*self.MINE[:2], "VM.Console"], 6)):
            texts[backup(100, 20)["volid"]] = text
            with mock.patch.object(self, "MINE", mine):
                found = self.examine(items, texts)[0]
            self.assertEqual((len(self.read), len(found["ways"]), len(found["unknown"])),
                             (read, 1, int(read > 1)))
        # If the storage is too slow, it does not wait for it again.
        found = self.examine(items, dict.fromkeys(texts, quenvelt.Refused(596, "slow")))[0]
        self.assertEqual(len(self.read), 1)
        self.assertIn(quenvelt.BACKUP_UNREAD, found["unknown"])

    def test_the_same_name_on_two_nodes(self):
        """A storage of a node has files of its own, which may have the name of another one."""
        item = backup(100, 1)
        nodes = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
                 "/nodes/two/storage": [BACKUPS, DISKS],
                 "/nodes/two/storage/bk/content?backup": [item]}
        for good, bad in (("one", "two"), ("two", "one")):
            texts = {(good, item["volid"]): "agent: 1\n", (bad, item["volid"]): "agent: 0\n"}
            found = self.examine({self.LISTED: [item]}, texts, **nodes)[0]
            self.assertIn((good, item["volid"]), self.read)
            self.assertEqual(len(found["ways"]), 1)
        # One of them is too slow, which says nothing about the other one.
        for slow, good in (("one", "two"), ("two", "one")):
            for error in (quenvelt.NoAnswer("timed out"), quenvelt.Refused(596, "slow")):
                for name in (item["volid"], backup(100, 2)["volid"]):
                    other = {**item, "volid": name}
                    nodes[f"/nodes/{good}/storage/bk/content?backup"] = [other]
                    nodes[f"/nodes/{slow}/storage/bk/content?backup"] = [item]
                    texts = {(slow, item["volid"]): error, (good, name): self.SERIAL}
                    with mock.patch.object(self, "MINE", [*self.MINE, "VM.Console"]):
                        found = self.examine({}, texts, **nodes)[0]
                    self.assertEqual(len(found["ways"]), 1)
                    self.assertEqual(found["unknown"], [quenvelt.BACKUP_UNREAD])
                    self.assertEqual(len(self.read), 2)
        nodes["/nodes/two/storage/bk/content?backup"] = [item]
        del nodes[self.LISTED]
        # A shared storage lists the same file on both, so one of them is enough.
        shared = {**BACKUPS, "shared": 1}
        nodes["/nodes/two/storage"] = [shared, DISKS]
        self.examine({self.LISTED: [item]}, {item["volid"]: ""}, stores=[shared], **nodes)
        self.assertEqual(len(self.read), 1)

    def test_another_node_can_read_it(self):
        """If the first node cannot read a backup in a shared storage, it asks one more."""
        item, names = backup(100, 1), ("one", "two", "zero")
        for shared in (1, 0):
            stores = [{**BACKUPS, "shared": shared}]
            nodes = {"/nodes": [{"node": name} for name in names]}
            for name in names:
                nodes[f"/nodes/{name}/network"] = []
                nodes[f"/nodes/{name}/storage"] = [*stores, DISKS]
                nodes[f"/nodes/{name}/storage/bk/content?backup"] = [item] if name == "one" else []
            for error, asked in ((quenvelt.Refused(500, "broken"), 2), (quenvelt.NoAnswer("x"), 2),
                                 (quenvelt.Refused(595, "no route"), 2),
                                 (quenvelt.Refused(403, "no"), 1)):
                texts = {(name, item["volid"]): "agent: 1\n" for name in names}
                texts["one", item["volid"]] = error
                found = self.examine({}, texts, {}, stores=stores, **nodes)[0]
                good = bool(shared) and asked == 2
                self.assertEqual(len(self.read), asked if shared else 1, (shared, error))
                self.assertEqual(len(found["ways"]), int(good), (shared, error))
                self.assertEqual(found["unknown"] == [], good, (shared, error))
                texts["two", item["volid"]] = error
                found = self.examine({}, texts, {}, stores=stores, **nodes)[0]
                self.assertEqual((len(self.read), found["ways"]), (asked if shared else 1, []))

    def test_a_better_one(self):
        """The newest one opens only under two conditions, and an older one under one."""
        new, old = backup(100, 3), backup(100, 1)
        mine = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", "VM.Config.Cloudinit"]
        texts = {new["volid"]: self.SERIAL,
                 old["volid"]: "ide2: disks:vm-100-cloudinit,media=cdrom\n"}
        with mock.patch.object(self, "MINE", mine):
            found = self.examine({self.LISTED: [old, new]}, texts)[0]["ways"]
        self.assertIn(old["volid"], found[0]["how"])
        self.assertEqual(found[0]["only"], CLOUD)

    def test_only_what_it_reads_counts(self):
        """For many guests the newest one is enough, so there is a lot left for the others."""
        drive = "ide2: disks:vm-100-cloudinit,media=cdrom\n"
        mine = ["VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit"]
        numbers = range(1, 9)
        listed = [backup(n, day) for n in numbers for day in (1, 2, 3)]
        with mock.patch.object(self, "MINE", mine), mock.patch.object(quenvelt, "OLDER_IN_ALL", 3):
            for easy, want in ((7, 0), (6, 1), (0, 14)):
                texts = {item["volid"]: drive if item["vmid"] <= easy else "" for item in listed}
                found = self.examine({self.LISTED: listed}, texts)
                self.assertEqual(sum(item[1] != backup(n, 3)["volid"] for n in numbers
                                     for item in self.read if f"-{n}-" in item[1]),
                                 min(3, 2 * (8 - easy)))
                missing = sum(int(text.split()[0].replace("an", "1"))
                              for entry in found for text in entry["unknown"])
                self.assertEqual(missing, max(0, 2 * (8 - easy) - 3), want)

    def test_backups_that_cannot_be_read_count_too(self):
        """These guests are gone, so it looks for the newest backup that it can read."""
        listed = [backup(n, day) for n in (201, 202, 203) for day in (1, 2, 3)]
        newest = {backup(n, 3)["volid"] for n in (201, 202, 203)}
        broken = quenvelt.Refused(500, "it is broken")
        for limit, older in ((0, 0), (1, 1), (4, 4), (99, 6)):
            with mock.patch.object(quenvelt, "OLDER_IN_ALL", limit):
                found = self.examine({self.LISTED: listed}, dict.fromkeys(
                    (item["volid"] for item in listed), broken))
            names = [name for _, name in self.read]
            self.assertLessEqual(newest, set(names))
            self.assertEqual(len(set(names) - newest), older)
            self.assertEqual(len(names), len(set(names)))
            told = str([entry["unknown"] for entry in found])
            self.assertEqual("not read" in told, limit < 6, told)
        # It also says so if it stops because one guest has too many of them.
        for count, want in ((6, []), (7, ["an older backup of it in storage bk was not read"]),
                            (8, ["2 older backups of it in storage bk were not read"])):
            listed = [backup(201, day) for day in range(1, count + 1)]
            found = self.examine({self.LISTED: listed}, dict.fromkeys(
                (item["volid"] for item in listed), broken))
            self.assertEqual([text for entry in found if entry["id"] == 201
                              for text in entry["unknown"] if "older" in text], want)

    def test_a_number_that_had_another_kind_of_guest(self):
        former = {**backup(100, 1), "subtype": "lxc", "volid": "bk:backup/vzdump-lxc-100-x.tar"}
        items = {self.LISTED: [former, backup(100, 2)]}
        texts = {former["volid"]: "cmode: shell\nunprivileged: 1\n", backup(100, 2)["volid"]: ""}
        mine = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        with mock.patch.object(self, "MINE", mine):
            now, before = self.examine(items, texts, {"ostype": "win11"})
        self.assertEqual((now["type"], now["visible"], before["type"], before["visible"]),
                         ("qemu", True, "lxc", False))
        self.assertEqual((now["id"], before["id"], before["status"]), (100, 100, "deleted"))
        self.assertIn("restore its backup as a new guest", before["ways"][0]["how"])
        self.assertNotIn("over", before["ways"][0]["how"])
        # If it does not see the guest, the newest backup tells what this is now.
        rights = {"/storage/bk": WHOLE_STORAGE, "/vms/100": []}
        refused = quenvelt.Refused(400, "x", "VM 100 already exists")
        fake = Fake(rights, answers={"/nodes/one/storage": [BACKUPS], **items,
                                     "/cluster/nextid": refused, SAVED: ""})
        found = quenvelt.examine(fake, "bob@pve")["guests"]
        self.assertEqual([(g["type"], g["status"]) for g in found],
                         [("qemu", None), ("lxc", "deleted")])


class Mapped(unittest.TestCase):
    """A copy starts only on a node that has the devices of the guest."""

    KINDS = {"pci": ("hostpci0", "mapping=x"), "usb": ("usb0", "mapping=x"),
             "dir": ("virtiofs0", "x")}

    def ways(self, kind, one, two, **guest_has):
        """one and two are the answers of the nodes about the device x."""
        name, value = self.KINDS[kind]
        mine = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        rights = {"/vms": mine, "/vms/100": ["VM.Audit", "VM.Clone", "VM.Backup"],
                  f"/mapping/{kind}/x": ["Mapping.Use"], "/storage/disks": SPACE,
                  "/storage/bk": SPACE}
        shared = [{**store, "shared": 1} for store in (DISKS, BACKUPS)]
        fake = Fake(rights, {"/vms": mine}, answers={
            "/nodes": [{"node": "one"}, {"node": "two"}],
            "/nodes/two/network": [],
            **{f"/nodes/{node}/storage": shared for node in ("one", "two")},
            "/nodes/one/storage/bk/content?backup": [],
            "/cluster/resources": [guest(100, **guest_has)],
            "/nodes/one/qemu/100/config": {"agent": 1, name: value},
        })
        get = fake.get

        def look(url, **params):
            if url.startswith("/cluster/mapping/"):
                fake.asked.append((url, params))
                self.assertEqual(url, f"/cluster/mapping/{kind}")
                answer = {"one": one, "two": two}[params["check-node"]]
                if isinstance(answer, Exception):
                    raise answer
                return answer
            return get(url, **params)

        fake.get = look
        return quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]

    def entry(self, *nodes, **more):
        return [{"id": "y", "map": []}, {"id": "x", "map": [f"node={n},path=1" for n in nodes],
                                         **more}]

    def test_which_node(self):
        for kind in self.KINDS:
            both, one, two = (self.entry(*n) for n in (("one", "two"), ("one",), ("two",)))
            for answers, count in (((both, both), 1), ((one, one), 1), ((two, two), 1),
                                   ((self.entry(), self.entry()), 0)):
                found = self.ways(kind, *answers)
                self.assertEqual(len(found), count, (kind, answers))
                if count:
                    self.assertNotIn("has the device", found[0].get("only", ""))
            # The guest is on this node and may use the device alone, but not on the other one.
            busy = [self.ways(kind, a, a, status="running")[0]["only"] for a in (one, both)]
            self.assertEqual(["is free" in only for only in busy], [kind == "pci", False])

    def test_a_device_that_another_guest_uses(self):
        """Only one guest at a time can have it. Here, a stopped one that starts needs it."""
        mine = ["VM.Audit", "VM.PowerMgmt", "VM.Console", "VM.Config.Cloudinit"]
        wait = "if the device {} is free"
        for own, others, status, want in (
            ("mapping=x", "mapping=x", "running", "x"), ("mapping=x", "mapping=x", "unknown", "x"),
            ("mapping=x", "mapping=x", "stopped", None),
            ("mapping=x", "mapping=y", "running", None),
            ("mapping=x,mdev=a", "mapping=x,mdev=a", "running", None),
            ("mapping=x", "mapping=x,mdev=a", "running", None),
            ("0000:01:00.0", "host=01:00.0,pcie=1", "running", "0000:01:00.0"),
            ("01:00", "0000:01:00.1", "running", "01:00"),
            ("01:00.1", "01:00", "running", "01:00.1"),
            ("01:00.0", "01:00.1", "running", None), ("01:00.0", "02:00.0", "running", None),
            ("03:00;01:00", "01:00", "running", "01:00"),
        ):
            for node, count in (("one", 1), ("two", 0)):
                config = {"ostype": "l26", "scsi0": "disks:vm-100-disk-0",
                          "ide2": "disks:vm-100-cloudinit,media=cdrom"}
                fake = Fake({"/vms/100": mine, "/vms/101": ["VM.Audit"]}, answers={
                    "/nodes": [{"node": "one"}, {"node": "two"}],
                    "/cluster/resources": [
                        guest(100, status="stopped"), guest(101, status=status, node=node)],
                    "/nodes/one/qemu/100/config": {**config, "hostpci0": own},
                    f"/nodes/{node}/qemu/101/config": {"hostpci3": others},
                    f"/nodes/{node}/qemu/101/status/current": {"status": status}})
                found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
                self.assertTrue(found)
                told = [wait.format(want) in step.get("only", "") for step in found]
                self.assertEqual(set(told), {bool(want and count)}, (own, others, status, node))
                if not (want and count):
                    self.assertEqual(found[0]["only"], CLOUD)

    def test_a_part_of_a_device_that_is_one_of_its_own(self):
        """With the newer driver of NVIDIA, two guests cannot have the same one."""
        old, new = [{"id": "0000:01:00.0", "mdev": 1}], [
            {"id": "0000:01:00.0", "mdev": 1, "nvidia": 1}, {"id": "0000:02:00.0", "mdev": 1}]
        x = "mapping=x,mdev=nvidia-222"
        first, second = "node=one,path=0000:01:00.0", "node=one,path=0000:02:00.0"
        free, no = "if the device x is free", quenvelt.Refused(403, "no")
        for own, other, places, cards, want in (
            (x, x, [first], new, free), (x, x, [first], old, None), (x, x, [second], new, None),
            (x, x, [first], no, free + " or its driver shares it"),
            (x, x, [first, second], new, None),  # it can have only one of them
            (x, "01:00.0,mdev=nvidia-5", [first], new, free),
            (x, "01:00.0,mdev=nvidia-5", [second], new, None),
            ("mapping=x", x, [first], new, free), ("mapping=x", x, [first], old, None),
            (x.replace("nvidia-222", "i915-GVTg"), x, [first], new, None),
            (x, "02:00.0", [first], new, None), (x, None, [first], new, None),
        ):
            see, pci = ["VM.Audit"], "/nodes/one/hardware/pci"
            fake = Fake({"/vms/100": [*see, "VM.PowerMgmt", "VM.Config.Cloudinit"],
                         "/vms/101": see}, answers={
                "/cluster/resources": [guest(100, status="stopped"), guest(101)],
                "/cluster/mapping/pci": [{"id": "x", "map": places}], pci: cards,
                "/nodes/one/qemu/100/config": {
                    "hostpci0": own, "ide2": "disks:vm-100-cloudinit,media=cdrom"},
                "/nodes/one/qemu/101/config": {"hostpci0": other} if other else {}})
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            self.assertEqual([step["only"] for step in found], [quenvelt.also(CLOUD, want)],
                             (own, other, places))
            asked = [url for url, _ in fake.asked if url == pci]
            self.assertLessEqual(len(asked), int(bool(other)), (own, other))

    def test_two_names_for_a_device(self):
        """A mapped device and another one are the same if they are at the same address."""
        x, two = "node=one,path=0000:01:00.0", "node=one,path=0000:02:00.0"
        for own, others, maps, want in (
            ("mapping=x", "mapping=y", {"x": [x], "y": [x]}, True),
            ("mapping=x", "mapping=y", {"x": [x], "y": [two]}, False),
            ("mapping=x", "01:00.0", {"x": [x]}, True), ("01:00", "mapping=y", {"y": [x]}, True),
            ("mapping=x", "02:00.0", {"x": [x.replace(".0", ".0;0000:02:00.0")]}, True),
            ("mapping=x", "mapping=y", {"x": [x, two], "y": [x]}, False),  # it can take the other
            ("mapping=x", "01:00.0;02:00.0", {"x": [x, two]}, True),
            ("mapping=x", "mapping=y", {"x": [x], "y": [x, two]}, True),  # it may have that one
            ("mapping=x", "mapping=y", {"x": [x]}, False), ("mapping=x", "01:00.0", None, False),
            ("mapping=x", "01:00.0", {"x": [x.replace("one", "two")]}, False),
        ):
            answer = quenvelt.Refused(403, "no") if maps is None else [
                {"id": name, "map": entries} for name, entries in maps.items()]
            fake = Fake({"/vms/100": ["VM.Audit", "VM.PowerMgmt", "VM.Config.Cloudinit"],
                         "/vms/101": ["VM.Audit"]}, answers={
                "/cluster/resources": [guest(100, status="stopped"), guest(101)],
                "/cluster/mapping/pci": answer,
                "/nodes/one/qemu/100/config": {
                    "hostpci0": own, "ide2": "disks:vm-100-cloudinit,media=cdrom"},
                "/nodes/one/qemu/101/config": {"hostpci0": others}})
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            told = ["is free" in step.get("only", "") for step in found]
            self.assertEqual(told, [want], (own, others, maps))

    def test_which_places_are_taken(self):
        """Each of the others has one place of its own, and it can be any that is still free."""
        a, b, c = ["01:00.0"], ["02:00.0"], ["03:00.0"]
        for places, others, want in (
            ([a], [], False), ([a], [[a]], True), ([a], [[b]], False), ([a, b], [[a, b]], False),
            ([a], [[a, b]], True), ([a, b], [[a, b], [a, b]], True), ([a, b], [[a], [a]], False),
            ([a, b], [[a, c], [b, c]], True), ([a, b, c], [[a, b, c]] * 2, False),
            ([a, b, c], [[a, b, c]] * 3, True), ([a, b], [[a + b]], True),
            ([a + b], [[b, c]], True),
            ([a, b], [[a + c], [b + c]], False),  # both need the third one
            ([["01:00"]], [[a, c]], True), ([a, ["01:00.1"]], [[["01:00"]]], True),
            ([a, b], [[c], [a, b, c], [a, c]], True), ([a, b], [[a, a + b]], True),
            ([a, b, c], [[a, b + c], [b, c]], False),  # nobody has two places at a time
        ):
            for some in (others, others[::-1]):
                self.assertEqual(quenvelt.all_taken(places, some), want, (places, some))
        # The first and the last one can never be taken both. With too many places to try them all,
        # it takes them as taken.
        for count, want in ((3, False), (9, True)):
            places = [[f"{n:02}:00.0"] for n in range(count)]
            other = [["00:00"], *places[1:-1], [*places[-1], "00:00.1"]]
            self.assertEqual(quenvelt.all_taken(places, [other] * count), want)
            self.assertFalse(quenvelt.all_taken(places, [places] * (count - 1)))  # one is left

    def test_two_devices_of_one_machine(self):
        """The second one cannot be in the place of the first."""
        x, y = "node=one,path=0000:01:00.0", "node=one,path=0000:02:00.0"
        for others, want in (([], None), (["mapping=x"], "if the device x is free"),
                             (["02:00.0"], "if the device x is free")):
            guests = [guest(100, status="stopped"), *(guest(101 + n) for n in range(len(others)))]
            mine = {"/vms": ["VM.Audit", "VM.PowerMgmt", "VM.Config.Cloudinit"]}
            fake = Fake(mine, mine, answers={
                "/cluster/resources": guests,
                "/cluster/mapping/pci": [{"id": "x", "map": [x, y]}],
                "/nodes/one/qemu/100/config": {"hostpci0": "mapping=x", "hostpci1": "mapping=x",
                                               "ide2": "disks:vm-100-cloudinit,media=cdrom"},
                **{f"/nodes/one/qemu/{101 + n}/config": {"hostpci0": other}
                   for n, other in enumerate(others)}})
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            self.assertEqual([step["only"] for step in found], [quenvelt.also(CLOUD, want)], others)
        # Without a place for each of them, it does not start, even if nobody else uses one.
        for first, second, places, name in (
            ("mapping=x", "mapping=x", [x], "x"), ("mapping=x", "mapping=x", [x, y], None),
            ("mapping=x", "01:00.0", [x], "01:00.0"), ("mapping=x", "02:00.0", [x], None),
            ("01:00", "0000:01:00.1", [], "0000:01:00.1"), ("01:00.0", "02:00.0", [], None),
        ):
            for status in ("stopped", "running"):  # it would not run now with both
                fake = Fake(mine, mine, answers={
                    "/cluster/resources": [guest(100, status=status)],
                    "/cluster/mapping/pci": [{"id": "x", "map": places}],
                    "/nodes/one/qemu/100/config": {
                        "hostpci0": first, "hostpci1": second,
                        "ide2": "disks:vm-100-cloudinit,media=cdrom"}})
                found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
                want = f"if the device {name} is free" if name and status == "stopped" else None
                self.assertEqual([step["only"] for step in found], [quenvelt.also(CLOUD, want)],
                                 (first, second, places, status))

    def test_a_device_that_waits_for_a_restart(self):
        """A restart needs what the settings ask for then. What it has now, nobody else has."""
        drive, x, y = {"ide2": "disks:vm-100-cloudinit,media=cdrom"}, "mapping=x", "mapping=y"
        power, free = ["VM.PowerMgmt"], "if the device x is free"
        for status, now, later, mine, want in (
            ("running", None, x, power, free), ("running", y, x, power, free),
            ("running", x, x, power, None), ("running", x, f"{x},pcie=1", power, None),
            ("running", None, None, power, None), ("unknown", None, x, power, free),
            ("stopped", None, x, power, free), ("stopped", x, None, power, None),
            ("running", None, x, [], "after its next restart"),  # that one needs it anyway
        ):
            waits = [{"key": "hostpci0", **{name: value for name, value in (
                ("value", now), ("pending", later if later != now else None)) if value},
                      **({"delete": 1} if now and not later else {})}] if now or later else []
            fake = Fake({"/vms/100": ["VM.Audit", "VM.Config.Cloudinit", *mine],
                         "/vms/101": ["VM.Audit"]}, answers={
                "/cluster/resources": [guest(100, status=status), guest(101)],
                "/nodes/one/qemu/100/status/current": {"status": status},
                "/nodes/one/qemu/100/config": {**drive, **({"hostpci0": now} if now else {})},
                "/nodes/one/qemu/100/pending": [
                    *({"key": name, "value": value} for name, value in drive.items()), *waits],
                "/nodes/one/qemu/101/config": {"hostpci0": x}})
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            self.assertEqual({*found[0]["only"].split(" and ")}, {CLOUD, *filter(None, [want])},
                             (status, now, later))
            self.assertEqual(len(found), 1)

    def test_a_device_for_every_way_that_starts_the_guest(self):
        """A snapshot, a template, the monitor and a folder of the node need it as well."""
        x, drive = "mapping=x", {"ide2": "disks:vm-100-cloudinit,media=cdrom"}
        disk, folders = {"scsi0": "disks:vm-100-disk-0"}, "/cluster/mapping/dir"
        see, power, set_up = "VM.Audit", "VM.PowerMgmt", "VM.Config.Cloudinit"
        back, turn = [see, power, set_up, "VM.Snapshot"], [see, power, set_up, "VM.Config.Options"]
        monitor, root = [see, power, "VM.Monitor"], {"/": ["Sys.Modify"]}
        share, adds = [see, power, "VM.Config.Disk", "VM.Config.HWType", AGENT_RIGHT], {
            "/mapping/dir": ["Mapping.Modify", "Mapping.Use"]}
        for mine, more, now, then, state, version, text in (
            (back, {}, {}, {**drive, "hostpci0": x}, {}, "9.3.1", "go back to its snapshot old"),
            (turn, {}, {**drive, **disk, "hostpci0": x, "template": 1}, None, {"template": 1},
             "9.3.1", "turn it back into a normal guest"),
            (monitor, root, {"hostpci0": x}, None, {}, "8.4.1", "with the monitor of guest 100"),
            (share, adds, {"agent": 1, **disk, "hostpci0": x}, None, {}, "9.3.1", "share a folder"),
        ):
            for status, other, want in (
                ("stopped", "running", True), ("stopped", "stopped", False),
                ("running", "running", then is not None),
            ):
                if status == "running" and state:
                    continue  # a template never runs
                base = "/nodes/one/qemu/100"
                names = [{"name": "old"}, {"name": "current"}] if then else [{"name": "current"}]
                fake = Fake({"/vms/100": mine, "/vms/101": [see], **more}, more, answers={
                    "/version": {"version": version}, folders: [],
                    "/cluster/resources": [
                        guest(100, status=status, **state), guest(101, status=other)],
                    f"{base}/status/current": {"status": status}, f"{base}/config": now,
                    f"{base}/snapshot": names, f"{base}/snapshot/old/config": then or {},
                    "/nodes/one/qemu/101/config": {"hostpci0": x},
                    "/nodes/one/qemu/101/status/current": {"status": other},
                    "/nodes/one/storage": [{**DISKS, "type": "zfspool"}]})
                report = quenvelt.examine(fake, "bob@pve")
                steps = report["guests"][0]["ways"] + report["full_control"]
                found = [step for step in steps if text in step["how"]]
                self.assertTrue(found, (text, status, other))
                told = {"if the device x is free" in step.get("only", "") for step in found}
                self.assertEqual(told, {want}, (text, status, other))

    def test_settings_that_could_not_be_read_before_a_start(self):
        """Full control with the monitor of a guest that is off is not certain then."""
        no, empty, off = quenvelt.Refused(500, "no"), quenvelt.NoAnswer("empty"), "stopped"
        waits, power = quenvelt.NOTHING_WAITS.format("guest 100"), ["VM.PowerMgmt"]
        later, start = "once somebody starts it", {"agent": 0}
        for status, config, pending, mine, want in (
            (off, start, [], power, None), (off, start, no, power, waits),
            (off, start, empty, power, waits), (off, no, [], power, quenvelt.UNREAD),
            (off, empty, no, power, quenvelt.UNREAD), ("unknown", start, no, power, waits),
            ("unknown", no, no, power, quenvelt.UNREAD), ("running", no, no, power, None),
            ("running", start, no, power, None), (off, start, no, [], later),
            (off, no, no, [], later),
        ):
            base = "/nodes/one/qemu/100"
            fake = Fake({"/": ["Sys.Modify"], "/vms/100": ["VM.Audit", "VM.Monitor", *mine]},
                        answers={"/version": {"version": "8.4.21"}, f"{base}/config": config,
                                 "/cluster/resources": [guest(100, status=status)],
                                 f"{base}/status/current": no, f"{base}/pending": pending})
            report = quenvelt.examine(fake, "bob@pve")
            found = [step.get("only") for step in report["full_control"]]
            self.assertEqual(found, [want], (status, config, pending, mine))
            sure = "Full control of Proxmox: YES" in quenvelt.show(report)
            self.assertEqual(sure, want is None, (status, config, pending, mine))

    def test_unread_settings_of_a_container(self):
        """What it sets itself is known, but not if the rest lets the container start."""
        no, options = quenvelt.Refused(500, "no"), ["VM.Audit", "VM.Config.Options"]
        for more, status, later in (
            (["VM.PowerMgmt"], "running", None), (["VM.PowerMgmt"], "stopped", None),
            (["VM.Console", "VM.PowerMgmt"], "running", None), ([], "running", quenvelt.LATER),
        ):
            for config, want in (({}, None), (no, quenvelt.UNREAD)):
                fake = Fake({"/vms/200": [*options, *more]}, answers={
                    "/cluster/resources": [guest(200, "lxc", status=status)],
                    "/nodes/one/lxc/200/config": config})
                found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
                only = quenvelt.also(later, want) or None
                self.assertEqual([step.get("only") for step in found], [only], (more, status))

    def test_another_guest_with_settings_that_cannot_be_read(self):
        """It runs, so it may have the device. But one that the node divides is not used up."""
        mine = {"/vms/100": ["VM.Audit", "VM.PowerMgmt", "VM.Console"], "/vms/101": ["VM.Audit"],
                "/vms/102": ["VM.Audit"]}
        no, free = quenvelt.Refused(500, "no"), "if the device x is free"
        for kind, status, want in (
            ("qemu", "running", 1), ("qemu", "stopped", 0), ("lxc", "running", 0),
        ):
            fake = Fake(mine, answers={
                "/cluster/resources": [guest(100, status="stopped"), *(
                    guest(number, kind, status=status) for number in (101, 102))],
                "/nodes/one/qemu/100/config": {"hostpci0": "mapping=x"},
                **{f"/nodes/one/{kind}/{number}/config": no for number in (101, 102)},
                "/cluster/mapping/pci": [{"id": "x", "map": ["node=one,path=0000:01:00.0"]}]})
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            self.assertTrue(found)
            for step in found:
                self.assertEqual(step.get("only", "").count(free), want, (kind, status))

    def test_a_backup_starts_a_machine_that_is_off(self):
        """The node does so for a while, and that takes its devices, even for a copy elsewhere."""
        mine = {"/vms": ["VM.Audit", "VM.Backup", "VM.Allocate", "VM.PowerMgmt",
                         "VM.Config.Options", "VM.Config.HWType", AGENT_RIGHT],
                "/mapping/pci": ["Mapping.Use"]}
        x, y, both = {"hostpci0": "mapping=x"}, {"hostpci0": "mapping=y"}, [
            {"node": name, "status": "online"} for name in ("one", "two")]
        free, no = "if the device x is free", quenvelt.Refused(500, "no")
        for how, status, now, pending, other, template, want in (
            ("back it up", "stopped", x, [], x, 0, free),
            ("back it up", "stopped", x, [], y, 0, None),
            ("back it up", "running", x, [], x, 0, None),
            ("back it up", "unknown", x, [], x, 0, free),
            # It takes what waits for the next start, and the backup has what is there now.
            ("back it up", "stopped", y, [{"key": "hostpci0", "pending": "mapping=x"}], x, 0, free),
            ("back it up", "stopped", y, no, x, 0, quenvelt.NOTHING_WAITS.format("it")),
            ("back it up", "stopped", x, [], x, 1, None),  # the node leaves out all but the disks
            ("back it up with a scheduled job", "stopped", x, [], x, 0, free),
        ):
            stores = {"/storage/bk": SPACE, "/storage/disks": SPACE}
            rights = dict(mine)
            if "job" in how:
                rights["/vms"] = [name for name in mine["/vms"] if name != "VM.Backup"]
                stores.update({"/": ["Sys.Modify"], "/storage/bk": WHOLE_STORAGE})
            config = {"agent": 1, "scsi0": "disks:vm-100-disk-0", **now, "template": template}
            fake = Fake({**rights, **stores}, rights, answers={
                "/nodes": both, "/cluster/nextid": "102", "/cluster/resources": [
                    guest(100, status=status, template=template), guest(101)],
                "/nodes/one/qemu/100/status/current": no,
                "/nodes/one/qemu/100/config": config, "/nodes/one/qemu/100/pending": pending,
                "/nodes/one/qemu/101/config": other,
                "/cluster/mapping/pci": [{"id": name, "map": [f"node=two,path={path}"] + (
                    [f"node=one,path={path}"])} for name, path in (("x", "01:00"), ("y", "02:00"))],
                **{f"/nodes/{name}/storage": [DISKS, {**BACKUPS, "shared": 1}]
                   for name in ("one", "two")}})
            found = [step for step in quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
                     if step["how"].startswith(f"{how}, ")]
            self.assertTrue(found, (how, status, now, other))
            for step in found:
                only = step.get("only", "")
                told = [one for one in (free, quenvelt.NOTHING_WAITS.format("it")) if one in only]
                self.assertEqual(told, [want] if want else [], (how, status, now, other, step))
                self.assertLessEqual(only.count(free), 1)

    def test_a_copy_over_another_guest(self):
        """This one stops, but not the guest of the backup, which may use the device alone."""
        config = {"ostype": "l26", "scsi0": "disks:vm-100-disk-0", "hostpci0": "mapping=x",
                  "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        over = ["VM.Audit", "VM.Backup", "VM.Console", "VM.PowerMgmt", "VM.Config.Cloudinit"]
        for status, uses, there, want in (
            ("running", None, "stopped", True), ("unknown", None, "stopped", True),
            ("stopped", None, "stopped", False), ("stopped", "mapping=x", "running", False),
            ("running", None, "running", True),
        ):
            fake = Fake({"/vms/100": ["VM.Audit"], "/vms/101": over, "/storage/disks": SPACE,
                         "/storage/bk": WHOLE_STORAGE, "/mapping/pci/x": ["Mapping.Use"]}, answers={
                "/cluster/resources": [guest(100, status=status), guest(101, status=there)],
                "/nodes/one/storage": [DISKS, BACKUPS],
                "/nodes/one/storage/bk/content?backup": [backup(100, 1)],
                "/nodes/one/vzdump/extractconfig": "".join(
                    f"{name}: {value}\n" for name, value in config.items()),
                "/cluster/mapping/pci": [{"id": "x", "map": ["node=one,path=0000:01:00.0"]}],
                "/nodes/one/qemu/100/status/current": {"status": status},
                "/nodes/one/qemu/100/config": config,
                "/nodes/one/qemu/101/config": {"hostpci0": uses} if uses else {}})
            found = [step for step in quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
                     if "over guest 101" in step["how"]]
            self.assertEqual(len(found), 1, (status, uses, there))
            told = "if the device x is free" in found[0].get("only", "")
            self.assertEqual(told, want, (status, uses, there))

    def test_a_device_that_is_not_right(self):
        for kind in self.KINDS:
            word = "errors" if kind == "usb" else "checks"
            for severity, count in (("error", 0), ("warning", 1)):
                broken = self.entry("one", **{word: [{"severity": severity, "message": "x"}]})
                self.assertEqual(len(self.ways(kind, broken, self.entry())), count)

    def test_a_server_that_does_not_say(self):
        for kind in self.KINDS:
            self.assertEqual(self.ways(kind, [], []), [])  # somebody deleted it
            for answer in (quenvelt.Refused(403, "no"), quenvelt.Refused(501, "no")):
                found = self.ways(kind, answer, answer)
                self.assertIn("has the device x", found[0]["only"])
                found = self.ways(kind, answer, self.entry("two"))  # better the sure one
                self.assertNotIn("has the device", found[0].get("only", ""))


class Disks(unittest.TestCase):
    """The disks of a guest in another one."""

    NOTE = (
        "if you control the system of one of these guests: {}, you can open the disks of others "
        "in it: {}. The account can attach them there with VM.Config.Disk and {} on /storage/disks"
    )
    LISTED = "/nodes/one/storage/disks/content"

    def examine(self, rights, status="running", new=(), more=(), config=None, version="9.3.1",
                kinds=("qemu", "qemu"), store=DISKS, **answers):
        """100 has the disk, and the account may have something on 101."""
        names = {"qemu": "scsi0", "lxc": "rootfs"}
        configs = [{names[kind]: f"disks:vm-{n}-disk-0,size=8G", "ostype": "l26"}
                   for n, kind in zip((100, 101), kinds)]
        configs[0].update(config or {})
        fake = Fake(rights, {"/vms": new}, answers={
            "/version": {"version": version},
            "/cluster/resources": [guest(100, kinds[0], status=status), guest(101, kinds[1])],
            f"/nodes/one/{kinds[0]}/100/config": configs[0],
            f"/nodes/one/{kinds[1]}/101/config": configs[1],
            "/nodes/one/storage": [{**DISKS, **store}, *more],
            **answers,
        })
        return quenvelt.examine(fake, "bob@pve")

    def ways(self, *mine, on=(ADMIN,), storage=WHOLE_STORAGE, **more):
        rights = {"/vms/100": ["VM.Audit", *mine], "/vms/101": ["VM.Audit", *on],
                  "/storage/disks": storage, **more.pop("rights", {})}
        return self.examine(rights, **more)["guests"][0]["ways"]

    def test_the_name_of_a_copy(self):
        """It says where the copy has to be so that the account may do this."""
        new = ["VM.Config.Disk", "VM.PowerMgmt", AGENT_RIGHT]
        rights = {"/storage/disks": [*SPACE, *WHOLE_STORAGE]}
        for path, where in (("/pool/7", "in the pool 7"), ("/vms/500", "with the number 500")):
            more = {path: ["VM.Allocate", *new, "Pool.Audit"]}
            found = self.in_new(
                "VM.PowerMgmt", kinds=("lxc", "qemu"), new=(),
                rights={**rights, **more, "/vms/101": ["VM.Audit", "VM.Clone"]}, **{
                    "/pools": [{"poolid": "7"}], "own": False, "/cluster/nextid?500": "500",
                    "/nodes/one/qemu/101/config": {"agent": 1, "scsi0": "disks:vm-101-disk-0",
                                                   "ostype": "l26"},
                    "/cluster/resources": [guest(100, "lxc", status="stopped"),
                                           guest(101, status="stopped")]})
            self.assertEqual(how(found), [
                f"attach its disk to a clone of guest 101 {where} and open it there"])

    def test_a_disk_that_starts_in_a_new_guest(self):
        """The new guest opens other disks without granting access to its original guest."""
        mine = ["VM.Audit", "VM.Config.Disk"]
        rights = {"/vms/100": mine, "/vms/101": mine, "/storage/disks": [AUDIT]}
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        found = self.examine(rights, new=new, kinds=("lxc", "qemu"), **{
            "/cluster/resources": [guest(100, "lxc"), guest(101, status="stopped")]})["guests"]
        self.assertEqual(len(found[0]["ways"]), 1)
        self.assertIn("to a new guest started from", found[0]["ways"][0]["how"])
        self.assertNotIn("to guest 101", found[0]["ways"][0]["how"])
        self.assertTrue(found[0]["ways"][0]["reads"])
        self.assertEqual(found[0]["unknown"], [])
        self.assertEqual(how(found[1]["ways"]), ["start its disk as a new guest and open that"])
        self.assertEqual(found[1]["unknown"], [])
        # The same goes for a copy of that disk.
        rights.update({"/vms/101": ["VM.Audit", "VM.Clone"], "/storage/disks": [AUDIT, *SPACE]})
        found = self.examine(rights, new=new, kinds=("lxc", "qemu"), **{
            "/cluster/resources": [guest(100, "lxc"), guest(101, status="stopped")],
            "/nodes/one/qemu/101/config": {
                "net0": "virtio=AA:BB,bridge=vmbr0", "scsi0": "disks:vm-101-disk-0"}})["guests"]
        self.assertEqual(len(found[0]["ways"]), 1)
        self.assertIn("to a new guest started from", found[0]["ways"][0]["how"])
        self.assertNotIn("to guest 101", found[0]["ways"][0]["how"])
        self.assertTrue(found[0]["ways"][0]["reads"])
        self.assertEqual(found[0]["unknown"], [])
        self.assertEqual(how(found[1]["ways"]),
                         ["start a copy of its disk as a new guest and open that"])

    def test_a_new_disk_guest_keeps_its_number_for_other_disks(self):
        """A fixed destination can attach its own volumes without storage audit rights."""
        privileges = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        rights = {"/vms/100": ["VM.Audit"], "/vms/101": ["VM.Audit", "VM.Clone"],
                  "/vms/300": privileges, "/vms/301": privileges,
                  "/storage/disks": SPACE}
        source = {"scsi0": "private:101/vm-101-disk-0.qcow2", "ostype": "l26",
                  "net0": "virtio=AA:BB,bridge=vmbr0"}
        for version, owner in itertools.product(("8.4.1", "9.3.1"), (301, 400)):
            with self.subTest(version=version, owner=owner):
                report = self.examine(rights, version=version, config={
                    "scsi0": f"private:{owner}/vm-{owner}-disk-0.qcow2", "ostype": "win11"}, **{
                    "/nodes/one/qemu/101/config": source,
                    "/cluster/nextid?300": "300", "/cluster/nextid?301": "301"})
                found = report["guests"][0]["ways"]
                if owner == 400:
                    self.assertFalse(found)
                    continue
                self.assertEqual(len(found), 1)
                self.assertIn("to the new guest 301 started from", found[0]["how"])
                self.assertTrue(found[0]["reads"])
                self.assertNotIn("Datastore.Audit", " ".join(found[0]["needs"]))
                self.assertFalse(report["full_control"])

    def test_the_settings_of_the_other_guest_cannot_be_read(self):
        """It can take the disks of others all the same."""
        broken = {"/nodes/one/qemu/101/config": quenvelt.Refused(500, "broken")}
        for answers, more in (({}, ""), (broken, ", restart that guest")):
            self.assertEqual(how(self.ways("VM.PowerMgmt", **answers)), [
                f"stop it, attach its disk to guest 101{more} and open it there"])
        note = self.NOTE.format("100, 101", "100", AUDIT)
        rights = {"/vms/100": ["VM.Audit", "VM.Config.Disk"],
                  "/vms/101": ["VM.Audit", "VM.Config.Disk"], "/storage/disks": [AUDIT]}
        self.assertIn(note, self.examine(rights, **broken)["notes"])

    def test_a_storage_that_is_not_for_virtual_machines(self):
        """None starts with a disk from there, but one that runs takes it."""
        wait = "if guest 101 runs then and sees a new disk without a restart"
        for content, want in (("images,rootdir", [None]), ("rootdir", [wait])):
            ways = self.ways("VM.PowerMgmt", kinds=("lxc", "qemu"), store={"content": content})
            self.assertEqual([step.get("only") for step in ways], want)
        # The disk of a container says nothing about that, if the storages could not be read.
        lost = {"/nodes/one/storage": quenvelt.Refused(500, "broken")}
        for kind, want in (("lxc", [wait]), ("qemu", [quenvelt.ENCRYPTED])):
            ways = self.ways("VM.PowerMgmt", kinds=(kind, "qemu"), **lost)
            self.assertEqual([step.get("only") for step in ways], want)
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        for content, count in (("images", 1), ("rootdir", 0)):
            ways = self.ways("VM.PowerMgmt", on=(), new=new, status="stopped",
                             store={"content": content})
            self.assertEqual(len(ways), count)
            # A container only takes a disk from a storage for containers.
            ways = self.ways("VM.PowerMgmt", kinds=("lxc", "lxc"), store={"content": content})
            self.assertEqual(len(ways), 1 - count)

    def test_a_guest_that_does_not_see_a_new_disk_at_once(self):
        """Without hotplug of disks, one that runs only gets it with its next start."""
        disk, power, card = "VM.Config.Disk", "VM.PowerMgmt", "VM.Config.HWType"
        wait, unread = "once somebody restarts guest 101", quenvelt.Refused(500, "broken")
        again, there = ", restart that guest", "/nodes/one/qemu/101/config"

        def ways(on, config, version="9.3.1", **more):
            found = self.ways(on=(disk, AGENT_RIGHT, "VM.Monitor", *on), version=version,
                              **{there: config, **more})
            return [(step["how"], step["needs"][-1], step["only"]) for step in found]

        for version in ("9.3.1", "8.4.1"):
            for hotplug, on, words, right, only in (
                (None, (), "", None, ""), ("1", (), "", None, ""), (1, (), "", None, ""),
                ("network,disk", (), "", None, ""), ("disk;cpu", (), "", None, ""),
                ("0", (), "", None, wait), (0, (), "", None, wait),
                ("network,usb", (), "", None, wait), ("0", (power,), again, power, ""),
                ("0", (card,), " with hotplug=disk", card, ""),
                # With both, nothing has to restart.
                ("0", (power, card), " with hotplug=disk", card, ""),
                ("network", (card,), " with hotplug=disk", card, ""),
                # The server only changes these two at the next start.
                ("cpu", (card,), "", None, wait), ("network,memory", (card,), "", None, wait),
            ):
                config = {"agent": 1, **({} if hotplug is None else {"hotplug": hotplug})}
                does, needs, limit = ways(on, config, version)[0]
                self.assertEqual(does, f"attach its disk read-only to guest 101{words} and open it "
                                       "there", (hotplug, on))
                asks = {*needs.partition(" on ")[0].split(", ")} - {disk, AGENT_RIGHT, "VM.Monitor"}
                self.assertEqual(asks, {right} - {None}, (hotplug, on))
                self.assertEqual(limit.endswith(wait), bool(only), (hotplug, on))
        # Nobody knows what one says that could not be read.
        sees = "if guest 101 sees a new disk while it runs"
        self.assertTrue(ways((), unread)[0][2].endswith(sees))
        # The way into it can restart it anyway, and one that is off gets the disk when it starts.
        switch = ways(("VM.Config.Options", power), {"agent": 0, "hotplug": "0"})[0][0]
        self.assertNotIn(again, switch)
        off = {"/cluster/resources": [guest(100), guest(101, status="stopped")]}
        self.assertNotIn("restart", str(ways((power,), {"agent": 1, "hotplug": "0"}, **off)))
        found = self.ways(on=(ADMIN,), **{there: {"hotplug": "0"}})
        self.assertEqual(how(found), [f"attach its disk read-only to guest 101{again} and open it "
                                      "there"])
        self.assertEqual(found[0]["needs"][-1], f"{ADMIN} on guest 101")
        # A copy of the disk is a new one as well.
        found = self.ways("VM.Clone", on=(disk, AGENT_RIGHT), storage=SPACE,
                          **{there: {"agent": 1, "hotplug": "0"}})
        self.assertTrue(found[0]["only"].endswith(wait), found)
        # Another guest that sees it at once is better, whatever its number is.
        more = {"/cluster/resources": [guest(100), guest(101), guest(102)],
                "/nodes/one/qemu/102/config": {"agent": 1}}
        found = self.ways(on=(disk, AGENT_RIGHT), **{there: {"agent": 1, "hotplug": "0"}, **more},
                          rights={"/vms/102": ["VM.Audit", disk, AGENT_RIGHT]})
        self.assertEqual(how(found), ["attach its disk read-only to guest 102 and open it there"])

    def test_a_restart_for_a_new_disk_applies_what_waits(self):
        """The way into a guest that works now may not work any more after its restart."""
        disk, power, card = "VM.Config.Disk", "VM.PowerMgmt", "VM.Config.HWType"
        base = "/nodes/one/qemu/101"
        commands = {"result": {"supported_commands": [{"name": "guest-exec", "enabled": 1}]}}
        late = "if no waiting change of guest 101 prevents it"
        wait, back = "once somebody restarts guest 101", ", withdraw the waiting change of {} there"
        again, now = ", restart that guest", {"agent": 1, "hotplug": "0", "ostype": "l26"}

        def way_in(on, waits, config=now):
            pending = waits
            if isinstance(waits, dict):
                listed = {name: {"key": name, "value": value} for name, value in now.items()}
                for name, value in waits.items():
                    listed.setdefault(name, {"key": name}).update(
                        {"delete": 1} if value is None else {"pending": value})
                pending = list(listed.values())
            found = self.ways("VM.PowerMgmt", on=(disk, AGENT_RIGHT, "VM.Monitor", *on), **{
                f"{base}/config": config, f"{base}/pending": pending,
                f"{base}/agent/info": commands})
            start, end = "stop it, attach its disk to guest 101", " and open it there"
            self.assertTrue(found[0]["how"].startswith(start), found)
            self.assertTrue(found[0]["how"].endswith(end), found)
            only = found[0].get("only", "").removeprefix(quenvelt.ENCRYPTED)
            return found[0]["how"][len(start): -len(end)], only.removeprefix(" and ")

        lost = quenvelt.Refused(500, "broken")
        for on, waits, words, only in (
            ((power,), {}, again, ""), ((power,), {"description": "x"}, again, ""),
            ((power,), {"agent": 0}, back.format("agent") + again, ""),
            ((power,), {"agent": None, "description": "x"}, back.format("agent") + again, ""),
            ((power,), lost, again, late),
            ((), {}, "", wait), ((), {"agent": 0}, back.format("agent"), wait),
            ((), lost, "", f"{late} and {wait}"),
            # Without a restart, it does not matter.
            ((card,), {"agent": 0}, " with hotplug=disk", ""), ((card,), lost, " with hotplug=disk",
                                                                ""),
        ):
            self.assertEqual(way_in(on, waits), (words, only), (on, waits))
        self.assertEqual(way_in((power,), {}, lost), (again, late))

    def test_attach_it_to_a_guest_that_it_controls(self):
        want = "attach its disk to guest 101 and open it there"
        found = self.ways(status="stopped")
        self.assertEqual(how(found), [want])
        whole = "Datastore.Allocate on /storage/disks"
        self.assertEqual(found[0]["needs"], [whole, f"{ADMIN} on guest 101"])
        # It is not the one who starts it again.
        self.assertEqual(found[0]["only"], f"{quenvelt.ENCRYPTED} and for more than its files "
                                           "once somebody starts it")
        self.assertNotIn("reads", found[0])
        found = self.ways("VM.PowerMgmt", status="stopped")
        self.assertEqual(how(found), [want])
        self.assertEqual(found[0]["needs"], ["VM.PowerMgmt", whole, f"{ADMIN} on guest 101"])
        self.assertNotIn("reads", found[0])
        disk = "VM.Config.Disk"
        found = self.ways(disk, storage=[AUDIT], on=(disk, AGENT_RIGHT), status="stopped",
                          **{"/nodes/one/qemu/101/config": {"agent": 1}})
        self.assertEqual(how(found), [want])
        self.assertEqual(found[0]["needs"],
                         [disk, "Datastore.Audit on /storage/disks",
                          f"{disk}, {AGENT_RIGHT} on guest 101"])
        self.assertTrue(found[0]["only"].endswith("and if it gets into guest 101"))
        # One of these is not enough, on either side.
        for mine, storage, on in (
            ([], [AUDIT], [ADMIN]), ([disk], SPACE, [ADMIN]), ([disk], [], [ADMIN]),
            ([disk], [AUDIT], []), ([disk], [AUDIT], [disk]), ([disk], [AUDIT], ["VM.PowerMgmt"]),
        ):
            self.assertEqual(self.ways(*mine, storage=storage, on=on, status="stopped"), [])
        # It has to open more than files of the other guest, and with less than a new start.
        for on in ((disk, "VM.GuestAgent.FileRead"), (disk, "VM.Config.Options", AGENT_RIGHT)):
            self.assertEqual(self.ways(on=on, status="stopped"), [])

    def test_a_guest_that_runs(self):
        """A virtual machine can read a disk that is in use, but it is not safe to write to it."""
        for store in ("dir", "lvmthin"):
            found = self.ways("VM.PowerMgmt", store={"type": store})
            self.assertEqual(how(found), ["stop it, attach its disk to guest 101 and open it "
                                          "there"])
            self.assertEqual(found[0]["needs"][0], "VM.PowerMgmt")
            self.assertNotIn("reads", found[0])
            for status in ("running", "unknown"):
                found = self.ways(store={"type": store}, status=status)
                self.assertEqual(how(found), [
                    "attach its disk read-only to guest 101 and open it there"])
                self.assertTrue(found[0]["reads"])
                self.assertEqual(found[0]["only"], quenvelt.ENCRYPTED)
            # A container shares the mount with another one on its node, so it can also write.
            whole = ["Datastore.Allocate on /storage/disks", f"{ADMIN} on guest 101"]
            for mine in ((), ("VM.PowerMgmt",)):
                found = self.ways(*mine, store={"type": store}, kinds=("lxc", "lxc"))
                self.assertEqual(found, [{
                    "how": "attach its disk to guest 101 and open it there", "needs": whole}])
            found = self.ways(store={"type": store}, kinds=("lxc", "lxc"), status="unknown")
            self.assertEqual(how(found), ["attach its disk to guest 101 and open it there"])
            self.assertTrue(found[0]["reads"])
            self.assertNotIn("only", found[0])

    def test_two_containers_on_different_nodes(self):
        nodes, store = [{"node": "one"}, {"node": "two"}], {**DISKS, "type": "rbd", "shared": 1}
        more = {
            "/nodes": nodes, "/nodes/one/storage": [store], "/nodes/two/storage": [store],
            "/nodes/two/network": [], "/nodes/two/lxc/101/config": {},
            "/cluster/resources": [guest(100, "lxc"), guest(101, "lxc", node="two")],
        }
        found = self.ways(kinds=("lxc", "lxc"), **more)
        self.assertEqual(how(found), ["attach its disk to guest 101 and open it there"])
        self.assertTrue(found[0]["reads"])
        self.assertEqual(found[0]["only"], "once somebody stops it")
        found = self.ways("VM.PowerMgmt", kinds=("lxc", "lxc"), **more)
        self.assertEqual(how(found), ["stop it, attach its disk to guest 101 and open it there"])

    def test_root_in_a_container_is_another_user_on_the_node(self):
        """In a privileged one, it is the same user, so it does not matter whose files these are."""
        want = "attach its disk to guest 101{} and open it there"
        keep, since = " with idmap=passthrough", "with pve-container 6.1.6 or later"
        able = "if the owner of its files is a user in guest 101"
        fits = f"{able}, or with the idmap that fits this owner"
        for its, other, version, words, only in (
            (1, 1, "8.4.1", "", None), (0, 0, "8.4.1", "", None), (1, 0, "8.4.1", "", None),
            (0, 1, "8.4.1", None, None), (0, 1, "9.1.12", keep, None), (0, 1, "9.1.2", keep, since),
            (None, 1, "9.1.12", "", fits), (None, 0, "8.4.1", "", None),
            (None, 1, "8.4.1", "", able),
            (None, 0, "9.3.1", "", None), (1, None, "9.3.1", "", fits),
            (0, None, "9.3.1", "", fits), (0, None, "8.4.1", "", able),
            (None, None, "8.4.1", "", able),
        ):
            given = {"/nodes/one/lxc/101/config": {"unprivileged": other}, "version": version}
            if other is None:
                given["/nodes/one/lxc/101/config"] = quenvelt.Refused(500, "broken")
            config = {"unprivileged": its}
            if its is None:  # only the storage shows that there is such a guest
                disk = {"volid": "disks:vm-100-disk-0", "vmid": 100, "content": "rootdir"}
                given.update({"/cluster/resources": [guest(101, "lxc")], self.LISTED: [disk]})
            rights = {"/vms/101": ["VM.Audit", ADMIN], "/storage/disks": WHOLE_STORAGE}
            report = self.examine(rights, kinds=("lxc", "lxc"), config=config, **given)
            found = [e["ways"] for e in report["guests"] if e["id"] == 100 and e["ways"]]
            case = its, other, version
            self.assertEqual([how(ways) for ways in found],
                             [] if words is None else [[want.format(words)]], case)
            self.assertEqual([ways[0].get("only") for ways in found], [only] * len(found), case)
        # The same in the note for guests that somebody else controls
        rights["/vms/101"] = ["VM.Audit", "VM.Config.Disk"]
        for version, count in (("8.4.1", 0), ("9.1.12", 1)):
            report = self.examine({**rights, "/vms/100": ["VM.Audit"]}, kinds=("lxc", "lxc"),
                                  version=version, config={"unprivileged": 0},
                                  **{"/nodes/one/lxc/101/config": {"unprivileged": 1}})
            note = self.NOTE.format("101", "100", "Datastore.Allocate")
            self.assertEqual(report["notes"].count(note), count)

    def test_a_container_with_users_of_its_own(self):
        """What counts are the users on the node, and not only if it is a privileged one."""
        def maps(user, group=None):
            return {"lxc": [["lxc.cap.drop", "x"], ["lxc.idmap", f"u 0 {user} 65536"],
                            ["lxc.idmap", f"g 0 {user if group is None else group} 65536"]]}

        def ask(its, other, version, disk="disks:vm-100-disk-0"):
            found = self.ways(kinds=("lxc", "lxc"), config={"rootfs": disk, **its},
                              version=version, **{"/nodes/one/lxc/101/config": other})
            self.assertLessEqual(len(found), 1)
            self.assertNotIn("only", str(found))
            return found[0]["how"] if found else None

        want, one = "attach its disk to guest 101{} and open it there", {"unprivileged": 1}
        low, high = maps(200000), maps(300000)
        for its, other in ((one, one), (low, low), ({**low, "unprivileged": 0}, low), (low, {}),
                           (maps(100000), one), (one, maps(100000)), (maps(100005), one)):
            for version in ("8.4.1", "9.3.1"):
                self.assertEqual(ask(its, other, version), want.format(""), (its, other))
        for its, other, how_so in (
            (low, one, "u:0:200000:65536;g:0:200000:65536"), ({}, high, "passthrough"),
            (one, high, "u:0:100000:65536;g:0:100000:65536"), ({}, one, "passthrough"),
            (maps(100000, 7), one, "u:0:100000:65536;g:0:7:65536"),
            (maps(0, 7), one, "u:0:0:65536;g:0:7:65536"),
        ):
            self.assertIsNone(ask(its, other, "8.4.1"), (its, other))
            self.assertEqual(ask(its, other, "9.3.1"), want.format(f" with idmap={how_so}"))
        # The disk can have others than its container.
        disk = "disks:vm-100-disk-0,idmap="
        self.assertEqual(ask(one, one, "9.3.1", disk + "passthrough"),
                         want.format(" with idmap=passthrough"))
        for own in ("u:0:100000:1;g:0:100000:1", "u:5:7:1"):
            self.assertEqual(ask(one, one, "9.3.1", disk + own), want.format(""))
        self.assertEqual(ask(low, one, "9.3.1", disk + "u:0:100000:9;g:0:100000:9"),
                         want.format(""))
        # Nobody knows which users the other one has.
        rights = {"/vms/101": ["VM.Audit", ADMIN], "/storage/disks": WHOLE_STORAGE}
        left = {"volid": "disks:vm-100-disk-0", "vmid": 100, "content": "rootdir"}
        report = self.examine(rights, kinds=("lxc", "lxc"), version="8.4.1", **{
            "/cluster/resources": [guest(101, "lxc")], self.LISTED: [left],
            "/nodes/one/lxc/101/config": low})
        self.assertEqual(report["guests"][0]["ways"][0]["only"],
                         "if the owner of its files is a user in guest 101")
        # Neither does anybody know this for one that is not in use, whatever guest 100 has now.
        volume = "disks:vm-100-disk-5"
        idle = {**left, "volid": volume}
        for its, other in ((one, one), (low, one), (one, low), ({}, one), (one, {})):
            for version in ("8.4.1", "9.3.1"):
                for config, listed in (({**its, "unused0": volume}, []), (its, [idle])):
                    report = self.examine(rights, kinds=("lxc", "lxc"), version=version, **{
                        "config": {"rootfs": "disks:vm-100-disk-0", **config},
                        self.LISTED: listed, "/nodes/one/lxc/101/config": other})
                    found = [step.get("only", "") for step in report["guests"][0]["ways"]
                             if "unused0" in step["how"] or "disk-5" in step["how"]]
                    self.assertEqual(["the owner of its files" in only for only in found],
                                     [other != {}], (its, other, version, listed))

    def test_the_users_after_an_older_state(self):
        """The way into the other container can bring back older settings, also its users."""
        want = "attach its disk to guest 101{} and open it there"
        low = {"lxc": [["lxc.idmap", f"{kind} 0 200000 65536"] for kind in "ug"]}
        one, whole = {"unprivileged": 1}, {"unprivileged": 0}
        text = {id(one): "unprivileged: 1\n", id(whole): "", id(low): "".join(
            f"{name}: {value}\n" for name, value in low["lxc"])}

        def ask(by, its, now, then, version, is_open=False):
            disk, mine = {"rootfs": "disks:subvol-101-disk-0"}, {
                "snapshot": ["VM.Snapshot.Rollback", "VM.Console"],
                "backup": ["VM.Backup", "VM.PowerMgmt", "VM.Console"], "now": ["VM.Console"],
                "all": ["VM.Backup", "VM.Allocate", "VM.PowerMgmt", "VM.Console"]}[by]
            rights = {"/vms/100": ["VM.Audit"], "/storage/disks": [*WHOLE_STORAGE, *SPACE],
                      "/vms/101": ["VM.Audit", "VM.Config.Disk", *mine]}
            lxc, more = "/nodes/one/lxc/101", {}
            if by == "snapshot":
                more = {f"{lxc}/snapshot": [{"name": "old", "snaptime": 5}],
                        f"{lxc}/snapshot/old/config": {**disk, "cmode": "shell", **then}}
            elif by in ("backup", "all"):
                rights["/storage/bk"] = ["Datastore.Allocate", AUDIT]
                more = {"more": [BACKUPS], "/nodes/one/storage/bk/content?backup": [{
                            **backup(101, 1), "volid": "bk:backup/vzdump-lxc-101-x.tar.zst"}],
                        SAVED: "rootfs: disks:subvol-101-disk-0\ncmode: shell\n" + text[id(then)]}
            report = self.examine(
                rights, kinds=("lxc", "lxc"), version=version,
                config={"rootfs": "disks:subvol-100-disk-0", **its},
                store={"type": "zfspool", "content": "rootdir"}, **{
                    f"{lxc}/config": {**disk, "cmode": "shell" if by == "now" or is_open else "tty",
                                     **now},
                    **more})
            self.assertNotIn("then", json.dumps(report))
            found = next(e["ways"] for e in report["guests"] if e["id"] == 100)
            self.assertNotIn("only", str(found))
            return how(found)

        plain, same = [want.format("")], " with idmap=passthrough"
        loses = [want.format(", which first loses everything newer,")]
        for its, now, then, open_now, after in (
            (one, one, low, True, False), (one, low, one, False, True),
            (whole, whole, one, True, False), (whole, one, whole, False, True),
            (low, one, low, False, True), (low, low, one, True, False),
        ):
            case = its, now, then
            self.assertEqual(ask("now", its, now, then, "8.4.1"), plain * open_now, case)
            self.assertEqual(ask("snapshot", its, now, then, "8.4.1"), loses * after, case)
        self.assertEqual(ask("snapshot", whole, whole, one, "9.3.1"),
                         [step.replace(" and open", f"{same} and open") for step in loses])
        self.assertEqual(ask("snapshot", whole, one, whole, "9.3.1"), loses)
        # A restore keeps the flag, but not the lines with users of its own.
        for its, now, then, after in ((one, low, one, True), (whole, whole, one, False),
                                      (whole, one, whole, False), (low, low, low, True),
                                      (one, one, low, True)):
            self.assertEqual(ask("backup", its, now, then, "8.4.1"), loses * after,
                             (its, now, then))
        # It takes VM.Allocate to get one that is not unprivileged any more.
        self.assertEqual(ask("all", whole, one, whole, "8.4.1"), loses)
        self.assertEqual(ask("backup", low, low, one, "8.4.1"), [])
        # Its console may be open now as well, but its users are others.
        for by, its, now, then, after in (
            ("snapshot", one, low, one, True), ("snapshot", low, one, low, True),
            ("snapshot", low, one, one, False), ("all", whole, one, whole, True),
            ("backup", whole, one, whole, False),
            ("backup", one, low, one, True), ("backup", low, one, one, False),
        ):
            self.assertEqual(ask(by, its, now, then, "8.4.1", True), loses * after,
                             (by, its, now, then))

    def test_the_users_of_an_older_copy(self):
        """A clone of a snapshot has the users of that time."""
        disk, one = {"rootfs": "disks:subvol-101-disk-0"}, {"unprivileged": 1}
        low = {"lxc": [["lxc.idmap", f"{kind} 0 200000 65536"] for kind in "ug"]}
        lxc, new = "/nodes/one/lxc/101", ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt",
                                          "VM.Console"]
        for its, now, old, fits in (
            (one, one, low, False), (one, low, one, True), (low, one, low, True),
            (low, low, one, False), (low, one, {}, True), ({}, {}, one, False), ({}, one, {}, True),
        ):
            for shown in ("tty", "shell"):  # the console now
                report = self.examine(
                    {"/vms/100": ["VM.Audit"], "/storage/disks": [*WHOLE_STORAGE, *SPACE],
                     "/vms/101": ["VM.Audit", "VM.Clone"], "/vms": new},
                    kinds=("lxc", "lxc"), version="8.4.1", new=new,
                    config={"rootfs": "disks:subvol-100-disk-0", **its}, store={
                        "type": "lvmthin", "content": "rootdir"},
                    **{f"{lxc}/config": {**disk, **now, "cmode": shown},
                       f"{lxc}/snapshot": [{"name": "a", "snaptime": 5}],
                       f"{lxc}/snapshot/a/config": {**disk, **old, "cmode": "shell"},
                       "/cluster/resources": [guest(100, "lxc"),
                                              guest(101, "lxc", status="stopped")],
                       "/cluster/nextid": "900"})
                found = [step for entry in report["guests"] if entry["id"] == 100
                         for step in entry["ways"] if "clone of guest 101" in step["how"]]
                direct = shown == "shell" and (now == its or now == {})
                self.assertEqual(len(found), int(fits or direct), (its, now, old, shown))

    def test_more_than_one_older_state(self):
        """The newest snapshot that lets it in may have the wrong users, and an older one not."""
        disk, one = {"rootfs": "disks:subvol-101-disk-0", "cmode": "shell"}, {"unprivileged": 1}
        low = {"lxc": [["lxc.idmap", f"{kind} 0 200000 65536"] for kind in "ug"]}
        lxc = "/nodes/one/lxc/101"
        for its, fits in ((one, True), (low, True), ({"unprivileged": 0}, False)):
            fake = {f"{lxc}/snapshot": [{"name": "a", "snaptime": 5}, {"name": "b", "snaptime": 6}],
                    f"{lxc}/snapshot/a/config": {**disk, **one},
                    f"{lxc}/snapshot/b/config": {**disk, **low}}
            report = self.examine(
                {"/vms/100": ["VM.Audit"], "/storage/disks": WHOLE_STORAGE, "/vms/101": [
                    "VM.Audit", "VM.Config.Disk", "VM.Snapshot.Rollback", "VM.Console"]},
                kinds=("lxc", "lxc"), version="8.4.1",
                config={"rootfs": "disks:subvol-100-disk-0", **its},
                store={"type": "lvmthin", "content": "rootdir"},
                **{f"{lxc}/config": {**disk, **low, "cmode": "tty"}, **fake})
            found = next(e["ways"] for e in report["guests"] if e["id"] == 100)
            self.assertEqual(len(found), int(fits), its)

    ISO = {"storage": "cds", "type": "dir", "content": "iso", "shared": 0}
    NEW = ["VM.Allocate", "VM.Config.Disk", "VM.Config.CDROM", "VM.PowerMgmt"]

    def in_new(self, *mine, new=NEW, own=True, storage=WHOLE_STORAGE, **more):
        """The account has rights on new guests, and may bring a CD image or use the one there."""
        rights = {"/storage/cds": [AUDIT, *(["Datastore.AllocateTemplate"] if own else [])]}
        rights.update(more.pop("rights", {}))
        more.setdefault("more", [self.ISO])
        return self.ways(*mine, on=(), new=new, storage=storage, rights=rights, **{
            "/nodes/one/storage/cds/content?iso": [{"volid": "cds:iso/live.iso"}], **more})

    def test_open_it_in_a_new_guest(self):
        """The account makes that one and brings the system for it."""
        want = "attach its disk{} to a new guest and open it there"
        cd = [f"Datastore.{name} on /storage/cds" for name in ("AllocateTemplate", "Audit")]
        whole = "Datastore.Allocate on /storage/disks"
        found = self.in_new("VM.PowerMgmt", kinds=("lxc", "qemu"), status="stopped")
        self.assertEqual(found, [{"how": want.format(""), "needs": [
            "VM.PowerMgmt", whole, *cd, f"{', '.join(self.NEW)} on a new guest"]}])
        # If a system starts from it, this is the same with fewer steps.
        found = self.in_new("VM.PowerMgmt", status="stopped")
        self.assertEqual(how(found), ["start its disk as a new guest and open that"])
        self.assertEqual(found[0]["only"], quenvelt.ENCRYPTED)
        # It can only read it while the other guest runs.
        found = self.in_new(kinds=("lxc", "qemu"))
        self.assertEqual(how(found), [want.format(" read-only")])
        self.assertTrue(found[0]["reads"])
        # Without each of the rights, and with the CD of somebody else
        for missing in self.NEW:
            left = [right for right in self.NEW if right != missing]
            self.assertEqual(self.in_new(kinds=("lxc", "qemu"), new=left), [], missing)
        for storage in ([], SPACE, [AUDIT]):
            self.assertEqual(self.in_new(kinds=("lxc", "qemu"), storage=storage), [])
        self.assertEqual(self.in_new(kinds=("lxc", "qemu"), own=False), [])
        given = {"kinds": ("lxc", "qemu"), "new": [*self.NEW, "VM.Console"], "own": False}
        found = self.in_new("VM.PowerMgmt", **given)
        self.assertEqual(how(found), [f"stop it, {want.format('')}"])
        self.assertEqual(found[0]["only"], "if one of the CD images starts Linux")
        fallback = self.in_new(**given, **{"/nodes/one/storage/cds/content?iso": []})
        self.assertIn("new guest started from the disk of guest 101", fallback[0]["how"])
        self.assertTrue(fallback[0]["reads"])
        self.assertEqual(self.in_new(**given, **{
            "/nodes/one/storage/cds/content?iso": [],
            "/nodes/one/qemu/101/config": {"scsi0": "none"}}), [])
        # The right to change the disks of this guest is enough, but not that on others.
        found = self.in_new("VM.Config.Disk", storage=[AUDIT], kinds=("lxc", "qemu"))
        self.assertEqual(found[0]["needs"][:2],
                         ["VM.Config.Disk", "Datastore.Audit on /storage/disks"])
        # A copy of the disk
        config = {"scsi0": "other:vm-100-disk-0", "scsi1": "disks:vm-101-disk-1"}
        found = self.in_new(storage=SPACE, config=config,
                            rights={"/vms/101": ["VM.Audit", "VM.Clone"]})
        self.assertEqual(how(found), ["copy its disk scsi1 to a new guest and open it there"])
        self.assertTrue(found[0]["reads"])

    def test_new_guests_start_with_the_rules_of_their_node(self):
        """Creation can start an older guest, without granting power over existing guests."""
        files = {"storage": "files", "type": "dir", "content": "vztmpl", "shared": 0}
        for kind, package, older, boundary in (
            ("qemu", "qemu-server", "9.1.9", "9.1.10"),
            ("lxc", "pve-container", "6.1.11", "6.1.12"),
        ):
            needs = ["VM.Allocate", "VM.Config.Disk"]
            if kind == "qemu":
                needs.append("VM.Config.CDROM")

            def ask(rights, version, installed=None):
                more = {"version": version, "kinds": ("lxc", "qemu"), "new": rights}
                if installed is not None:
                    more["/nodes/one/apt/versions"] = [
                        {"Package": package, "OldVersion": installed}]
                if kind == "lxc":
                    more.update(
                        more=[files], storage=[*WHOLE_STORAGE, *SPACE],
                        store={"type": "zfspool", "content": "rootdir"},
                        config={"rootfs": "disks:subvol-100-disk-0", "unprivileged": 1},
                        rights={"/storage/files": [AUDIT, "Datastore.AllocateTemplate"]},
                    )
                if installed is not None:
                    more.setdefault("rights", {})["/nodes/one"] = ["Sys.Audit"]
                return self.in_new(**more)

            for version, installed, possible, conditional in (
                ("8.4.1", None, True, False),
                ("9.0.1", older, True, False),
                ("9.0.1", boundary, False, False),
                ("9.0.1", None, True, True),
                ("9.3.1", None, False, False),
            ):
                with self.subTest(kind=kind, version=version, installed=installed):
                    found = ask(needs, version, installed)
                    self.assertEqual(bool(found), possible, found)
                    for step in found:
                        self.assertIn("attach its disk", step["how"])
                        self.assertNotIn("VM.PowerMgmt", str(step["needs"]))
                        condition = f"with {package} older than {boundary}"
                        self.assertEqual(condition in step.get("only", ""), conditional)
                    # Explicit power works on both sides of the package boundary.
                    powered = ask([*needs, "VM.PowerMgmt"], version, installed)
                    self.assertTrue(powered)
                    self.assertNotIn("older than", powered[0].get("only", ""))
            for missing in needs:
                with self.subTest(kind=kind, missing=missing):
                    self.assertEqual(ask([need for need in needs if need != missing], "8.4.1"), [])

    def test_a_disk_from_which_nothing_starts(self):
        """A system of its own can open one that is not the first, or that no guest uses."""
        want = "attach its disk{} to a new guest and open it there"
        config = {"scsi0": "other:vm-100-disk-0", "scsi1": "disks:vm-100-disk-1"}
        found = self.in_new("VM.PowerMgmt", config=config, status="stopped")
        self.assertEqual(how(found), [want.format(" scsi1")])
        left = [{"volid": "disks:vm-300-disk-0", "vmid": 300, "content": "rootdir"}]
        rights = {"/storage/disks": WHOLE_STORAGE, "/storage/cds": [
            AUDIT, "Datastore.AllocateTemplate"]}
        report = self.examine(rights, new=self.NEW, more=[self.ISO],
                              **{"/cluster/resources": [], self.LISTED: left})
        self.assertEqual([entry["id"] for entry in report["guests"]], [300])
        found = report["guests"][0]["ways"]
        self.assertEqual(how(found), [f"stop it, {want.format('')}"])  # it may do that on 300 too
        self.assertNotIn("only", found[0])

    def test_open_it_in_a_copy_of_another_guest(self):
        """A template with an agent is as good as a CD."""
        template = {**guest(101, status="stopped"), "template": 1}
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", AGENT_RIGHT]
        config = {"scsi0": "images:base-101-disk-0", "agent": 1, "ostype": "l26"}
        images = {**DISKS, "storage": "images"}
        given = {
            "kinds": ("lxc", "qemu"), "new": new, "more": [images],
            "/cluster/resources": [guest(100, "lxc", status="stopped"), template],
            "/nodes/one/qemu/101/config": config,
        }
        rights = {"/vms/101": ["VM.Audit", "VM.Clone"], "/storage/images": SPACE}
        found = self.in_new("VM.PowerMgmt", rights=rights, **given)
        self.assertEqual(found, [{
            "how": "attach its disk to a clone of guest 101 and open it there", "needs": [
                "VM.PowerMgmt", "Datastore.Allocate on /storage/disks", "VM.Clone on guest 101",
                "Datastore.AllocateSpace on /storage/images",
                f"VM.Allocate, VM.PowerMgmt, {AGENT_RIGHT}, VM.Config.Disk on a clone of guest 101",
            ], "only": "if the agent runs in the guest and allows it"}])
        for missing in new:
            given["new"] = [right for right in new if right != missing]
            self.assertEqual(self.in_new("VM.PowerMgmt", rights=rights, **given), [], missing)
        given["new"] = new
        for path, mine in (("/vms/101", ["VM.Audit"]), ("/storage/images", [AUDIT])):
            less = {**rights, path: mine}
            self.assertEqual(self.in_new("VM.PowerMgmt", rights=less, **given), [], path)

    def test_a_copy_can_be_on_the_node_with_the_disk(self):
        """Its own disks are in a shared storage, but those of the other guest are not."""
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", AGENT_RIGHT]
        want = "attach its disk read-only to a clone of guest 101{} and open it there"
        for node, home, words in (("two", "one", " on node two"), ("one", "two", " on node one"),
                                  ("one", "one", ""), ("two", "two", "")):
            for template, shared in ((1, 1), (0, 1), (1, 0)):
                images = {**DISKS, "storage": "images", "shared": shared}
                helper = {**guest(101, node=home, status="stopped"), "template": template}
                found = self.in_new(rights={"/vms/101": ["VM.Audit", "VM.Clone"],
                                            "/storage/images": SPACE}, new=new, **{
                    "/nodes": [{"node": "one"}, {"node": "two"}],
                    "/nodes/one/network": [], "/nodes/two/network": [],
                    "/nodes/one/storage": [images], "/nodes/two/storage": [images],
                    f"/nodes/{node}/storage": [images, DISKS],
                    f"/nodes/{node}/storage/disks/content?images": [],
                    "/cluster/resources": [guest(100, node=node), helper],
                    f"/nodes/{node}/qemu/100/config": {"scsi0": "disks:vm-100-disk-0"},
                    f"/nodes/{home}/qemu/101/config": {
                        "scsi0": f"images:{'base' if template else 'vm'}-101-disk-0", "agent": 1}})
                there = shared or node == home
                self.assertEqual(how(found), [want.format(words)] if there else [],
                                 (node, home, template, shared))

    def test_which_users_a_restored_container_has(self):
        """The lines with users of its own are lost, but not that it is a privileged one."""
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        ours = "attach its disk to a restored copy of guest 101{} and open it there"
        lines = "lxc.idmap: u 0 200000 65536\nlxc.idmap: g 0 200000 65536\n"
        for flag, version, words in (
            ("unprivileged: 1\n", "8.4.1", ""), ("unprivileged: 1\n" + lines, "8.4.1", ""),
            ("", "8.4.1", ""), (lines, "8.4.1", ""), ("", "9.3.1", ""),
            ("unprivileged: 1\n", "9.3.1", ""),
        ):
            for its in (1, 0):
                report = self.examine(
                    {"/vms/100": ["VM.Audit"], "/vms/101": ["VM.Audit"], "/storage/bk": [
                        "Datastore.Allocate", AUDIT], "/storage/disks": [*WHOLE_STORAGE, *SPACE]},
                    new=new, more=[BACKUPS], kinds=("lxc", "lxc"), version=version,
                    config={"rootfs": "disks:subvol-100-disk-0", "unprivileged": its},
                    store={"type": "zfspool", "content": "rootdir"}, **{
                        "/nodes/one/lxc/101/config": {"rootfs": "disks:subvol-101-disk-0"},
                        "/nodes/one/storage/bk/content?backup": [{
                            **backup(101, 1), "volid": "bk:backup/vzdump-lxc-101-x.tar.zst"}],
                        SAVED: "rootfs: disks:subvol-101-disk-0\ncmode: shell\n" + flag})
                found = next(e["ways"] for e in report["guests"] if e["id"] == 100)
                root = "unprivileged" not in flag and version[0] == "8"
                kept = " with idmap=passthrough" if not its and version[0] == "9" else words
                possible = its or root or version[0] == "9"
                self.assertEqual(how(found), [ours.format(kept)] * bool(possible),
                                 (flag, version, its))

    def test_the_version_of_the_node_is_unknown(self):
        """It says which version it takes for every guest, not only for the first one."""
        files = {"storage": "files", "type": "dir", "content": "vztmpl", "shared": 0}
        disk = {"rootfs": "disks:subvol-100-disk-0", "unprivileged": 0}
        report = self.examine(
            {"/vms/100": ["VM.Audit"], "/vms/101": ["VM.Audit"], "/storage/disks": [
                *WHOLE_STORAGE, *SPACE], "/storage/files": [AUDIT, "Datastore.AllocateTemplate"]},
            new=["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt"], more=[files], config=disk,
            kinds=("lxc", "lxc"), store={"type": "zfspool", "content": "rootdir"}, **{
                "/nodes/one/lxc/101/config": {**disk, "rootfs": "disks:subvol-101-disk-0"},
                "/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/one/version":
                quenvelt.Refused(500, "broken")})
        for entry in report["guests"]:
            self.assertEqual([(step["how"], step["only"]) for step in entry["ways"]], [
                ("attach its disk to a new container with idmap=passthrough and open it there",
                 "if node one runs Proxmox VE 9 and with pve-container 6.1.6 or later"),
                ("attach its disk to a new privileged container and open it there",
                 "if node one runs Proxmox VE 8")])

    def test_where_the_new_guest_is(self):
        """In a pool, with a number of its own, or with a condition for one of these."""
        kinds, name = ("lxc", "qemu"), "attach its disk read-only to {} and open it there"
        found = self.in_new(kinds=kinds, new=(), rights={"/pool/lab": self.NEW}, **{
            "/pools": [{"poolid": "lab"}]})
        self.assertEqual(how(found), [name.format("a new guest in the pool lab")])
        self.assertTrue(found[0]["needs"][-1].endswith(" on a new guest in the pool lab"))
        found = self.in_new(kinds=kinds, new=(), rights={"/vms/900": self.NEW},
                            **{"/cluster/nextid": "900"})
        self.assertEqual(how(found), [name.format("the new guest 900")])
        # On another node, only a shared storage has the disk.
        for shared in (0, 1):
            store = {**DISKS, "shared": shared}
            found = self.in_new(kinds=kinds, **{
                "/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/one/storage": [store],
                "/nodes/two/storage": [store, self.ISO], "/nodes/two/network": [],
                "/nodes/two/storage/cds/content?iso": []})
            self.assertEqual(how(found), [name.format("a new guest")] * shared)

    def test_open_it_in_a_new_container(self):
        """No virtual machine can open a folder in a storage such as ZFS."""
        folder = {"rootfs": "disks:subvol-100-disk-0,size=8G", "unprivileged": 1}
        files = {"storage": "files", "type": "dir", "content": "vztmpl", "shared": 0}
        listed = "/nodes/one/storage/files/content?vztmpl"
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt"]
        there = {listed: [{"volid": "files:vztmpl/debian-13-standard_13.1-2_amd64.tar.zst"}]}

        def ask(*mine, new=new, brings=True, space=(*WHOLE_STORAGE, *SPACE), config=(), **more):
            rights = {"/storage/files": [AUDIT, *(["Datastore.AllocateTemplate"] * brings)],
                      **more.pop("rights", {})}
            return self.in_new(*mine, kinds=("lxc", "qemu"), new=new, more=[files], rights=rights,
                               storage=space, store={"type": "zfspool", "content": "rootdir"},
                               config={**folder, **dict(config)}, **more)

        want = "attach its disk to a new container{} and open it there"
        found = ask()
        self.assertEqual(found, [{"how": want.format(""), "needs": [
            "Datastore.Allocate on /storage/disks", "Datastore.AllocateTemplate on /storage/files",
            "Datastore.Audit on /storage/files", "Datastore.AllocateSpace on /storage/disks",
            f"{', '.join(new)} on a new container"]}])
        for missing in new:
            self.assertEqual(ask(new=[right for right in new if right != missing]), [], missing)
        self.assertEqual(ask(space=WHOLE_STORAGE), [])
        # With the template of somebody else, it logs in on the console.
        console = [*new, "VM.Console"]
        self.assertEqual(ask(new=new, brings=False, **there), [])
        found = ask(new=console, brings=False, **there)
        self.assertEqual(how(found), [want.format("")])
        self.assertNotIn("only", found[0])
        self.assertEqual(ask(new=console, brings=False, **{listed: []}), [])
        # A plain .tar can also be an image of one application, without a password.
        plain = {"volid": "files:vztmpl/debian.tar"}
        found = ask(new=console, brings=False, **{listed: [plain]})
        self.assertEqual([step["only"] for step in found],
                         ["if a .tar template in storage files is a whole system"])
        for items in ([plain, *there[listed]], [*there[listed], plain]):
            self.assertNotIn("only", ask(new=console, brings=False, **{listed: items})[0])
        report = self.examine(
            {"/vms/100": ["VM.Audit"], "/storage/files": [AUDIT],
             "/storage/disks": [*WHOLE_STORAGE, *SPACE]}, new=console, more=[files],
            kinds=("lxc", "qemu"), config=folder, **{listed: quenvelt.NoAnswer("timed out")})
        self.assertIn("the container templates in storage files are missing here. It was not read "
                      "on one: timed out", report["notes"])
        # One node is enough to list a shared storage, but the first one may not answer.
        two = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
               "/nodes/two/storage": [{**files, "shared": 1}],
               "/nodes/one/storage": [{**DISKS, "content": "rootdir"}, {**files, "shared": 1}]}
        other = listed.replace("one", "two")
        for error in (quenvelt.NoAnswer("timed out"), quenvelt.Refused(500, "broken")):
            found = ask(new=console, brings=False, **two, **{listed: error, other: there[listed]})
            self.assertEqual(how(found), [want.format("")])
            self.assertEqual(ask(new=console, brings=False, **two, **{listed: error, other: []}),
                             [])
        # Two that had to wait are enough, and the next guest does not ask again.
        asked, late = [], quenvelt.NoAnswer("timed out")
        for name in ("one", "two", "three"):
            two[f"/nodes/{name}/network"] = []
            two[f"/nodes/{name}/storage"] = [{**DISKS, "content": "rootdir", "shared": 1},
                                             {**files, "shared": 1}]
            asked.append(listed.replace("one", name))
        two["/nodes"] = [{"node": name} for name in ("one", "two", "three")]
        rights = {f"/vms/{number}": ["VM.Audit"] for number in (100, 101)}
        fake = Fake({**rights, "/storage/files": [AUDIT],
                     "/storage/disks": [*WHOLE_STORAGE, *SPACE]}, {"/vms": console}, answers={
            "/cluster/resources": [guest(100, "lxc"), guest(101, "lxc")], **two,
            **{f"/nodes/one/lxc/{number}/config": {
                **folder, "rootfs": f"disks:subvol-{number}-disk-0"} for number in (100, 101)},
            **dict.fromkeys(asked, late)})
        found = quenvelt.examine(fake, "bob@pve")
        self.assertEqual([entry["ways"] for entry in found["guests"]], [[], []])
        lists = [path for path, more in fake.asked if more.get("content") == "vztmpl"]
        self.assertEqual(len(lists), 2)
        # Root in a new container is no root for the files of a privileged one.
        config = {"unprivileged": 0}
        self.assertEqual(how(ask(config=config)), [want.format(" with idmap=passthrough")])
        found = ask(config=config, version="9.1.3")
        self.assertEqual(found[0]["only"], "with pve-container 6.1.6 or later")
        found = ask(config=config, version="9.1.3", rights={"/": ["Sys.Modify"]})
        self.assertEqual(how(found),
                         ["attach its disk to a new privileged container and open it there"])
        self.assertIn("Sys.Modify on /", found[0]["needs"])
        self.assertNotIn("only", found[0])
        # Version 8 lets everybody make a privileged one.
        found = ask(config=config, version="8.4.1")
        self.assertEqual(how(found),
                         ["attach its disk to a new privileged container and open it there"])
        self.assertNotIn("only", found[0])

    def test_where_the_disk_is(self):
        nodes = [{"node": "one"}, {"node": "two"}]
        for shared, count in ((0, 0), (1, 1)):
            store = {**DISKS, "shared": shared}
            found = self.ways(status="stopped", **{
                "/nodes": nodes, "/nodes/two/storage": [store], "/nodes/one/storage": [store],
                "/nodes/two/network": [], "/nodes/two/qemu/101/config": {},
                "/cluster/resources": [guest(100, status="stopped"), guest(101, node="two")],
            })
            self.assertEqual(len(found), count)
        # A storage that it does not see, a CD, and a disk that is not the first one
        self.assertEqual(self.ways(status="stopped", config={"scsi0": "other:x"}), [])
        self.assertEqual(self.ways(status="stopped", config={"scsi0": "disks:x,media=cdrom"}), [])
        found = self.ways(status="stopped", config={"scsi0": "other:x", "scsi1": "disks:y"})
        self.assertIn("attach its disk scsi1 to", found[0]["how"])

    def test_containers(self):
        """A machine takes the disk of a container, but not its folder. Not the other way round."""
        for kinds, volume, count in (
            (("lxc", "lxc"), "disks:subvol-100-disk-0", 1), (("lxc", "qemu"), "disks:x", 1),
            (("lxc", "qemu"), "disks:subvol-100-disk-0", 0), (("qemu", "lxc"), None, 0),
        ):
            config = {"rootfs": volume} if volume else {}
            found = self.ways(status="stopped", kinds=kinds, config=config)
            self.assertEqual(len(found), count, (kinds, volume))
        found = self.ways(kinds=("lxc", "lxc"), store={"type": "zfspool"},
                          config={"rootfs": "disks:subvol-100-disk-0"})
        self.assertEqual(how(found), ["attach its disk to guest 101 and open it there"])
        self.assertNotIn("only", found[0])

    def test_start_it_as_a_new_guest(self):
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        want = "start its disk as a new guest and open that"
        found = self.ways(on=(), new=new, status="stopped")
        self.assertEqual(how(found), [want])
        self.assertEqual(found[0]["needs"], [
            "Datastore.Allocate on /storage/disks",
            "VM.Allocate, VM.Config.Disk, VM.PowerMgmt, VM.Console on a new guest",
        ])
        self.assertIn("boot menu", found[0]["only"])
        for name in new:
            some = [privilege for privilege in new if privilege != name]
            self.assertEqual(self.ways(on=(), new=some, status="stopped"), [], name)
        found = self.ways(on=(), new=new[:2] + new[3:], status="stopped", version="8.4.1")
        self.assertEqual(how(found), [want])  # there, it needs no right to start a new one
        found = self.ways(on=(), new=new)
        self.assertIn("once somebody stops it", found[0]["only"])
        found = self.ways("VM.PowerMgmt", on=(), new=new)
        self.assertEqual(how(found), ["stop it, " + want])
        efi = {"config": {"bios": "ovmf"}, "status": "stopped", "on": (),
               "/nodes/one/qemu/101/config": {"scsi0": "none"}}
        self.assertEqual(self.ways(new=new, **efi), [])
        self.assertEqual(len(self.ways(new=[*new, "VM.Config.Options"], **efi)), 1)
        # A container has no kernel, so it cannot start as a machine.
        self.assertEqual(self.ways(on=(), new=new, status="stopped", kinds=("lxc", "qemu"),
                                  **{"/nodes/one/qemu/101/config": {"scsi0": "none"}}), [])

    def test_a_copy_of_it(self):
        """The right to clone it is enough for a copy, also if its network is not allowed."""
        net = {"config": {"net0": "virtio=AA:BB,bridge=vmbr0"}}
        found = self.ways("VM.Clone", storage=SPACE, **net)
        self.assertEqual(how(found), ["copy its disk to guest 101 and open it there"])
        self.assertTrue(found[0]["reads"])
        self.assertEqual(found[0]["needs"], ["VM.Clone", f"{SPACE[0]} on /storage/disks",
                                             f"{ADMIN} on guest 101"])
        self.assertEqual(self.ways("VM.Clone", storage=[AUDIT], **net), [])
        self.assertEqual(self.ways(storage=SPACE, **net), [])
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        found = self.ways("VM.Clone", storage=SPACE, on=(), new=new, **net)
        self.assertEqual(how(found), ["start a copy of its disk as a new guest and open that"])
        self.assertNotIn("reads", found[0])
        use = {"/sdn/zones/localnetwork/vmbr0": ["SDN.Use"]}
        found = self.ways("VM.Clone", storage=SPACE, on=(), new=new, rights=use, **net)
        self.assertEqual(how(found), ["clone it as a new guest and open that"])

    def test_a_disk_in_a_new_guest_and_a_folder(self):
        """The new disk guest can share a folder, while its original remains separate."""
        net, new = {"config": {"net0": "virtio=AA:BB,bridge=vmbr0"}}, [
            "VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        folder = {"/mapping/dir/share": ["Mapping.Modify", "Mapping.Use"]}
        listed = {"/cluster/mapping/dir": [{"id": "share"}]}
        gap = "Both together were not looked into"
        for mine, storage, more in ((["VM.Clone"], SPACE, net),
                                    (["VM.Config.Disk"], [AUDIT], {"status": "stopped"})):
            for maps, privs, count in ((folder, mine, 1), ({}, mine, 0), (folder, [], 0)):
                rights = {"/vms/100": ["VM.Audit", *privs], "/vms/101": ["VM.Audit"],
                          "/storage/disks": storage, **maps}
                report = self.examine(rights, new=new, **more, **listed)
                self.assertEqual(len(report["guests"][0]["ways"]), int(bool(privs)))
                self.assertEqual(len(report["full_control"]), count)
                for step in report["full_control"]:
                    self.assertIn("with a new guest started from", step["how"])
                    self.assertNotIn("with guest 100", step["how"])
                self.assertFalse(any(gap in text for text in report["unknown"]))
        # This can be so only after a change.
        disk = {"/nodes/one/qemu/100/config": {"scsi0": "disks:vm-100-disk-0", "ostype": "l26"}}
        roles = {"New": new, "Its": ["VM.Audit", "VM.Config.Disk"], "Read": [AUDIT],
                 "Map": folder.popitem()[1]}
        acl = [entry("ops", "New", "/vms/500"), *(
            entry("bob@pve", role, path) for role, path in (
                ("PVEAuditor", "/access"), ("PVEUserAdmin", "/access"), ("Its", "/vms/100"),
                ("Read", "/storage/disks"), ("Map", "/mapping/dir/share")))]
        found = Cluster("bob@pve", acl, roles, {"ops": set()}, **{
            "/cluster/resources": [guest(100, status="stopped")], "/nodes/one/storage": [DISKS],
            "/cluster/nextid": "500", "/cluster/nextid?500": "500", **disk, **listed}).examine()
        self.assertTrue(found["full_control"])
        self.assertIn("new guest 500", found["full_control"][0]["how"])
        self.assertFalse(any(gap in text for text in found["unknown"]))

    def test_a_storage_that_is_not_listed(self):
        """Copying a disk takes no right on the storage where it is, but attaching it does."""
        other = {"config": {"scsi0": "private:100/vm-100-disk-0.qcow2"}, "storage": SPACE}
        hidden = {"/storage/private": []}
        want = ["copy its disk to guest 101 and open it there"]
        for sees in ((), ({"storage": "private", "type": "dir", "content": "images"},)):
            for rights in (hidden, {"/storage/private": [AUDIT]}):
                found = self.ways("VM.Clone", more=sees, rights=rights, **other)
                # If it may see the storage and the server does not list it, there is none.
                gone = not sees and rights is not hidden
                self.assertEqual(how(found), [] if gone else want)
                if gone:
                    continue
                self.assertEqual(found[0]["needs"], ["VM.Clone", f"{SPACE[0]} on /storage/disks",
                                                     f"{ADMIN} on guest 101"])
                self.assertTrue(found[0]["reads"])
        self.assertEqual(self.ways(rights=hidden, **other), [])
        nothing = {**other, "storage": [AUDIT]}
        self.assertEqual(self.ways("VM.Clone", rights=hidden, **nothing), [])
        # The other guest has to be a machine on the same node.
        self.assertEqual(self.ways("VM.Clone", rights=hidden, kinds=("qemu", "lxc"), **other), [])
        there = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
                 "/nodes/two/storage": [DISKS], "/nodes/two/qemu/101/config": {},
                 "/cluster/resources": [guest(100), guest(101, node="two")]}
        self.assertEqual(self.ways("VM.Clone", rights=hidden, **other, **there), [])
        # A disk without a number has no guest whose rights would be enough.
        for volume in ("private:0.0.0.scsi-1", "private:200/vm-200-disk-0.qcow2"):
            other["config"] = {"scsi0": volume}
            self.assertEqual(self.ways("VM.Clone", rights=hidden, **other), [])
        # The right to do everything there does not list it either, but attaches the disk.
        for volume in ("private:0.0.0.scsi-1", "private:200/vm-200-disk-0.qcow2"):
            other["config"] = {"scsi0": volume}
            found = self.ways(rights={"/storage/private": WHOLE_STORAGE[:1]}, status="stopped",
                              **other)
            self.assertEqual(found[0]["needs"][0], "Datastore.Allocate on /storage/private")
        self.assertEqual(self.ways(rights=hidden, status="stopped", **other), [])

    def test_a_disk_that_belongs_to_another_guest(self):
        """The number in its name counts, not the guest that uses it."""
        given = {"config": {"scsi0": "disks:vm-200-disk-0"}, "storage": [AUDIT],
                 "status": "stopped"}
        self.assertEqual(self.ways("VM.Config.Disk", **given), [])
        found = self.ways(rights={"/vms/200": ["VM.Config.Disk"]}, **given)
        self.assertEqual(found[0]["needs"][0], "VM.Config.Disk on guest 200")
        base = "disks:100/base-100-disk-0.qcow2/200/vm-200-disk-0.qcow2"
        self.assertEqual(quenvelt.owner_of(base), 200)
        self.assertEqual(quenvelt.owner_of("disks:subvol-7-disk-1"), 7)

    def unseen(self, items, node="two", rights=None, shared=0, **more):
        """items has the disks of guest 100 in the storages a and b, on one and on two."""
        names = {"a": "one", "b": "two"}
        stores = {name: {"storage": name, "type": "dir", "content": "images,rootdir",
                         "shared": shared} for name in names}
        answers = {
            "/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
            "/cluster/resources": [guest(101, node=node)],
            f"/nodes/{node}/qemu/101/config": {},
        }
        for name, home in names.items():
            answers[f"/nodes/{home}/storage"] = [stores[name], DISKS]
            answers[f"/nodes/{home}/storage/{name}/content"] = [
                {"vmid": 100, "content": "images", **item}
                for item in items if item["volid"].startswith(f"{name}:")
            ]
        rights = {"/vms/101": ["VM.Audit", ADMIN], "/storage/a": WHOLE_STORAGE,
                  "/storage/b": WHOLE_STORAGE, "/storage/disks": SPACE, **(rights or {})}
        report = self.examine(rights, **{**answers, **more})
        return next((entry for entry in report["guests"] if entry["id"] == 100), None)

    def test_a_disk_that_is_only_named_in_a_text(self):
        """The notes of a guest can be anything. Only a setting for a disk uses one."""
        name = "b:100/vm-100-disk-0.qcow2"
        config = "/nodes/two/qemu/101/config"
        for key, value, count in (
            ("description", name, 1), ("description", f"file={name}", 1),
            ("description", f"{name}, an old disk", 1), ("tags", name, 1), ("name", name, 1),
            ("scsi1", f"{name},size=8G", 0), ("unused3", name, 0), ("efidisk0", name, 0),
            ("tpmstate0", f"file={name}", 0), ("vmstate", name, 0),
        ):
            found = self.unseen([{"volid": name}], **{config: {key: value}})
            self.assertEqual(len(found["ways"]) if found else 0, count, (key, value))

    def test_a_disk_opens_the_next_guest(self):
        """The first guest has only a disk of node one in common with the others."""
        disk = {number: {"scsi0": f"{store}:vm-{number}-disk-0,size=8G", "ostype": "win11"}
                for number, store in ((100, "far"), (101, "far"), (102, "near"))}
        disk[100]["agent"] = 1
        far = {"storage": "far", "type": "nfs", "content": "images", "shared": 1}
        near = {"storage": "near", "type": "lvm", "content": "images"}
        mine = ["VM.Audit", "VM.Config.Disk", "VM.PowerMgmt"]

        def look(first, mine=mine):
            rights = {"/vms/100": [*mine, *first], "/vms/101": mine, "/vms/102": mine,
                      "/storage/far": WHOLE_STORAGE, "/storage/near": WHOLE_STORAGE}
            fake = Fake(rights, answers={
                "/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
                "/cluster/resources": [guest(n, node="one" if n == 100 else "two") for n in disk],
                "/nodes/one/storage": [far], "/nodes/two/storage": [far, near],
                "/nodes/one/qemu/100/config": disk[100],
                **{f"/nodes/two/qemu/{n}/config": disk[n] for n in (101, 102)}})
            return [entry["ways"] for entry in quenvelt.examine(fake, "bob@pve")["guests"]]

        found = look([AGENT_RIGHT])
        want = "stop it, attach its disk to guest {} and open it there"
        self.assertEqual([how(ways) for ways in found[1:]],
                         [[want.format(100)], [want.format(101)]])
        self.assertIn("if it gets into guest 101", found[2][0]["only"])
        self.assertIn("VM.PowerMgmt on guest 101", found[2][0]["needs"][-1])
        self.assertIn(f"VM.Config.Disk, {AGENT_RIGHT} on guest 100", found[2][0]["needs"])
        self.assertEqual(look([]), [[], [], []])
        # Two guests are never the way into each other.
        found = look(["VM.Console"])
        self.assertNotIn("101", str(found[0]))
        self.assertNotIn("102", str(found[1]))

    def test_a_template_is_never_stopped(self):
        """If the server does not list it, only its disk or its backup says what it is."""
        disk = {"volid": "b:100/base-100-disk-0.qcow2"}
        found = self.unseen([disk], rights={"/vms/100": ["VM.PowerMgmt"]})["ways"]
        self.assertEqual(how(found), ["attach its disk read-only to guest 101 and open it there"])
        self.assertNotIn("VM.PowerMgmt", found[0]["needs"])
        disk = {"volid": "b:100/vm-100-disk-0.qcow2"}
        found = self.unseen([disk], rights={"/vms/100": ["VM.PowerMgmt"]})["ways"]
        self.assertEqual(how(found), ["stop it, attach its disk to guest 101 and open it there"])
        self.assertIn("VM.PowerMgmt", found[0]["needs"])

    def test_the_same_number_on_two_nodes(self):
        """The disks of one number may be from other guests, so each has a place of its own."""
        a, b = ({"volid": f"{name}:100/vm-100-disk-0.qcow2"} for name in "ab")
        want = "attach its disk{} read-only to guest 101 and open it there"
        alone = self.unseen([b])
        self.assertEqual(how(alone["ways"]), [want.format("")])
        named = want.format(" vm-100-disk-0.qcow2 on node {}")
        for node, storage in (("two", "b"), ("one", "a")):
            for items in ([a, b], [b, a]):
                found = self.unseen(items, node)["ways"]
                self.assertEqual(how(found), [named.format(node)])
                self.assertIn(f"Datastore.Allocate on /storage/{storage}", found[0]["needs"])
                self.assertEqual(found[0]["only"], quenvelt.ENCRYPTED)
        self.assertIsNone(self.unseen([b], "one"))
        self.assertIsNone(self.unseen([a], "two"))
        # One of them was a container, whose folder a machine cannot use.
        folder = {"volid": "a:subvol-100-disk-0", "content": "rootdir"}
        for node, count in (("two", 1), ("one", 0)):
            for items in ([folder, b], [b, folder]):
                found = self.unseen(items, node)
                self.assertEqual(len(found["ways"]) if found else 0, count)
        # If nobody has the number, nobody uses the disks.
        left = self.unseen([a, b], **{"/cluster/nextid": "100"})
        self.assertEqual(left["status"], "deleted")
        self.assertEqual(left["ways"][0]["only"], quenvelt.ENCRYPTED)
        self.assertTrue(left["ways"][0]["reads"])

    def test_copy_the_disk_of_a_guest_that_it_does_not_see(self):
        """This only works on the node where the guest is, and nobody says which one it is."""
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        b = {"volid": "b:100/vm-100-disk-0.qcow2"}
        clone = {"/vms/100": ["VM.Clone"], "/vms/101": ["VM.Audit"], "/vms": new}
        given = {"rights": clone, "new": new}
        found = self.unseen([b], shared=1, **given)["ways"]
        self.assertEqual(how(found), ["start a copy of its disk as a new guest and open that"])
        self.assertIn("if the guest is on node two", found[0]["only"])
        self.assertEqual(found[0]["needs"][:2],
                         ["VM.Clone", "Datastore.AllocateSpace on /storage/disks"])
        # Without a guest, there are no settings to copy it from.
        found = self.unseen([b], shared=1, **given, **{"/cluster/nextid": "100"})["ways"]
        self.assertEqual(how(found), ["start its disk as a new guest and open that"])
        self.assertNotIn("once it is off", found[0]["only"])
        # With one node, it is there.
        listed = [{**b, "volid": "disks:100/vm-100-disk-0.qcow2", "vmid": 100,
                   "content": "images"}]
        rights = {"/vms/100": ["VM.Clone"], "/vms/101": ["VM.Audit", ADMIN],
                  "/storage/disks": [*WHOLE_STORAGE, *SPACE]}
        report = self.examine(rights, **{"/cluster/resources": [guest(101)], self.LISTED: listed})
        found = next(entry for entry in report["guests"] if entry["id"] == 100)["ways"]
        self.assertEqual(how(found), ["attach its disk read-only to guest 101 and open it there"])
        self.assertEqual(found[0]["only"], quenvelt.ENCRYPTED)

    def test_guests_that_it_does_not_see(self):
        """Whoever may do everything in a storage can use every disk there."""
        listed = [
            {"volid": "disks:vm-300-disk-0", "vmid": 300, "content": "images"},
            {"volid": "disks:vm-101-disk-0", "vmid": 101, "content": "images"},
            {"volid": "disks:subvol-301-disk-0", "vmid": 301, "content": "rootdir"},
            {"volid": "disks:iso/x.iso", "content": "iso"},
        ]
        rights = {"/vms/101": ["VM.Audit", ADMIN], "/storage/disks": WHOLE_STORAGE}
        only = {"/cluster/resources": [guest(101)], self.LISTED: listed}
        report = self.examine(rights, store={"type": "lvmthin"}, **only)
        self.assertEqual([entry["id"] for entry in report["guests"]], [101, 300])
        self.assertEqual(report["guests"][1]["visible"], False)
        self.assertEqual(how(report["guests"][1]["ways"]),
                         ["attach its disk read-only to guest 101 and open it there"])
        self.assertTrue(report["guests"][1]["ways"][0]["reads"])
        # A container cannot do that while another node uses it, and nobody says if one does.
        found = self.examine(rights, kinds=("qemu", "lxc"), store={"type": "nfs", "shared": 1},
                             **{"/cluster/resources": [guest(101, "lxc")], self.LISTED: [
                                 {**listed[0], "content": "rootdir"}]})["guests"][1]["ways"]
        self.assertIn("once it is off", found[0]["only"])
        # Without a guest that it controls, this is only a note.
        rights["/vms/101"] = ["VM.Audit", "VM.Config.Disk"]
        report = self.examine(rights, **only)
        self.assertEqual([entry["id"] for entry in report["guests"]], [101])
        self.assertEqual(report["notes"], [self.NOTE.format("101", "300", "Datastore.Allocate")])
        rights["/storage/disks"] = [*SPACE, AUDIT]
        self.assertEqual(self.examine(rights, **only)["notes"], [])
        rights["/storage/disks"] = WHOLE_STORAGE
        only[self.LISTED] = quenvelt.Refused(500, "broken")
        self.assertIn("could not be listed", self.examine(rights, **only)["notes"][0])

    def test_owner_of(self):
        """Files belong to the guest of their folder. Elsewhere, the name says it."""
        for volume, owner, base in (
            ("a:100/vm-100-disk-0.qcow2", 100, False),
            ("a:100/vm-100-disk-vm-101-0.qcow2", 100, False),
            ("a:100/imported.qcow2", 100, False),
            ("a:100/base-100-disk-0.qcow2", 100, True),
            ("a:100/base-100-disk-0.qcow2/101/vm-101-disk-0.qcow2", 101, False),
            ("a:100/base-100-disk-0.raw/101/imported.vm-102-x.qcow2", 101, False),
            ("a:101/subvol-101-disk-0.subvol", 101, False),
            ("a:vm-100-disk-0", 100, False),  # LVM, ZFS and RBD
            ("a:vm-100-of-vm-101-disk", 100, False),
            ("a:vm-100-disk-0.qcow2", 100, False),
            ("a:base-100-disk-0", 100, True),
            ("a:base-100-disk-0/vm-101-disk-0", 101, False),
            ("a:basevol-100-disk-0/subvol-101-disk-0", 101, False),
            ("a:basevol-100-disk-0", 100, True),
            ("a:0.0.0.scsi-vm-100-disk-0", None, False),  # iSCSI
            ("a:lun3", None, False),
            ("a:nvme-vm-100-disk", None, False),
            ("a:ha-datacenter/ds/vm-100-disk-0.vmdk", None, False),  # ESXi
            ("a:iso/vm-100-disk-0.iso", None, False),
        ):
            self.assertEqual(quenvelt.owner_of(volume), owner, volume)
            self.assertEqual(quenvelt.is_base(volume), base, volume)

    def test_the_name_of_a_file_does_not_say_whose_it_is(self):
        rights = {"/vms/100": ["VM.Audit"], "/vms/101": ["VM.Audit", ADMIN],
                  "/storage/disks": [AUDIT]}
        for file, owner in (("100/vm-100-disk-vm-101-0.qcow2", 100), ("100/imported.qcow2", 100),
                            ("101/vm-100-disk-0.qcow2", 101),
                            ("100/base-100-disk-0.raw/101/vm-100-x.qcow2", 101)):
            for number in (100, 101, 102):
                mine = {**rights, "/vms/102": ["VM.Audit"]}
                mine[f"/vms/{number}"] = [*mine[f"/vms/{number}"], "VM.Config.Disk"]
                if number == 100:
                    mine["/vms/101"] = ["VM.Audit"]
                report = self.examine(
                    {**mine, "/vms/103": ["VM.Audit", ADMIN]}, "stopped",
                    config={"scsi0": f"disks:{file}"},
                    **{"/cluster/resources": [guest(100, status="stopped"), guest(101),
                                              guest(102), guest(103)],
                       "/nodes/one/qemu/102/config": {}, "/nodes/one/qemu/103/config": {}})
                ways = report["guests"][0]["ways"]
                may = owner == number or owner == 101 and number != 100
                self.assertEqual(len(ways), int(may), (file, number))

    def test_copy_a_disk_that_belongs_to_another_guest(self):
        """The server asks for the right on the owner, who has to be on the same node."""
        config = {"scsi0": "disks:102/vm-102-disk-0.qcow2"}
        more = {"/cluster/resources": [guest(100), guest(101), guest(102)],
                "/nodes/one/qemu/102/config": {}}
        want = "copy its disk to guest 101 and open it there"
        for mine, rights, count in (((), ["VM.Audit", "VM.Clone"], 1), ((), ["VM.Audit"], 0),
                                    (["VM.Clone"], ["VM.Audit"], 0)):
            found = self.ways(*mine, storage=SPACE, config=config,
                              rights={"/vms/102": rights}, **more)
            self.assertEqual(how(found), [want] * count)
        self.assertEqual(found, [])
        rights = {"/vms/102": ["VM.Audit", "VM.Clone"]}
        found = self.ways(storage=SPACE, config=config, rights=rights, **more)
        self.assertIn("VM.Clone on guest 102", found[0]["needs"])
        more["/cluster/resources"][2] = guest(102, node="two")
        more.update({"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/storage": [DISKS],
                     "/nodes/two/network": [], "/nodes/two/qemu/102/config": {}})
        self.assertEqual(self.ways(storage=SPACE, config=config, rights=rights, **more), [])

    def test_disks_that_no_guest_uses(self):
        """To see the settings of a guest does not hide the disks that it still has."""
        want = "attach its disk{} to guest 101 and open it there"
        used = want.replace("{}", "{} read-only")
        old = {"volid": "disks:vm-100-disk-7", "vmid": 100, "content": "images"}
        given = {"config": {"unused0": old["volid"]}, "store": {"type": "nfs"}}
        now = self.ways(**given)
        self.assertEqual(how(now), [used.format(""), want.format(" unused0")])
        self.assertEqual(now[0]["only"], quenvelt.ENCRYPTED)
        self.assertEqual(now[1]["only"], quenvelt.ENCRYPTED)  # nothing has it open
        self.assertTrue(now[1]["reads"])
        # It never has to stop the guest for one of these, and does not get into the guest.
        found = self.ways("VM.PowerMgmt", config={"scsi0": "none", **given["config"]})
        self.assertEqual(how(found), [want.format(" unused0")])
        self.assertTrue(found[0]["reads"])
        # The settings do not have it, but the storage does.
        found = self.ways(store={"type": "nfs"}, **{self.LISTED: [old]})
        self.assertEqual(how(found), [used.format(""), want.format(" vm-100-disk-7")])
        # The storage lists the same disks as the settings.
        same = [{**old, "volid": f"disks:vm-100-disk-{n}"} for n in (0, 7)]
        self.assertEqual(self.ways(**given, **{self.LISTED: same}), now)
        # Several of them
        many = {"unused0": "disks:vm-100-disk-8", "unused1": old["volid"]}
        found = self.ways(config=many, store={"type": "nfs"}, **{self.LISTED: same})
        self.assertEqual(how(found), [used.format(""), want.format(" unused0")])
        # Another guest uses it.
        config = {"scsi0": "disks:vm-101-disk-0", "scsi1": old["volid"]}
        found = self.ways(store={"type": "nfs"}, **{self.LISTED: [old],
                                                    "/nodes/one/qemu/101/config": config})
        self.assertEqual(how(found), [used.format("")])
        # A container
        found = self.ways(kinds=("lxc", "lxc"), config=given["config"])
        self.assertEqual(how(found), [want.format(""), want.format(" unused0")])
        self.assertNotIn("reads", found[0])
        self.assertTrue(found[1]["reads"])
        # Without rights on it
        for storage in ((), [AUDIT], SPACE):
            self.assertEqual(self.ways(storage=storage, **given), [])

    def test_what_is_no_disk(self):
        for item in ({"volid": "disks:vm-100-state-before"}, {"volid": "disks:vm-100-cloudinit"},
                     {"volid": "disks:100/vm-100-cloudinit.qcow2"},
                     {"volid": "disks:vm-100-disk-1", "vmid": None},
                     {"volid": "disks:vm-100-disk-1", "content": "iso"}):
            listed = {self.LISTED: [{"vmid": 100, "content": "images", **item}]}
            self.assertEqual(self.ways(config={"scsi0": "none"}, **listed), [], item)

    def test_a_disk_does_not_help_if_it_has_a_better_way(self):
        """The best one of its other ways counts, not the last one."""
        mine = ["VM.Audit", "VM.Console", "VM.PowerMgmt"]
        found = []
        for more in ([], ["VM.Config.Cloudinit"]):
            report = self.examine(
                {"/vms/100": mine + more, "/vms/101": ["VM.Audit", ADMIN],
                 "/storage/disks": WHOLE_STORAGE},
                **{"/nodes/one/qemu/100/config": {
                    "ostype": "win11", "scsi0": "disks:vm-100-disk-0",
                    "ide2": "disks:vm-100-cloudinit,media=cdrom"}})
            found.append(how(report["guests"][0]["ways"]))
        disk = "stop it, attach its disk to guest 101 and open it there"
        self.assertIn(disk, found[0])
        self.assertNotIn(disk, found[1])
        self.assertTrue(found[1])

    def test_disks_of_a_guest_that_it_can_give_itself(self):
        """Permissions.Modify is enough on both guests, it can give itself the right to disks."""
        listed = {self.LISTED: [{"vmid": 100, "content": "images", "volid": "disks:vm-100-disk-1"}]}
        disk = "VM.Config.Disk"
        start = "start its disk as the new guest 100 and open that"  # nobody has this number now
        attach = "attach its disk to guest 101 and open it there"
        for owner, helper, want in (
            (ADMIN, ADMIN, start), (disk, ADMIN, attach), (ADMIN, disk, start),
            ("VM.Audit", ADMIN, None), (ADMIN, "VM.Audit", start), (disk, "VM.Audit", None),
        ):
            mine = [helper, "VM.Audit", "VM.PowerMgmt", AGENT_RIGHT]
            report = self.examine(
                {"/vms/100": [owner], "/vms/101": mine, "/storage/disks": [AUDIT]},
                **{**listed, "/cluster/resources": [guest(101)], "/cluster/nextid": "100",
                   "/nodes/one/qemu/101/config": {"agent": 1, "ostype": "l26"}})
            found = [entry["ways"] for entry in report["guests"] if entry["id"] == 100]
            told = how(found[0]) if found else []
            self.assertEqual(told, [want] if want else [], (owner, helper))

    def test_a_folder_with_zeros_in_front(self):
        """The server asks for a right on /vms/00100 then, and nobody can have an entry there."""
        mine = [ADMIN, "VM.Audit", "VM.PowerMgmt", AGENT_RIGHT]
        for folder, new, want in (("100", [], "VM.Config.Disk"), ("00100", [], None),
                                  ("00100", ["VM.Config.Disk"], "VM.Config.Disk on /vms/00100")):
            volume = f"disks:{folder}/vm-100-disk-0.qcow2"
            report = self.examine(
                {"/vms/100": ["VM.Config.Disk"], "/vms/101": mine, "/storage/disks": [AUDIT]},
                new=new, **{
                    self.LISTED: [{"vmid": folder, "content": "images", "volid": volume}],
                    "/cluster/resources": [guest(101)],
                    "/nodes/one/qemu/101/config": {"agent": 1, "ostype": "l26"}})
            found = [step for entry in report["guests"] if entry["id"] == 100
                     for step in entry["ways"]]
            self.assertEqual([step["needs"][0] for step in found], [want] if want else [], folder)

    def test_what_it_takes_to_get_into_the_other_guest(self):
        """In the entry of the guest with the disk, "on it" would be the wrong guest."""
        saved = "agent: 1\nostype: l26\nscsi0: disks:vm-101-disk-0,size=8G\n"
        mine = ["VM.Audit", "VM.Backup", "VM.Config.Disk", "VM.PowerMgmt", AGENT_RIGHT]
        report = self.examine(
            {"/vms/100": ["VM.Audit", "VM.Config.Disk"], "/vms/101": mine,
             "/storage/disks": [*SPACE, AUDIT], "/storage/bk": SPACE},
            more=[BACKUPS], status="stopped", **{
                "/nodes/one/storage/bk/content?backup": [backup(101, 1)],
                "/nodes/one/vzdump/extractconfig": saved})
        needs = [need for step in report["guests"][0]["ways"] for need in step["needs"]]
        self.assertIn(f"VM.PowerMgmt, {AGENT_RIGHT} on guest 101", needs)
        self.assertEqual([need for need in needs if need.endswith(" on it")], [])

    def test_a_small_disk(self):
        """It may only have the settings of the firmware, but nobody says so."""
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        small = {"vmid": 100, "content": "images", "volid": "disks:vm-100-disk-0"}
        large = {**small, "volid": "disks:vm-100-disk-1", "size": 5 << 20}
        for kind in ("qemu", "lxc"):
            for size, count in ((540672, 1), (4 << 20, 1), ((4 << 20) + 1, 0), (None, 0)):
                items = [{**small, "size": size, "volid": f"disks:{name}",
                          "content": "images" if kind == "qemu" else "rootdir"}
                         for name in ("vm-100-disk-0",)]
                found = self.ways(config={"scsi0": "none"}, kinds=(kind, kind),
                                  **{self.LISTED: items})
                self.assertEqual(len(found), 1, (kind, size))
                told = quenvelt.FIRMWARE in found[0].get("only", "")
                self.assertEqual(told, bool(count) and kind == "qemu", (kind, size))
        # No system starts from it, and it changes nothing for the large one.
        for mine in (["VM.Audit"], ["VM.Audit", ADMIN]):
            unseen = {"/vms/101": mine, "/storage/disks": WHOLE_STORAGE + SPACE}
            found = []
            for items in ([large], [large, {**small, "size": 540672}],
                          [{**small, "size": 540672}]):
                report = self.examine(unseen, new=new, **{
                    self.LISTED: items, "/cluster/resources": [guest(101)]})
                found.append([entry["ways"] for entry in report["guests"] if entry["id"] == 100])
            self.assertEqual(found[1], found[0])
            self.assertEqual(len(found[0]), 1)
            told = [how(ways) for ways in found[2]]
            self.assertFalse([line for line in told if any(
                re.search(r"\bstart (a copy of )?its disk", words) for words in line)])

    def test_start_a_disk_that_no_guest_uses(self):
        """An old system may still be on it."""
        new = ["VM.Allocate", "VM.Config.Disk", "VM.PowerMgmt", "VM.Console"]
        given = {"config": {"scsi0": "none", "unused0": "disks:vm-100-disk-7"}, "new": new,
                 "on": ()}
        found = self.ways("VM.PowerMgmt", **given)
        self.assertEqual(how(found), ["start its disk unused0 as a new guest and open that"])
        self.assertIn("if a system is on it", found[0]["only"])
        self.assertNotIn("VM.PowerMgmt", found[0]["needs"])
        self.assertTrue(found[0]["reads"])
        found = self.ways(**{**given, "config": {"scsi0": "disks:vm-100-disk-0"}}, status="stopped")
        self.assertNotIn("if a system is on it", found[0]["only"])

    def test_turn_a_template_back(self):
        """Its disks are read-only. ZFS starts a guest from one of these, a file does not."""
        first = "turn it back into a normal guest, start it and "
        run = "run commands or set a password as root or SYSTEM with the guest agent"
        zfs, other = {**DISKS, "type": "zfspool"}, {**DISKS, "storage": "files", "type": "dir"}

        def ways(*mine, kind="qemu", config=None, version="9.3.1", stores=(zfs, other), **more):
            config = config or {"agent": 1, "scsi0": "disks:base-100-disk-0"}
            template = {**guest(100, kind, status="stopped"), "template": 1}
            answers = {"/cluster/resources": [template],
                       f"/nodes/one/{kind}/100/config": {"template": 1, **config},
                       "/nodes/one/storage": list(stores), "/version": {"version": version}, **more}
            rights = {"/vms/100": ["VM.Audit", *mine], "/storage/disks": [AUDIT],
                      "/storage/files": [AUDIT], "/nodes/one": ["Sys.Audit"]}
            return quenvelt.examine(Fake(rights, answers=answers), "bob@pve")["guests"][0]["ways"]

        mine = ["VM.Allocate", "VM.Config.Memory", "VM.PowerMgmt", AGENT_RIGHT]
        clones, only = "if it has no linked clones", "if the agent runs in the guest and allows it"
        found = ways(*mine)
        self.assertEqual(how(found), [first + run])
        self.assertEqual(found[0]["needs"], mine)
        since = "with qemu-server 9.2.25 or later"
        self.assertEqual(found[0]["only"], f"{clones} and {since} and {only}")
        for missing in mine:
            self.assertEqual(ways(*(right for right in mine if right != missing)), [])
        # Any right to change settings counts, and one that it needs anyway is best.
        found = ways("VM.Config.CDROM", "VM.Config.Disk", *mine)
        self.assertEqual(found[0]["needs"][:2], ["VM.Allocate", "VM.Config.Disk"])
        # One of these is enough, and here the way itself takes one.
        config = {"scsi0": "disks:base-100-disk-0", "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        found = ways("VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit", "VM.Config.Disk",
                     config=config)
        self.assertEqual([step["needs"] for step in found if "cloud-init" in step["how"]],
                         [["VM.Allocate", "VM.PowerMgmt", "VM.Config.Cloudinit"]])
        # Version 8 asks for another right.
        old = ["VM.Config.Options", "VM.PowerMgmt", "VM.Monitor"]
        found = ways(*old, version="8.4.1")
        self.assertEqual(found[0]["needs"], old)
        self.assertEqual(found[0]["only"], only)
        self.assertEqual(ways("VM.Allocate", *old[1:], version="8.4.1"), [])
        # So does version 9 up to one of its packages. Only from then on, it looks for clones.
        old[2:] = [AGENT_RIGHT]
        for package, rights, others, both in (
            ("9.2.24", old, mine, only),
            ("9.2.25", mine, old, f"{clones} and {only}"),
        ):
            listed = {"/nodes/one/apt/versions": [
                {"Package": "qemu-server", "OldVersion": package}]}
            found = ways(*rights, **listed)
            self.assertEqual(found[0]["needs"], rights)
            self.assertEqual(found[0]["only"], both)
            self.assertEqual(ways(*others, **listed), [])
        self.assertIn(clones, ways(*mine, version="10.0.1")[0]["only"])
        self.assertEqual(ways(*old, version="10.0.1"), [])
        # If nobody knows how old it is, both together are enough in any case.
        found = ways("VM.Config.Options", *mine)
        self.assertEqual(found[0]["needs"], ["VM.Config.Options", mine[0], *mine[2:]])
        self.assertEqual(found[0]["only"], f"{clones} and {only}")
        self.assertEqual(
            ways(*old)[0]["only"], f"{clones} and with qemu-server older than 9.2.25 and {only}"
        )
        # Every disk counts, but not one that it does not use, nor a CD.
        for more, count in (({"scsi1": "files:100/base-100-disk-1.raw"}, 0),
                            ({"efidisk0": "files:100/base-100-disk-1.raw"}, 0),
                            ({"tpmstate0": "files:100/base-100-disk-1.raw"}, 0),
                            ({"scsi1": "hidden:base-100-disk-1"}, 1),
                            ({"scsi0": "none"}, 0), ({"scsi1": "/dev/sdb"}, 1),
                            ({"efidisk0": "disks:base-100-disk-1"}, 1),
                            ({"unused0": "files:100/vm-100-disk-1.raw"}, 1),
                            ({"ide2": "files:iso/x.iso,media=cdrom"}, 1)):
            config = {"agent": 1, "scsi0": "disks:base-100-disk-0", **more}
            found = ways(*mine, config=config)
            self.assertEqual(len(found), count, more)
            self.assertEqual("ZFS" in str(found), "hidden" in str(more))
        found = ways(*mine, stores=())  # an account with rights on guests only
        self.assertTrue(found[0]["only"].startswith(
            "if the storage disks, which it may not list, is one with ZFS or Ceph RBD and "))
        self.assertEqual(ways(*mine, stores=[{**zfs, "type": "lvmthin"}]), [])
        # A container
        found = ways("VM.Config.Options", "VM.PowerMgmt", "VM.Console", kind="lxc", config={
            "rootfs": "disks:basevol-100-disk-0", "cmode": "shell"})
        self.assertTrue(found[0]["how"].startswith(first))
        self.assertNotIn("only", found[0])
        # A guest that is none, one that it cannot read, and one that is gone
        plain = {"/cluster/resources": [guest(100, status="stopped")],
                 "/nodes/one/qemu/100/config": {"agent": 0, "scsi0": "disks:vm-100-disk-0"}}
        self.assertEqual(ways(*mine, **plain), [])
        plain = {"/nodes/one/qemu/100/config": quenvelt.Refused(500, "no")}
        self.assertEqual(ways(*mine, **plain), [])
        # Only to read files is no reason to change it.
        self.assertEqual(ways(*mine[:2], "VM.GuestAgent.FileRead"), [])

    def test_which_storage_can_write_to_the_disk_of_a_template(self):
        """The server marks a file as fixed and a thin volume as read-only, but nothing else."""
        turned = "turn it back into a normal guest, "
        run = "start it and open its console, which is a root shell"
        agent = "start it and run commands or set a password as root or SYSTEM with the guest agent"
        disk, space = "VM.Config.Disk", "Datastore.AllocateSpace"
        full = {"content": "images,rootdir"}

        def ways(name, *mine, kind="qemu", rights=(AUDIT,), more=(), version="9.3.1", **config):
            stores = [{**DISKS, **full, "type": name}, *more]
            power = {"qemu": ["VM.Allocate", "VM.Config.CPU", AGENT_RIGHT],
                     "lxc": ["VM.Config.Options", "VM.Console"]}[kind]
            if not config:
                config = {"qemu": {"agent": 1, "scsi0": "disks:base-100-disk-0"},
                          "lxc": {"rootfs": "disks:base-100-disk-0", "cmode": "shell"}}[kind]
            listed = [{"Package": "qemu-server", "OldVersion": "9.2.26"}]
            answers = {"/cluster/resources": [{**guest(100, kind, status="stopped"),
                                               "template": 1}],
                       f"/nodes/one/{kind}/100/config": {"template": 1, **config},
                       "/nodes/one/storage": stores, "/version": {"version": version},
                       "/nodes/one/apt/versions": listed}
            allowed = {"/vms/100": ["VM.Audit", "VM.PowerMgmt", *power, *mine],
                       "/storage/disks": [*rights], "/nodes/one": ["Sys.Audit"],
                       **{f"/storage/{entry['storage']}": [AUDIT, space] for entry in more}}
            found = quenvelt.examine(Fake(allowed, answers=answers), "bob@pve")
            return found["guests"][0]["ways"]

        clones, only = "if it has no linked clones", "if the agent runs in the guest and allows it"
        lets = "if the storage disks lets root write to the disk of a template"
        for name, as_it_is in (("zfspool", ""), ("zfs", ""), ("rbd", ""), ("dir", None),
                               ("btrfs", None), ("lvmthin", None), ("nfs", f"{lets} and "),
                               ("cifs", f"{lets} and "), ("cephfs", f"{lets} and "),
                               ("glusterfs", f"{lets} and ")):
            found = ways(name)
            self.assertEqual(how(found), [turned + agent] * (as_it_is is not None), name)
            for step in found:
                self.assertEqual(step["only"], f"{as_it_is}{clones} and {only}")
            # It can also move the disk, but only to another storage or to another format.
            self.assertEqual(how(ways(name, disk)), how(found))
            self.assertEqual(ways(name, rights=[AUDIT, space]), found)
            moves = [f"{turned}move its disk, {agent}"]
            files = name in ("dir", "btrfs", "nfs", "cifs", "cephfs", "glusterfs")
            want = [turned + agent] if as_it_is == "" else moves if files else []
            found = ways(name, disk, rights=[AUDIT, space])
            self.assertEqual(how(found), want, name)
            other = {**DISKS, **full, "storage": "other", "type": "lvmthin"}
            found = ways(name, disk, more=[other])
            self.assertEqual(how(found), [turned + agent] if as_it_is == "" else moves, name)
            if as_it_is != "":
                self.assertEqual(found[0]["only"], f"{clones} and {only}")
                self.assertEqual(found[0]["needs"], [
                    "VM.Allocate", disk, f"{space} on /storage/other", "VM.PowerMgmt",
                    AGENT_RIGHT])
            for wrong in ({"content": "iso"}, {"type": "nvmeof"}, {"active": 0}):
                self.assertEqual(how(ways(name, disk, more=[{**other, **wrong}])),
                                 how(ways(name)), (name, wrong))
            # A container starts only in a folder of ZFS, but it can move its disk to where it is.
            as_it_is = name == "zfspool"
            self.assertEqual(how(ways(name, kind="lxc")), [turned + run] * as_it_is, name)
            found = ways(name, disk, kind="lxc", rights=[AUDIT, space])
            moves = f"{turned}{'' if as_it_is else 'move its disk, '}{run}"
            self.assertEqual(how(found), [moves], name)
            self.assertNotIn("only", found[0])
        # A storage can be for the disks of one kind only.
        for kind, good, bad in (("qemu", "images", "rootdir"), ("lxc", "rootdir", "images")):
            for content, count in ((good, 1), (bad, 0)):
                other = {**DISKS, "storage": "other", "type": "lvmthin", "content": content}
                self.assertEqual(len(ways("dir", disk, kind=kind, more=[other])), count, kind)
        # Every disk counts for a virtual machine, only the first one for a container.
        both = {"agent": 1, "scsi0": "disks:base-100-disk-0", "scsi1": "disks:base-100-disk-1"}
        found = ways("dir", disk, rights=[AUDIT, space], **both)
        self.assertEqual(how(found), [f"{turned}move its disks, {agent}"])
        self.assertEqual(found[0]["needs"].count(f"{space} on /storage/disks"), 1)
        thin = {**DISKS, "storage": "thin", "type": "lvmthin"}
        both["scsi1"] = "thin:base-100-disk-1"
        found = ways("zfspool", disk, rights=[AUDIT, space], more=[thin], **both)
        self.assertEqual(how(found), [f"{turned}move its disk, {agent}"])
        self.assertIn(f"{space} on /storage/disks", found[0]["needs"])
        both["scsi0"] = "disks:100/base-100-disk-0.raw"  # that one has nowhere to go
        self.assertEqual(ways("zfspool", disk, more=[thin], **both), [])
        both["scsi1"] = "disks:vm-100-disk-1"  # and this one was never fixed
        both["scsi0"] = "disks:vm-100-disk-0"
        self.assertEqual(how(ways("lvm", **both)), [turned + agent])
        root = {"rootfs": "disks:basevol-100-disk-0", "mp0": "thin:base-100-disk-1,mp=/x",
                "cmode": "shell"}
        self.assertEqual(how(ways("zfspool", kind="lxc", more=[thin], **root)), [turned + run])
        # The server moves no disk of a protected container, but it may switch that off.
        root = {"rootfs": "disks:base-100-disk-0", "protection": 1, "cmode": "shell"}
        self.assertEqual(
            how(ways("dir", disk, kind="lxc", rights=[AUDIT, space], **root)),
            ["turn it back into a normal guest without protection, move its disk, " + run])
        hidden = "if the storage disks, which it may not list, is one with ZFS"
        found = ways("dir", kind="lxc", rights=())
        self.assertEqual((how(found), found[0]["only"]), ([turned + run], hidden))

    def test_write_to_the_disk_of_a_template_from_another_guest(self):
        """Where the storage lets it, a new guest can also start from that disk."""
        for name, opens in (("zfspool", True), ("rbd", True), ("zfs", True), ("lvmthin", False),
                            ("dir", False), ("nfs", False), ("lvm", True)):
            volume = "disks:vm-100-disk-0" if name == "lvm" else "disks:base-100-disk-0"
            given = {"/cluster/resources": [{**guest(100, status="stopped"), "template": 1},
                                            guest(101)],
                     "status": "stopped", "config": {"scsi0": volume, "template": 1},
                     "/nodes/one/storage": [{**DISKS, "type": name}]}
            found = self.ways(storage=WHOLE_STORAGE, **given)
            self.assertEqual(how(found), [
                f"attach its disk{'' if opens else ' read-only'} to guest 101 and open it there"])
            self.assertTrue(found[0]["reads"])  # it does not run, so there is nothing to take over
            self.assertNotIn("VM.PowerMgmt", found[0]["needs"])
            found = self.ways(storage=WHOLE_STORAGE, new=["VM.Allocate", ADMIN], **given)
            self.assertEqual("start its disk as a new guest and open that" in how(found), opens)
        # A container never gets one of these as a disk of its own, but the folders of ZFS.
        for name, volume, count in (("rbd", "base-100-disk-0", 0),
                                    ("zfspool", "basevol-100-disk-0", 1)):
            given = {"/cluster/resources": [{**guest(100, "lxc", status="stopped"), "template": 1},
                                            guest(101, "lxc")],
                     "status": "stopped", "config": {"rootfs": f"disks:{volume}"},
                     "/nodes/one/storage": [{**DISKS, "type": name}]}
            found = self.ways(kinds=("lxc", "lxc"), storage=WHOLE_STORAGE, **given)
            self.assertEqual(len(found), count, name)

    def test_the_rights_to_get_into_the_other_guest(self):
        """Without these, nobody opens the disk there."""
        disk, power = "VM.Config.Disk", "VM.PowerMgmt"
        whole = "Datastore.Allocate on /storage/disks"
        for mine, config, needs in (
            ([AGENT_RIGHT], {"agent": 1}, [AGENT_RIGHT]),
            (["VM.Config.Cloudinit", power], {"ide2": "disks:vm-101-cloudinit,media=cdrom"},
             ["VM.Config.Cloudinit", power]),
            (["VM.Console", power], {}, ["VM.Console", power]),
            ([ADMIN], {}, None),
        ):
            more = {"/nodes/one/qemu/101/config": {"scsi0": "disks:vm-101-disk-0", **config}}
            found = self.ways(on=[disk, *mine], status="stopped", **more)
            self.assertEqual(how(found), ["attach its disk to guest 101 and open it there"])
            want = f"{ADMIN} on guest 101"
            if needs:
                self.assertEqual(found[0]["needs"][0], whole)
                want = f"{', '.join([disk, *needs])} on guest 101"
            self.assertEqual(found[0]["needs"][-1], want)
            for missing in needs or ():  # and the program goes by them
                left = [right for right in mine if right != missing]
                for step in self.ways(on=[disk, *left], status="stopped", **more):
                    self.assertNotIn(missing, str(step["needs"]))
                    self.assertGreater(len(step["only"]), len(found[0]["only"]) - 1)
            # The same to copy the disk
            found = self.ways("VM.Clone", on=[disk, *mine], storage=SPACE, **more)
            self.assertEqual(how(found), ["copy its disk to guest 101 and open it there"])
            self.assertEqual(found[0]["needs"][-1], want)

    def test_a_copy_of_the_other_guest_does_not_have_the_disk(self):
        """It has to get into the guest that the disk is attached to."""
        new = ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]
        space = [AUDIT, *SPACE, "Datastore.Allocate"]
        more = {"/nodes/one/qemu/101/config": {"scsi0": "disks:vm-101-disk-0", "agent": 1},
                "/nodes/one/qemu/100/config": {"scsi0": "disks:vm-100-disk-0", "agent": 0},
                "/cluster/nextid": "900"}
        rights = {"/vms/100": ["VM.Audit"], "/vms/101": ["VM.Audit", "VM.Clone", "VM.Config.Disk"],
                  "/vms/900": [*new, "VM.Audit"], "/storage/disks": space}
        guests = self.examine(rights, **more)["guests"]
        ways = {entry["id"]: how(entry["ways"]) for entry in guests}
        self.assertEqual(ways[100], [])
        self.assertEqual(ways[101], ["clone it as the new guest 900 and open that"])
        self.assertNotIn("copy", guests[1]["ways"][0])  # this is only for the program itself

    def test_the_best_of_the_other_guests(self):
        """A disk that a container cannot wait for can still go into a virtual machine."""
        config = {"agent": 1, "scsi0": "disks:vm-102-disk-0"}
        store = {**DISKS, "type": "nfs", "shared": 1}
        more = {"/cluster/resources": [guest(100, "lxc"), guest(101, "lxc", node="two"),
                                       guest(102)],
                "/nodes/one/qemu/102/config": config, "/nodes/two/lxc/101/config": {},
                "/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
                "/nodes/one/storage": [store], "/nodes/two/storage": [store]}
        disk = "VM.Config.Disk"
        rights = {"/vms/102": ["VM.Audit", disk, AGENT_RIGHT]}
        found = self.ways(kinds=("lxc", "lxc"), rights=rights, **more)
        self.assertEqual(how(found), ["attach its disk read-only to guest 102 and open it there"])
        self.assertTrue(found[0]["reads"])
        found = self.ways("VM.PowerMgmt", kinds=("lxc", "lxc"), rights=rights, **more)
        self.assertEqual(how(found), ["stop it, attach its disk to guest 101 and open it there"])

    def test_the_disks_of_a_template(self):
        """Nothing can write to them, so nothing starts from them, but they can be read."""
        template = {**guest(100, status="stopped"), "template": 1}
        given = {"/cluster/resources": [template, guest(101)], "status": "stopped",
                 "config": {"scsi0": "disks:base-100-disk-0", "template": 1}}
        copies = "copy its disk to guest 101 and open it there"
        found = self.ways("VM.Clone", storage=SPACE, **given)
        self.assertEqual(how(found), [copies])
        self.assertTrue(found[0]["reads"])
        self.assertEqual(found[0]["needs"], [
            "VM.Clone", "Datastore.AllocateSpace on /storage/disks", f"{ADMIN} on guest 101"])
        self.assertEqual(self.ways(storage=SPACE, **given), [])
        self.assertEqual(self.ways("VM.Clone", storage=[AUDIT], **given), [])
        self.assertEqual(self.ways("VM.Clone", storage=SPACE, on=(), **given), [])
        attaches = "attach its disk read-only to guest 101 and open it there"
        disk, whole = "VM.Config.Disk", "Datastore.Allocate on /storage/disks"
        audit = "Datastore.Audit on /storage/disks"
        for mine, storage, power, needs in (([], WHOLE_STORAGE, [], [whole]),
                                            ([], WHOLE_STORAGE, ["VM.PowerMgmt"], [whole]),
                                            ([disk], [AUDIT], [], [disk, audit])):
            found = self.ways(*mine, *power, storage=storage, new=["VM.Allocate", ADMIN], **given)
            self.assertEqual(how(found), [attaches])
            self.assertTrue(found[0]["reads"])
            self.assertEqual(found[0]["needs"], [*needs, f"{ADMIN} on guest 101"])
        self.assertEqual(self.ways(storage=[AUDIT], **given), [])
        # Not to a container, and not the folder of one
        more = {**given, "/cluster/resources": [{**guest(100, "lxc"), "template": 1}, guest(101)]}
        for disk, count in (("base-100-disk-0", 1), ("100/base-100-disk-0.raw", 1),
                            ("basevol-100-disk-0", 0)):
            more["config"] = {"rootfs": f"disks:{disk}"}
            self.assertEqual(len(self.ways(kinds=("lxc", "qemu"), **more)), count, disk)
        more["/cluster/resources"][1] = guest(101, "lxc")
        self.assertEqual(self.ways(kinds=("lxc", "lxc"), **more), [])
        # A disk that it does not use any more is like all others.
        given["config"]["unused0"] = "disks:vm-100-disk-1"
        self.assertEqual(how(self.ways(**given)),
                         [attaches, "attach its disk unused0 to guest 101 and open it there"])
        # A template that it does not see
        listed = [{"volid": "disks:base-100-disk-0", "vmid": 100, "content": "images"}]
        rights = {"/vms/101": ["VM.Audit", ADMIN], "/storage/disks": [*WHOLE_STORAGE, *SPACE]}
        more = {"/cluster/resources": [guest(101)], self.LISTED: listed}
        self.assertEqual(how(self.examine(rights, **more)["guests"][0]["ways"]), [attaches])
        rights["/storage/disks"] = [AUDIT, *SPACE]
        self.assertEqual([entry["id"] for entry in self.examine(rights, **more)["guests"]], [101])

    def test_disks_in_a_storage_that_it_may_only_list(self):
        """The server lists those of guests whose disks it may change."""
        rights = {"/vms/100": ["VM.Config.Disk"], "/vms/101": ["VM.Audit", ADMIN],
                  "/storage/disks": [AUDIT]}
        listed = [{"volid": "disks:vm-100-disk-0", "vmid": 100, "content": "images"}]
        more = {"/cluster/resources": [guest(101)], self.LISTED: listed}
        found = self.examine(rights, **more)["guests"][0]
        self.assertEqual((found["id"], how(found["ways"])),
                         (100, ["attach its disk read-only to guest 101 and open it there"]))
        self.assertEqual(found["ways"][0]["needs"][:2],
                         ["VM.Config.Disk", "Datastore.Audit on /storage/disks"])

    def test_a_leftover_disk_on_another_node(self):
        """A storage of each node can have a disk of the same name that no guest uses."""
        item = {"volid": "disks:vm-100-disk-0", "vmid": 100, "content": "images"}
        more = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
                "/nodes/one/storage": [DISKS], "/nodes/two/storage": [DISKS],
                self.LISTED: [item], self.LISTED.replace("one", "two"): [item],
                "/cluster/resources": [guest(100), guest(101), guest(102, node="two")],
                "/nodes/two/qemu/102/config": {}}
        rights = {"/vms/102": ["VM.Audit", ADMIN]}
        want = "attach its disk vm-100-disk-0 on node two to guest 102 and open it there"
        self.assertEqual(how(self.ways(on=(), rights=rights, **more)), [want])
        shared = {**DISKS, "shared": 1}  # there it is the same disk
        more.update({"/nodes/one/storage": [shared], "/nodes/two/storage": [shared]})
        self.assertEqual(how(self.ways(on=(), rights=rights, **more)),
                         ["attach its disk read-only to guest 102 and open it there"])

    def test_an_administrator_of_all_guests(self):
        """It gets into every guest, but the disks of those that were deleted are left."""
        mine = ["VM.Audit", ADMIN]
        old = {"volid": "disks:vm-300-disk-0", "vmid": 300, "content": "images"}
        fake = Fake({"/vms": mine, "/storage/disks": WHOLE_STORAGE}, {"/vms": mine}, answers={
            "/cluster/resources": [guest(100)], "/nodes/one/storage": [DISKS],
            "/nodes/one/qemu/100/config": {}, self.LISTED: [old], "/cluster/nextid": "300"})
        report = quenvelt.examine(fake, "bob@pve")
        self.assertEqual([(entry["id"], entry.get("status")) for entry in report["guests"]],
                         [(100, "running"), (300, "deleted")])
        self.assertEqual(how(report["guests"][1]["ways"]),
                         ["start its disk as a new guest and open that"])
        self.assertEqual([url for url, more in fake.asked if not more].count(self.LISTED), 1)

    def notes(self, storage, machines, shared=1, others=None):
        disks = {**DISKS, "shared": shared}
        configs = {
            100: {"scsi0": "disks:100/vm-100-disk-0.qcow2,size=8G", "net0": "virtio=AA"},
            101: {"ide2": "disks:101/vm-101-cloudinit.qcow2,media=cdrom", "scsi1": "none"},
            102: {"virtio1": "file=disks:vm-102-disk-0", "efidisk0": "other:x"},
        }
        guests = [guest(n, node="two" if n == 102 else "one") for n in configs]
        rights = {f"/vms/{n}": ["VM.Audit", *machines] for n in configs}
        rights.update({f"/vms/{n}": ["VM.Audit", *mine] for n, mine in (others or {}).items()})
        answers = {
            "/nodes": [{"node": "one", "status": "online"}, {"node": "two", "status": "online"}],
            "/cluster/resources": [*guests, guest(103, "lxc"), guest(104, template=1)],
            "/nodes/one/lxc/103/config": {"rootfs": "disks:subvol-103-disk-0"},
            "/nodes/one/qemu/104/config": {"scsi0": "disks:base-104-disk-0"},
            **{f"/nodes/{g['node']}/qemu/{g['vmid']}/config": configs[g["vmid"]] for g in guests},
            **{f"/nodes/{node}/storage": [disks] for node in ("one", "two")},
            **{f"/nodes/{node}/storage/disks/content": [] for node in ("one", "two")},
            "/nodes/two/network": [],
        }
        rights.update({"/storage/disks": storage, "/vms/103": machines, "/vms/104": machines})
        return quenvelt.examine(Fake(rights, answers=answers), "bob@pve")["notes"]

    def test_a_guest_that_somebody_else_controls(self):
        disk, look = ["VM.Config.Disk"], [AUDIT]
        whole, text = ["Datastore.Allocate", *look], self.NOTE
        every, right = "100, 101, 102", "Datastore.Audit"
        # The disk of the template 104 as well, but not the folder of the container 103
        self.assertEqual(self.notes(look, disk), [text.format(every, "100, 102, 104", right)])
        found = self.notes(whole, disk)
        self.assertEqual(found, [text.format(every, "100, 102, 104", "Datastore.Allocate")])
        # With all rights on the storage, one on the other guest is enough.
        found = self.notes(whole, [], others={101: disk})
        self.assertEqual(found, [text.format("101", "100, 102, 104", "Datastore.Allocate")])
        self.assertEqual(self.notes(look, [], others={101: disk}), [])
        self.assertEqual(self.notes(look, [], others={101: [*disk, *look], 100: look}), [])
        self.assertEqual(self.notes(["Datastore.AllocateSpace"], disk), [])
        self.assertEqual(self.notes(whole, []), [])
        # It cannot attach a disk to the guest that has it, nor on another node.
        self.assertEqual(self.notes(whole, [], others={100: disk}),
                         [text.format("100", "102, 104", "Datastore.Allocate")])
        found = self.notes(whole, disk, shared=0)
        self.assertEqual(found, [text.format("100, 101", "100, 104", "Datastore.Allocate")])


def parts_of_name(who):
    """The user and the last part of a token, which is empty for a user."""
    found = re.fullmatch(r"(.+@[^@!]+)!([^@!]+)", who)
    return found.groups() if found else (who, "")


def entry(who, role, path="/", stays=1):
    """An entry of the permissions. A name without a realm is a group."""
    kind = "token" if parts_of_name(who)[1] else "user" if "@" in who else "group"
    return {"type": kind, "ugid": who, "path": path, "roleid": role, "propagate": stays}


class Unanswered(unittest.TestCase):
    """A request that fails can hide a way. It must not make another one look surer."""

    ERRORS = quenvelt.Refused(500, "broken"), quenvelt.Refused(403, "no"), quenvelt.NoAnswer("late")

    def look(self, fake, fails=None, error=None):
        """The report if this request fails, and all requests."""
        some, asked, inner = copy.copy(fake), {}, []
        some.asked, answer = [], type(fake).get.__get__(some)

        def get(url, **params):
            key = url, tuple(sorted(params.items()))
            if not inner:
                asked[key] = None
                if key == fails:
                    raise error
            inner.append(1)  # the answer may need others, and these do not fail
            try:
                return answer(url, **params)
            finally:
                inner.pop()

        some.get = get
        return quenvelt.examine(some, getattr(fake, "user", "bob@pve")), list(asked)

    def check(self, fake):
        """How many requests it let fail."""

        def lists(report):
            yield "all", report["full_control"]
            yield from ((one["id"], one["ways"]) for one in report["guests"])

        def parts(step):
            return set(filter(None, step.get("only", "").split(" and ")))

        whole, asked = self.look(fake)
        before, count = dict(lists(whole)), 0
        done = quenvelt.is_sure(whole["full_control"])  # then it leaves out the rest
        for number, key in enumerate(asked):
            try:
                after, count = self.look(fake, key, self.ERRORS[number % 3])[0], count + 1
            except (quenvelt.Failure, quenvelt.Refused, quenvelt.NoAnswer):
                continue  # it ends with an error if one of the first requests fails
            for who, ways in lists(after):
                old = {step["how"]: step for step in before.get(who, [])}
                self.assertFalse(
                    quenvelt.is_sure(ways) and not quenvelt.is_sure(old.values()) and not done,
                    (key, who, ways, old))
                for step in ways:
                    if step["how"] in old:
                        self.assertFalse(parts(step) < parts(old[step["how"]]), (key, who, step))
        return count

    def test_guests(self):
        """Most settings here take something away: an agent that is off, no screen, no CD."""
        off, dark = {"agent": 0, "ostype": "l26"}, {"vga": "none", "ostype": "l26"}
        port = {"vga": "serial0", "serial0": "socket", "ostype": "l26", "cicustom": "user=a:b"}
        drive = {"ide2": "disks:vm-100-cloudinit,media=cdrom", "ostype": "l26"}
        boxes = {"cmode": "tty", "rootfs": "disks:100/a.raw"}, {"cmode": "shell"}
        some = ["VM.Audit", "VM.PowerMgmt", "VM.Console"]
        rights = (
            [*some, AGENT_RIGHT], some, [*some[:2], "VM.Config.Cloudinit"], [AGENT_RIGHT, some[0]],
            [*some, "VM.Config.CDROM"], [*some, "VM.Config.Options", AGENT_RIGHT],
            [*some, "VM.Clone", "VM.Allocate", "VM.Config.Disk", AGENT_RIGHT],
            [*some, "VM.Backup", "VM.Allocate", "VM.Config.HWType"],
        )
        count = 0
        for config, mine, status in itertools.product(
            (off, dark, port, drive, *boxes), rights, ("running", "stopped")
        ):
            kind = "lxc" if config in boxes else "qemu"
            base = f"/nodes/one/{kind}/100"
            waits = [{"key": key, "value": value} for key, value in config.items()]
            waits += [{"key": "description", "pending": "x"}]
            if "ide2" in config:
                waits[0]["delete"] = 1
            count += self.check(Fake(
                {"/vms": mine, "/storage": [AUDIT, *SPACE], "/sdn": ["SDN.Use"]},
                {"/vms": mine, "/storage": [AUDIT, *SPACE], "/sdn": ["SDN.Use"]},
                answers={
                    "/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
                    "/cluster/resources": [guest(100, kind, status=status),
                                           guest(200, kind, node="two", status="stopped")],
                    f"{base}/config": config, f"{base}/pending": waits,
                    f"/nodes/two/{kind}/200/config": config,
                    f"{base}/agent/info": quenvelt.Refused(500, "not configured"),
                    **{f"/nodes/{node}/storage": [DISKS, BACKUPS, ISOS] for node in ("one", "two")},
                    **{f"/nodes/{node}/storage/{name}": [] for node in ("one", "two")
                       for name in ("bk/content?backup", "disks/content")},
                    **{f"/nodes/{node}/storage/cds/content?iso": [{"volid": "cds:iso/a.iso"}]
                       for node in ("one", "two")},
                }))
        self.assertGreater(count, 500)

    def test_neither_settings_nor_agent(self):
        """The settings can still say that the agent is off, whatever else is missing."""
        info = "/nodes/one/qemu/100/agent/info"
        fake = Fake({"/vms/100": ["VM.Audit", AGENT_RIGHT]}, answers={
            "/cluster/resources": [guest(100)],
            "/nodes/one/qemu/100/config": self.ERRORS[0],
            info: quenvelt.Refused(500, "QEMU guest agent is not running")})
        step = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"][0]
        self.assertIn("which it does not now", step["only"])
        self.assertIn(quenvelt.UNREAD, step["only"])
        commands = [{"name": "guest-exec", "enabled": 1}]
        fake.answers[info] = {"result": {"supported_commands": commands}}
        step = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"][0]
        self.assertNotIn("only", step)  # it answers, so it is on

    def test_accounts(self):
        """The same for accounts that can change users, groups and roles."""
        chance, model, count = random.Random(5), Random(), 0
        with mock.patch.object(quenvelt, "TRIES", 100):
            for _ in range(40):
                count += self.check(model.world(chance)[1])
        self.assertGreater(count, 300)


class Cluster(Fake):
    """Works out the permissions itself, one level after the other, as Proxmox VE does it."""

    BUILT_IN = {
        "Administrator": [ADMIN, "Sys.Modify", "Sys.Audit", *USER_ROLE, "Realm.Allocate",
                          "VM.Audit", "VM.Console", "VM.PowerMgmt", "VM.Backup", "VM.Allocate",
                          AGENT_RIGHT, "Pool.Audit", "Datastore.Allocate",
                          "Datastore.AllocateSpace", AUDIT],
        "PVEAuditor": ["Sys.Audit", "VM.Audit", AUDIT, "Pool.Audit"],
        "PVEUserAdmin": USER_ROLE, "PVEVMUser": ["VM.Audit", "VM.Console", "VM.PowerMgmt"],
        "NoAccess": [],
    }

    def __init__(self, user, acl, roles=None, groups=None, pools=None, limited=None, **answers):
        self.user, self.acl, self.groups = user, acl, groups or {}
        self.own, self.pools, self.limited = roles or {}, pools or {}, limited or {}
        super().__init__({}, answers={
            "/access/acl": acl,
            "/access/roles": [{"roleid": name, "privs": ",".join(privs), "special": int(built_in)}
                              for built_in, some in ((1, self.BUILT_IN), (0, self.own))
                              for name, privs in some.items()],
            "/access/groups": [{"groupid": name, "users": ",".join(users)}
                               for name, users in self.groups.items()],
            "/access/users": [{"userid": name} for name in ("bob@pve", "eve@pve", "root@pam")],
            **{f"/access/users/{quenvelt.quote(owner)}/token/{last}": {"privsep": limit}
               for (owner, last), limit in (
                   (parts_of_name(name), limit) for name, limit in self.limited.items())
               if limit is not None},
            **answers,
        })

    @staticmethod
    def parents(path):
        """The path and those above it, which the server lists as well."""
        parts = path.strip("/").split("/")
        return ["/" + "/".join(parts[: end + 1]) for end in range(len(parts))]

    def level(self, who, path, last):
        """The roles that come from the entries on this path, or None if there are none."""
        for kinds in (("user", "token"), ("group",)):
            found = [(e["roleid"], e["propagate"]) for e in self.acl
                     if e["path"] == path and e["type"] in kinds and (last or e["propagate"])
                     if e["ugid"] == who or (e["type"] == "group"
                                             and who in self.groups.get(e["ugid"], ()))]
            if found:
                return dict(found)
        return None

    def roles_of(self, who, path):
        parts, found = path.strip("/").split("/") if path != "/" else [], {}
        for end in range(len(parts) + 1):
            new = self.level(who, "/" + "/".join(parts[:end]), end == len(parts))
            found = found if new is None else new
        return {"NoAccess": 0} if "NoAccess" in found else found

    @staticmethod
    def is_in(path, members):
        """A member such as /sdn/zones/z/net/* has the network and all of its VLANs."""
        net = path.rpartition("/")[0] if re.fullmatch(r"/sdn/zones(/[^/]+){2}/\d+", path) else path
        return path in members or (path.startswith("/sdn/") and f"{net}/*" in members)

    def rights_of(self, who, path):
        if who == "root@pam":
            return dict.fromkeys(self.BUILT_IN["Administrator"], 1)
        roles, more = self.roles_of(who, path), {}
        for name, members in self.pools.items():
            if self.is_in(path, members):
                more.update(dict.fromkeys(self.roles_of(who, f"/pool/{name}"), 0))
        roles = roles if "NoAccess" in roles else {**more, **roles}
        privs = {}
        for role in roles if "NoAccess" not in roles else ():
            for name in {**self.BUILT_IN, **self.own}[role]:
                privs[name] = max(privs.get(name, 0), roles[role])
        if parts_of_name(who)[1]:
            theirs = self.rights_of(parts_of_name(who)[0], path)
            if self.limited.get(who, 1) == 0:
                return theirs
            privs = {name: min(privs[name], theirs[name]) for name in privs if name in theirs}
        return privs

    def on(self, path):
        return self.rights_of(self.user, path)

    def shows(self, url, params, entry):
        if not url.endswith("/network"):
            return super().shows(url, params, entry)
        path = f"/sdn/zones/{entry.get('zone', 'localnetwork')}/{entry['iface']}"
        named = {e["path"] for e in self.acl}.union(*self.pools.values())
        paths = [path, *(name for name in named if name.startswith(f"{path}/"))]
        return any(self.on(name).keys() & {"SDN.Audit", "SDN.Use"} for name in paths)

    def get(self, url, **params):
        if url == "/access/permissions":
            paths = [params["path"]] if "path" in params else {
                "/", "/access", "/access/groups", "/nodes", "/pool", "/sdn", "/storage", "/vms",
                *(parent for e in self.acl for parent in self.parents(e["path"])),
                *(path for some in self.pools.values() for member in some
                  for path in {member, member.removesuffix("/*")})}
            found = {path: self.rights_of(params.get("userid", self.user), path) for path in paths}
            return {path: privs for path, privs in found.items() if privs}
        if url == "/pools":
            sees = [name for name in self.pools if "Pool.Audit" in self.on(f"/pool/{name}")]
            if "poolid" not in params:
                return [{"poolid": name} for name in sees]
            if params["poolid"] not in sees or isinstance(self.answers.get(url), Exception):
                raise quenvelt.Refused(403, "Permission check failed")
            kinds = {"vms": ("vmid", "qemu"), "storage": ("storage", "storage"),
                     "sdn": ("network", "network")}
            members = [path[1:].split("/", 1) for path in self.pools[params["poolid"]]]
            members = [(kind, name.replace("zones/", "vnet/")) for kind, name in members]
            return [{"poolid": params["poolid"], "members": [
                {"type": kinds[kind][1], kinds[kind][0]: name} for kind, name in members]}]
        if url == "/cluster/resources":
            listed = super().get(url, **params)
            return [guest for guest in listed if "VM.Audit" in self.on(f"/vms/{guest['vmid']}")]
        return super().get(url, **params)

    def examine(self):
        return quenvelt.examine(self, self.user)


class WholeAnswers(unittest.TestCase):
    """Whole answers for an account that sees all permissions."""

    ME = "bob@pve"

    def look(self, entries, roles, pools=None, **answers):
        acl = [entry(self.ME, role, path) for path, role in entries.items()]
        return Cluster(self.ME, acl, roles, pools=pools, **answers).examine()

    def test_a_storage_in_one_of_two_pools(self):
        """Both fit to what it may do now, but only one of them gives it more after the change."""
        roles = {"Look": ["Sys.Audit"], "Use": [AUDIT], "Join": ["User.Modify"],
                 "Own": ["Datastore.Allocate", AUDIT], "See": ["VM.Audit"],
                 "Has": ["VM.Audit", "VM.Console", "VM.PowerMgmt", "VM.Config.Disk"]}
        mine = {"/access": "Look", "/access/groups": "Join", "/vms/100": "See", "/vms/101": "Has"}
        acl = [entry(self.ME, role, path) for path, role in mine.items()]
        acl += [entry("base", "Use", "/pool/aa"), entry("staff", "Own", "/pool/aa")]
        config = {f"/nodes/one/lxc/{number}/config": {
            "rootfs": f"disks:vm-{number}-disk-0,size=8G", "cmode": "shell", "unprivileged": 1}
            for number in (100, 101)}
        note = "a pool may take away the rights on storage disks"
        for two, home in ((0, "aa"), (1, "aa"), (1, "bb")):
            more = [entry("base", "Use", "/pool/bb")] * two
            report = Cluster(self.ME, [*acl, *more], roles, {"base": {self.ME}, "staff": set()},
                             {"aa": [], "bb": [], home: ["/storage/disks"]}, **config, **{
                "/nodes/one/storage": [{**DISKS, "content": "images,rootdir,backup"}],
                "/cluster/resources": [guest(100, "lxc"), guest(101, "lxc")]}).examine()
            self.assertEqual(how(report["guests"][0]["ways"]), [] if two else [
                'add bob@pve to the group "staff" and attach its disk to guest 101 and '
                "open it there"])
            notes = " ".join(report["notes"])
            self.assertEqual((note in notes, "more backups in storage" in notes), (two, not two))

    def test_a_pool_that_only_a_permission_names(self):
        """It never existed, or nothing is in it. But a member with its rights shows it."""
        roles = {"Make": ["VM.Allocate", "VM.Console", "VM.PowerMgmt", "VM.Audit"],
                 "Save": ["VM.Backup"], "Look": ["Sys.Audit"], "Space": SPACE}
        entries = {"/pool/lab": "Make", "/vms/150": "Save", "/storage": "Space", "/access": "Look"}
        for members, only in (([], "if the pool lab is still there"), (["/vms/100"], None),
                              (["/storage/other"], None)):
            found = self.look(entries, roles, {"lab": members}, **{
                "/nodes/one/storage": [BACKUPS, DISKS], "/nodes/one/storage/bk/content?backup": [
                    backup(150, 1, subtype="lxc")], SAVED: "unprivileged: 1\n",
                "/cluster/resources": [guest(100, "lxc")] if members == ["/vms/100"] else []})
            ways = next(one for one in found["guests"] if one["id"] == 150)["ways"]
            self.assertEqual([(step["how"], step.get("only")) for step in ways], [
                ("restore its backup as a new guest in the pool lab and open that", only)])

    def test_what_a_guest_keeps_when_it_leaves_its_pool(self):
        """Its own entry hides the one on /vms, so a right from the old pool is lost."""
        see, pool = ["VM.Audit", "VM.Allocate"], ["Pool.Allocate", "Pool.Audit"]
        entries = {"/vms": "All", "/vms/100": "Own", "/pool/old": "Old", "/pool/new": "New"}
        for own, kept in ((see, False), ([*see, "VM.Console"], True)):
            roles = {"All": ["VM.Audit", "VM.Console"], "Own": own, "Old": [*pool, "VM.Console"],
                     "New": [*pool, "VM.Config.Options", "VM.PowerMgmt"]}
            found = self.look(entries, roles, {"old": ["/vms/100"], "new": []}, **{
                "/version": {"version": "8.4.21"},
                "/cluster/resources": [guest(100, "lxc", pool="old")],
                "/nodes/one/lxc/100/config": {"rootfs": "disks:x", "unprivileged": 1}})
            self.assertEqual(how(found["guests"][0]["ways"]), [
                "move it into the pool new and switch its console to a root shell and restart it"
            ] * kept)

    def test_a_snapshot_or_backup_replaces_what_it_changed_before(self):
        """Only what it may change in the new pool is still there when it gets into the guest."""
        pool = ["Pool.Allocate", "Pool.Audit", "VM.Audit"]
        old = {"ostype": "l26", "scsi0": "disks:vm-100-disk-0"}
        now, qemu = {**old, "ostype": "win11"}, "/nodes/one/qemu"
        for right, bring in (("VM.Snapshot.Rollback", {
            f"{qemu}/100/snapshot": [{"name": "old", "snaptime": 5}],
            f"{qemu}/100/snapshot/old/config": old,
        }), ("VM.Backup", {
            "/nodes/one/storage/bk/content?backup": [backup(100, 1)],
            SAVED: "".join(f"{name}: {value}\n" for name, value in old.items()),
        })):
            for before, after in ((1, 0), (0, 1), (1, 1), (0, 0)):
                disk = ["VM.Config.Disk"]
                roles = {
                    "Old": [*pool, "VM.Allocate", *disk * before], "Disk": ["VM.Audit", *disk],
                    "New": [*pool, "VM.Console", "VM.PowerMgmt", right, *disk * after],
                    "Folder": ["Mapping.Modify", "Mapping.Use"], "Space": [*SPACE, AUDIT],
                    "Read": ["Datastore.Allocate", AUDIT]}
                entries = {"/pool/old": "Old", "/pool/new": "New", "/mapping/dir": "Folder",
                           "/vms/101": "Disk", "/storage/disks": "Space", "/storage/bk": "Read"}
                found = self.look(entries, roles, {"old": ["/vms/100"], "new": []}, **{
                    "/cluster/resources": [guest(100, pool="old", status="stopped"), guest(101)],
                    "/nodes/one/storage": [DISKS, BACKUPS], f"{qemu}/100/config": now,
                    f"{qemu}/101/config": {"scsi0": "disks:vm-101-disk-0"}, **bring})
                here = (right, before, after)
                self.assertTrue(found["guests"][0]["ways"], here)
                self.assertEqual(len(found["full_control"]), after, here)
                others = [step for step in found["guests"][1]["ways"] if "guest 100" in step["how"]]
                self.assertEqual(len(others), after, here)
                for step in found["full_control"] + others:
                    place = ("/pool/new" if right == "VM.Snapshot.Rollback" else
                             "guest 100 in the pool new")
                    text = "; ".join(step["needs"])
                    if not before:  # otherwise, it has the right in both pools
                        self.assertRegex(text, rf"VM\.Config\.Disk on {place}(;|$)", here)
                    self.assertEqual(text.count("VM.PowerMgmt"), 1, here)

    def test_a_member_with_an_entry_of_its_own(self):
        """It says nothing about the pool, and nothing about an entry on /vms."""
        make = ["VM.Allocate", "VM.Console", "VM.PowerMgmt", "VM.Audit"]
        roles = {"Lab": [*make, "Pool.Audit", "VM.Backup"], "Make": make, "Save": ["VM.Backup"],
                 "Space": SPACE, "See": ["VM.Audit"]}
        kept = "if no entry on /vms takes its rights away"
        for entries, members, want in (
            ({"/pool/lab": "Lab", "/vms": "NoAccess", "/vms/100": "See"}, ["/vms/100"], kept),
            ({"/pool/lab": "Lab"}, ["/vms/100"], None),
            ({"/pool/lab": "Lab", "/vms": "See"}, ["/vms/100"], None),
            ({"/pool/lab": "Make", "/vms/100": "Make"}, None,
             f"if the pool lab is still there and {kept}"),
        ):
            pools = {"lab": members} if members else {}
            entries = {**entries, "/vms/150": "Save", "/storage": "Space"}
            found = self.look(entries, roles, pools, **{
                "/nodes/one/storage": [BACKUPS, DISKS], "/nodes/one/storage/bk/content?backup": [
                    backup(150, 1, subtype="lxc")], SAVED: "unprivileged: 1\n",
                "/cluster/nextid?150": 150, "/nodes/one/lxc/100/config": {},
                "/cluster/resources": [guest(100, "lxc", **({"pool": "lab"} if members else {}))]})
            ways = next(one for one in found["guests"] if one["id"] == 150)["ways"]
            only = [step.get("only") for step in ways if step["how"].endswith(
                "as a new guest in the pool lab and open that")]
            self.assertEqual(only, [want], entries)

    def test_a_pool_in_one_with_an_entry_that_stays_there(self):
        """The guest may be in one below, where a right of the group does not count."""
        roles = {"Look": ["Sys.Audit"], "Join": ["User.Modify"], "See": ["VM.Audit"],
                 "Agent": ["VM.GuestAgent.Unrestricted"]}
        agent = "if the agent runs in the guest and allows it"
        for stays, home, want in ((0, "cust", True), (0, "cust/a", True), (1, "cust/a", False)):
            acl = [entry(self.ME, "Look", "/access"), entry(self.ME, "Join", "/access/groups"),
                   entry("base", "See", "/pool/cust"), entry("ops", "Agent", "/pool/cust", stays)]
            pools = {"cust": [], "cust/a": [], home: ["/vms/100"]}
            found = Cluster(self.ME, acl, roles, {"ops": set(), "base": {self.ME}}, pools, **{
                "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {"agent": 1},
            }).examine()["guests"][0]["ways"]
            only = f"if it is not in a pool below cust and {agent}" if want else agent
            self.assertEqual([step.get("only") for step in found], [only], (stays, home))

    def test_only_the_right_that_it_uses_has_to_stay(self):
        """In the other pool it would lose some rights, but not the one that it needs here."""
        roles = {"Look": ["Sys.Audit"], "Join": ["User.Modify"], "Has": ["VM.Audit", "VM.Backup"],
                 "Own": ["Permissions.Modify", "VM.Audit"], "Con": ["VM.Audit"]}
        acl = [entry(self.ME, "Look", "/access"), entry(self.ME, "Join", "/access/groups"),
               entry(self.ME, "Has", "/pool"), entry("base", "Has", "/pool/lab"),
               entry("staff", "Own", "/vms/100"), entry("staff", "Con", "/pool/ops")]
        found = Cluster(self.ME, acl, roles, {"staff": set(), "base": {self.ME}},
                        {"lab": ["/vms/100"], "ops": []}, **{
            "/cluster/resources": [guest(100)]}).examine()["guests"][0]["ways"]
        self.assertEqual([(step["how"], step.get("only")) for step in found], [
            ('add bob@pve to the group "staff" and give itself every right on it', None)])

    def test_a_storage_that_may_be_in_a_denying_pool_too(self):
        """One pool explains what it may do now, but the storage can be in another one as well."""
        roles = {"Look": ["Sys.Audit"], "Join": ["User.Modify"], "Use": [*SPACE, AUDIT],
                 "Box": ["VM.Audit", "VM.Clone", "VM.Allocate", "VM.Console", "VM.PowerMgmt",
                         "VM.Config.Options"]}
        for more, count in (([], 1), ([entry("staff", "NoAccess", "/pool/bb")], 0)):
            acl = [entry(self.ME, "Look", "/access"), entry(self.ME, "Join", "/access/groups"),
                   entry("base", "PVEAuditor", "/vms"), entry(self.ME, "Use", "/pool/aa"),
                   entry("staff", "Box", "/vms"), *more]
            found = Cluster(self.ME, acl, roles, {"staff": set(), "base": {self.ME}},
                            {"aa": ["/storage/disks"], "bb": ["/storage/disks"]}, **{
                "/cluster/resources": [guest(100, "lxc", status="stopped", template=1)],
                "/nodes/one/lxc/100/config": {
                    "rootfs": "disks:basevol-100-disk-0,size=8G", "unprivileged": 1,
                    "template": 1, "cmode": "shell"},
                "/nodes/one/storage": [{**DISKS, "type": "zfspool"}]}).examine()
            clones = [text for text in how(found["guests"][0]["ways"]) if "clone it" in text]
            self.assertEqual(len(clones), count)
            note = "a pool may take away the rights on storage disks"
            self.assertEqual(any(note in text for text in found["notes"]), not count)

    def test_answers_that_are_missing_after_a_change_too(self):
        """What the server did not say about a guest counts for the next account as well."""
        roles = {"Adm": ["Permissions.Modify"], "See": ["VM.Audit"], "Look": ["Sys.Audit"]}
        acl = [entry(self.ME, "Adm", "/vms", 0), entry("eve@pve", "See", "/vms/150"),
               entry(self.ME, "Look", "/")]
        for answer, only in ((quenvelt.Refused(500, "broken"), "if the guest 150 is still there"),
                             (quenvelt.Refused(400, "x", "VM already exists"), None)):
            found = Cluster(self.ME, acl, roles, **{
                "/cluster/nextid?150": answer, "/cluster/resources": []}).examine()
            ways = [one for one in found["guests"] if one["id"] == 150][0]["ways"]
            self.assertTrue(ways)
            self.assertEqual({step.get("only") for step in ways}, {only})

    def test_its_own_disk_is_not_for_itself(self):
        """After a restore over itself, the disk that it had before is gone."""
        roles = {"Has": ["VM.Allocate", "VM.Audit", "VM.Config.Disk", "VM.Console",
                         "VM.PowerMgmt"], "Space": [*SPACE, AUDIT]}
        found = self.look({"/vms": "Has", "/storage/disks": "Space"}, roles, **{
            "/version": {"version": "9.0.3"}, "/nodes/one/storage": [
                {**DISKS, "type": "zfspool"}, BACKUPS],
            "/nodes/one/storage/disks/content": [
                {"volid": "disks:subvol-101-disk-0", "vmid": 101, "content": "rootdir"}],
            "/cluster/resources": [guest(101, "lxc", status="stopped")],
            "/nodes/one/lxc/101/config": {"rootfs": "disks:subvol-101-disk-0,size=8G",
                                          "ostype": "debian"}})["guests"][0]["ways"]
        self.assertEqual(len(found), 1, how(found))
        self.assertIn("restore its backup over itself with a new root password", found[0]["how"])

    def test_no_move_that_is_of_no_use(self):
        """The rights of the pool have to do something, or it is better not to move the guest."""
        roles = {"Has": ["VM.Audit", "VM.Allocate", "VM.Console", "VM.Snapshot.Rollback"],
                 "Disk": ["Pool.Allocate", "VM.Config.Disk"], "Look": ["Sys.Audit"],
                 "Run": ["Pool.Allocate", "VM.Config.Options", "VM.PowerMgmt"]}
        back = "go back to its snapshot old and start it, which loses everything newer, and " \
               "open its console, which is a root shell"
        move = "move it into the pool lab and switch its console to a root shell and restart it"
        for role, sees, want in (("Disk", 0, [back]), ("Disk", 1, [back]), ("Run", 1, [move])):
            entries = {"/vms": "Has", "/pool/lab": role, "/nodes": "Look"}
            if sees:
                entries["/pool"], roles["All"] = "All", ["Pool.Audit"]
                roles[role].append("Pool.Audit")
            found = self.look(entries, roles, {"lab": []}, **{
                "/cluster/resources": [guest(101, "lxc", status="running")],
                "/nodes/one/lxc/101/config": {"rootfs": "disks:x,size=8G", "parent": "old"},
                "/nodes/one/lxc/101/snapshot/old/config": {
                    "rootfs": "disks:x,size=8G", "cmode": "shell"}})["guests"][0]["ways"]
            self.assertEqual(how(found), want, (role, sees))

    def test_conditions_in_another_order(self):
        """This is no other condition, so the way that loses data is no better."""
        roles = {"Has": ["VM.Audit", "VM.Config.Options", "VM.PowerMgmt", AGENT_RIGHT,
                         "VM.Snapshot.Rollback"], "Look": ["Sys.Audit"]}
        for lock in ({}, {"lock": "backup"}):
            found = self.look({"/vms": "Has", "/nodes": "Look"}, roles, **{
                "/cluster/resources": [{**guest(100, status="running"), **lock}],
                "/nodes/one/qemu/100/config": {
                    "agent": 0, "ostype": "l26", "parent": "old", **lock},
                "/nodes/one/qemu/100/snapshot/old/config": {"agent": 0, "ostype": "l26"},
            })["guests"][0]["ways"]
            self.assertEqual(len(found), 1, how(found))
            self.assertTrue(found[0]["how"].startswith("switch on the guest agent"), found)

    def test_the_order_of_removed_permissions(self):
        """Without the one on the pool, it has no right any more to remove the other."""
        roles = {"Look": ["Sys.Audit"], "Run": ["VM.Audit", "VM.Console", "VM.PowerMgmt"],
                 "Team": ["Pool.Allocate", "Pool.Audit", "VM.Allocate", "VM.Audit"],
                 "Opt": ["VM.Config.Options"], "See": ["VM.Audit"]}
        acl = [entry(self.ME, role, path) for path, role in (
            ("/access", "Look"), ("/vms", "Run"), ("/pool/lab", "Team"), ("/vms/100", "See"))]
        report = Cluster(self.ME, [*acl, entry("ga", "Opt", "/pool/lab")], roles,
                         {"ga": {self.ME}}, {"lab": ["/vms/100"]}, **{
            "/cluster/resources": [guest(100, "lxc", status="running")],
            "/nodes/one/lxc/100/config": {}}).examine()
        self.assertEqual(how(report["guests"][0]["ways"]), [
            "remove the permissions of bob@pve on /vms/100, /pool/lab and switch its console to a "
            "root shell and restart it"])

    def test_whose_privileges_these_are(self):
        """In the text, a place counts for all before it. So the guest itself needs one as well."""
        roles = {"See": ["VM.Audit"], "Join": ["User.Modify"], "Look": ["Sys.Audit"],
                 "Own": ["VM.Audit", "VM.Config.Disk", AGENT_RIGHT],
                 "Power": ["VM.Audit", "VM.PowerMgmt"]}
        acl = [entry(self.ME, "Look", "/access"), entry(self.ME, "Join", "/access/groups"),
               entry(self.ME, "See", "/vms"), entry("ops", "Own", "/vms/101"),
               entry("ops", "Power", "/vms/100")]
        for members, first in ((set(), "User.Modify on /access/groups, "), ({self.ME}, "")):
            report = Cluster(self.ME, acl, roles, {"ops": members}, **{
                "/nodes/one/storage": [{**DISKS, "type": "lvmthin"}],
                "/cluster/resources": [guest(100, status="running"), guest(101)],
                "/nodes/one/qemu/100/config": {"ostype": "l26", "scsi0": "disks:vm-101-disk-7"},
                "/nodes/one/qemu/101/config": {"agent": 1, "ostype": "l26"}}).examine()
            self.assertIn(f"with {first}VM.PowerMgmt on it, VM.Config.Disk, {AGENT_RIGHT} on "
                          "guest 101\n", quenvelt.show(report))
        ways = [{"how": "x", "needs": ["VM.Clone", "Pool.Allocate", "VM.Console on a new guest"]}]
        self.assertIn("with VM.Clone, Pool.Allocate, VM.Console on a new guest\n",
                      quenvelt.show({**report, "full_control": ways}))

    def test_packages_that_fit_together(self):
        """Newer versions let it restart the guest, but not change its network, and so on."""
        older, newer = "with a older than {}".format, "with a {} or later".format
        for some, want in (((older("9.2.1"), older("9.1.10")), older("9.1.10")),
                           ((newer("6.0.14"), newer("6.1.2")), newer("6.1.2")),
                           ((newer("1"), older("3"), "if x", newer("2")),
                            f"{older('3')} and if x and {newer('2')}"),
                           ((older("9.2.1"), "with b older than 9.1.10"),
                            f"{older('9.2.1')} and with b older than 9.1.10")):
            self.assertEqual(quenvelt.also(*some), want)
        roles = {"Own": ["VM.Audit", "VM.Config.Network", "VM.Snapshot"], "See": [AUDIT]}
        for version, count in (("9.0.3", 2), ("9.1.4", 2), ("9.2.4", 1)):
            found = self.look({"/vms/100": "Own", "/storage/disks": "See"}, roles, **{
                "/version": {"version": version}, "/cluster/resources": [guest(100)],
                "/nodes/one/storage": [{**DISKS, "type": "lvmthin"}],
                "/nodes/one/qemu/100/config": {"scsi0": "disks:vm-100-disk-0,size=8G",
                                               "ide2": "disks:vm-100-cloudinit,media=cdrom"},
            })["guests"][0]["ways"]
            self.assertEqual(len(found), count, version)
            for step in found:
                self.assertFalse(quenvelt.never(step["only"]), step)
            if count > 1:
                self.assertIn("with qemu-server older than 9.1.10", found[1]["only"])
                self.assertIn("restart it with a snapshot", found[1]["how"])

    def test_many_permissions_that_hold_it_back(self):
        """It removes only the one that matters, also if there are many."""
        roles = {"All": ["VM.Audit", AGENT_RIGHT], "Own": ["VM.Audit", "VM.Allocate"]}
        for count in (1, 2, 5, 6, 12, quenvelt.ALONE + 2):
            numbers = range(100, 100 + count)
            report = self.look(
                {"/access": "PVEAuditor", "/vms": "All",
                 **{f"/vms/{number}": "Own" for number in numbers}}, roles, **{
                    "/cluster/resources": [guest(number) for number in numbers],
                    **{f"/nodes/one/qemu/{n}/config": {"agent": 1} for n in numbers}})
            for one in report["guests"][: quenvelt.ALONE]:
                self.assertEqual(one["ways"][0]["needs"],
                                 [f"VM.Allocate on /vms/{one['id']}", AGENT_RIGHT], count)
            self.assertEqual(quenvelt.TOO_MANY in str(report), count > quenvelt.ALONE)

    def test_a_system_of_its_own(self):
        """The disk of the guest that it starts from its own CD does not matter then."""
        roles = {"Vm": ["VM.Audit", "VM.Config.CDROM", "VM.Config.Disk", "VM.Console",
                        "VM.PowerMgmt"],
                 "Off": ["VM.Audit", "VM.Config.Disk", "VM.PowerMgmt"], "See": [AUDIT],
                 "Iso": [AUDIT, "Datastore.AllocateTemplate"],
                 "Map": ["Mapping.Modify", "Mapping.Use", "Mapping.Audit"]}
        where = {"/vms/101": "Vm", "/vms/100": "Off", "/storage/disks": "See"}
        answers = {"/cluster/resources": [guest(100, status="stopped"), guest(101)],
                   "/nodes/one/storage": [DISKS, ISOS], "/cluster/mapping/dir": []}
        for number in (100, 101):
            answers[f"/nodes/one/qemu/{number}/config"] = {
                "scsi0": f"disks:{number}/vm-{number}-disk-0.qcow2", "memory": 2048}
        secret, inside = quenvelt.ENCRYPTED, "if it gets into guest 101"
        for cds, only in (({"/storage/cds": "Iso"}, secret), ({}, f"{secret} and {inside}")):
            report = self.look({**where, **cds, "/mapping/dir": "Map"}, roles, **answers)
            step = report["guests"][0]["ways"][0]
            self.assertTrue(step["how"].startswith("attach its disk to guest 101"), step)
            self.assertEqual(step["only"], only)
            sure = [step for step in report["full_control"] if "only" not in step]
            self.assertEqual(["with guest 101," in step["how"] for step in sure],
                             [True] if cds else [])

    def test_a_permission_on_a_pool_that_is_not_there(self):
        """The account would see it. So the guest cannot be in this pool."""
        roles = {"Own": ["VM.Audit", "VM.Allocate", "VM.Console"], "See": ["Pool.Audit"],
                 "Lab": ["Pool.Audit", "Pool.Allocate", "VM.PowerMgmt", "VM.Config.Options"],
                 "Other": ["VM.Audit"]}
        where = {"/vms/100": "Own", "/pool/lab": "Lab", "/access": "PVEAuditor", "/pool": "See"}
        for role, only in ((None, None), ("See", None), ("Lab", None),
                           ("Other", "if it is in no other pool")):
            found = self.look(
                {**where, **({"/pool/old": role} if role else {})}, roles, {"lab": []},
                **{"/cluster/resources": [guest(100, "lxc")],
                   "/nodes/one/lxc/100/config": {"rootfs": "d:x", "unprivileged": 1}},
            )["guests"][0]["ways"]
            self.assertTrue(found[0]["how"].startswith("move it into the pool lab and"), found)
            self.assertEqual(found[0].get("only"), only, role)

    def test_a_pool_that_cannot_be_read(self):
        """If the list has it, or if there is no list, the guest can be in it."""
        there, name = {"lab": [], "old": ["/vms/100"]}, {"poolid": "old"}
        acl = [entry(self.ME, role, path) for path, role in (
            ("/vms/100", "Own"), ("/pool/lab", "Lab"), ("/pool/old", "Lab"), ("/pool", "Lab"),
            ("/access", "PVEAuditor"))]
        roles = {"Own": ["VM.Audit"], "Lab": ["Pool.Audit"]}
        for error in (quenvelt.Refused(500, "x"), quenvelt.Refused(403, "x"), quenvelt.NoAnswer()):
            for asked, pools, want in ((name, there, set()), ({}, there, set()),
                                       (None, there, set()), (None, {"lab": []}, {"old"})):
                fake = Cluster(self.ME, acl, roles, pools=pools)
                get = fake.get

                def answer(url, asked=asked, get=get, error=error, **params):
                    if url == "/pools" and params == asked:
                        raise error
                    return get(url, **params)

                fake.get = answer
                api = quenvelt.Memory(fake)
                world = quenvelt.read_world(api, self.ME, quenvelt.Rights(api))
                self.assertEqual(set(world.absent), want, (asked, error))

    def test_a_change_that_only_one_version_needs(self):
        """What works now with version 9 is no answer for version 8."""
        roles = {"All": ["VM.Audit", "VM.Migrate"],
                 "Own": ["VM.Audit", "VM.Allocate", "VM.Config.Options", "VM.PowerMgmt"]}
        sends, starts = "remove the permissions of bob@pve on /vms/100 and migrate", "give it"
        for version, want in (("9.3.1", [starts]), ("8.4.22", [sends]), (None, [starts, sends])):
            found = self.look(
                {"/access": "PVEAuditor", "/vms": "All", "/vms/100": "Own"}, roles, **{
                    "/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/storage": [],
                    "/nodes/two/network": [],
                    "/cluster/resources": [guest(100, "lxc", node="two")],
                    "/nodes/two/version": {"version": version} if version else {},
                    "/nodes/two/lxc/100/config": {"rootfs": "disks:x", "unprivileged": 1},
                })["guests"][0]["ways"]
            self.assertEqual(len(found), len(want), (version, found))
            for number, step, start in zip("98", found, want):
                self.assertTrue(step["how"].startswith(start), (version, step))
                if not version:
                    self.assertIn(f"if node two runs Proxmox VE {number}", step["only"])


class Changes(unittest.TestCase):
    """What an account can do after it changed groups, users or roles, step by step."""

    # It sees all permissions and may change all users, but no more.
    BOB = [entry("bob@pve", "PVEAuditor", "/access"), entry("bob@pve", "PVEUserAdmin", "/access")]
    AGENT = {"See": ["VM.Audit"], "Agent": ["VM.Audit", AGENT_RIGHT], "All": ["VM.Audit", ADMIN],
             "Roles": ["Sys.Modify", "Sys.Audit"]}
    GUEST = {"/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {"agent": 1},
             "/cluster/nextid": quenvelt.Refused(400, "x", "VM 100 already exists")}
    RUNS = "run commands or set a password as root or SYSTEM with the guest agent"

    def cluster(self, *acl, groups=None, user="bob@pve", who=None, **more):
        roles = {**self.AGENT, **more.pop("roles", {})}
        acl = [*(self.BOB if who is None else who), *acl]
        return Cluster(user, acl, roles, groups, **{**self.GUEST, **more})

    def ways(self, *acl, number=100, **more):
        report = self.cluster(*acl, **more).examine()
        return next((g["ways"] for g in report["guests"] if g["id"] == number), [])

    def test_a_token_that_only_an_older_package_gives(self):
        """Nobody knows if the server has it, so this is no way, but the report says so."""
        for version, count in (("9.1.2", 1), ("9.2.10", 1), ("9.3.1", 0)):
            report = self.cluster(**{"/version": {"version": version}}).examine()
            package = f", but only with {quenvelt.OLD_PACKAGE}"
            told = [line for line in report["unknown"] if line.endswith(package)]
            self.assertEqual(len(told), count, version)
            self.assertEqual(report["full_control"], [], version)
            for line in told:
                self.assertIn("make an API token for root@pam, which gives it every right", line)

    def test_the_rights_of_every_account(self):
        """The model gives the same answers as the server, for users, tokens and groups."""
        groups = {"a": {"bob@pve"}, "b": {"bob@pve", "eve@pve"}, "none": set()}
        roles = {**Cluster.BUILT_IN, **self.AGENT}
        pools = {"lab": ["/vms/100", "/storage/s"]}
        places = {"/vms/100": {"lab"}, "/storage/s": {"lab"}}
        limits = {"bob@pve!on": 1, "bob@pve!off": 0}
        names = ["bob@pve", "eve@pve", "root@pam", *limits]
        paths = ["/", "/vms", "/vms/100", "/vms/101", "/storage/s", "/pool/lab", "/access"]
        for acl in (
            [entry("a", "Agent"), entry("b", "PVEVMUser")],  # all groups count
            [entry("a", "Agent"), entry("bob@pve", "PVEAuditor")],  # its own beats them
            [entry("a", "Agent"), entry("bob@pve", "PVEAuditor", "/vms")],  # so does a deeper one
            [entry("bob@pve", "PVEAuditor"), entry("a", "Agent", "/vms/100")],
            [entry("bob@pve", "PVEAuditor"), entry("a", "Agent", "/vms", 0)],
            [entry("bob@pve", "All", "/", 0), entry("a", "Agent")],
            [entry("a", "Agent"), entry("b", "NoAccess")],  # this one beats all
            [entry("a", "NoAccess"), entry("b", "Agent", "/vms")],
            [entry("a", "Agent", "/vms"), entry("b", "NoAccess", "/pool/lab")],
            [entry("a", "Agent", "/pool/lab"), entry("b", "NoAccess", "/vms/100")],
            [entry("a", "Agent", "/pool"), entry("bob@pve", "See", "/vms")],
            [entry("bob@pve", "All"), entry("bob@pve!on", "Agent", "/vms"),
             entry("bob@pve!off", "NoAccess")],
        ):
            server = Cluster("", acl, self.AGENT, groups, pools, limits)
            world = quenvelt.World(acl, roles, groups, limits, places, set(Cluster.BUILT_IN))
            for who in names:
                for path in paths:
                    want, found = server.rights_of(who, path), world.privs(who, path)
                    want, found = ({name: bool(stays) for name, stays in some.items()}
                                   for some in (want, found))
                    self.assertEqual(found, want, (acl, who, path))

    def test_a_permission_that_is_not_propagated(self):
        """It hides those of a group on this path, but not on those below, which have no entry."""
        mine = [entry("bob@pve", "PVEUserAdmin", "/access/groups")]
        whole = [entry("bob@pve", "PVEAuditor", "/access", 0), entry("ops", "All", "/access")]
        for ops in (whole, [*whole, entry("ops", "PVEAuditor", "/")]):
            report = self.cluster(entry("ann@pve", "Own", "/"), *ops, who=mine, groups={
                "ops": {"ann@pve"}}, roles={"Own": ["VM.Audit"]}).examine()
            self.assertEqual(len(report["full_control"]), 1)
            did = report["full_control"][0]["how"]
            self.assertTrue(did.startswith('add bob@pve to the group "ops" and '), did)
            self.assertTrue(did.endswith("which gives it every right"), did)
        users = [entry("bob@pve", role, path) for role, path in (
            ("PVEAuditor", "/access"), ("Users", "/access/groups"))]
        for stays, count in ((0, 1), (1, 0)):
            found = self.ways(entry("bob@pve", "See", "/vms", stays), entry("ops", "Agent", "/vms"),
                              who=[entry("bob@pve", "See", "/"), *users], groups={"ops": set()},
                              roles={"Users": ["User.Modify"]})
            did = f'add bob@pve to the group "ops" and {self.RUNS}'
            self.assertEqual(how(found), [did] * count)

    def test_join_a_group_with_a_guest(self):
        ops = entry("ops", "Agent", "/vms/100")
        found = self.ways(ops, groups={"ops": set()})
        self.assertEqual(how(found), [f'add bob@pve to the group "ops" and {self.RUNS}'])
        self.assertEqual(found[0]["needs"], ["User.Modify on /access/groups", AGENT_RIGHT])
        # Without User.Modify, or without a group that has more
        self.assertEqual(self.ways(ops, groups={"ops": set()}, who=self.BOB[:1]), [])
        self.assertEqual(self.ways(entry("ops", "See", "/vms/100"), groups={"ops": set()}), [])
        # It has to stay under its own entry, and a new user does not have one.
        own = entry("bob@pve", "See", "/vms/100")
        found = self.ways(ops, own, groups={"ops": set()})
        self.assertEqual(how(found), [f'create a new user in the group "ops" and {self.RUNS}'])
        found = self.ways(entry("eve@pve", "Agent", "/vms/100"))
        self.assertEqual(how(found), [f"set a new password for eve@pve and {self.RUNS}"])
        # Only what it may change itself
        some = [self.BOB[0], entry("bob@pve", "PVEUserAdmin", "/access/groups/mine")]
        groups = {"ops": set(), "mine": {"bob@pve"}}
        self.assertEqual(self.ways(ops, who=some, groups=groups), [])
        some.append(entry("bob@pve", "PVEUserAdmin", "/access/groups/ops"))
        self.assertEqual(len(self.ways(ops, who=some, groups=groups)), 1)

    def test_leave_a_group_without_access(self):
        acl = entry("ops", "Agent", "/vms/100"), entry("off", "NoAccess", "/vms/100")
        groups = {"ops": {"bob@pve"}, "off": {"bob@pve"}}
        found = self.ways(*acl, groups=groups)
        self.assertEqual(how(found), [f'take bob@pve out of the group "off" and {self.RUNS}'])
        # The groups may only be replaced by one that it can change, and not by none.
        some = [self.BOB[0], entry("bob@pve", "PVEUserAdmin", "/access/groups/off")]
        self.assertEqual(self.ways(*acl, who=some, groups=groups), [])
        some.append(entry("bob@pve", "PVEUserAdmin", "/access/groups/ops"))
        found = self.ways(*acl, who=some, groups=groups)
        self.assertEqual(how(found), [f'take bob@pve out of the group "off" and {self.RUNS}'])
        # Somebody else whom such a group holds back
        acl = entry("eve@pve", "Agent", "/vms/100"), entry("off", "NoAccess", "/vms/100")
        found = self.ways(entry("off", "NoAccess", "/access/realm"), entry("ops", "Agent", "/vms"),
                          entry("off", "NoAccess", "/vms/100"), groups={"off": {"eve@pve"},
                                                                        "ops": {"eve@pve"}})
        self.assertTrue(found[0]["how"].endswith(self.RUNS))

    def test_several_changes_that_lead_to_everything(self):
        acl = entry("tools", "Roles", "/access"), entry("big", "See")
        groups = {"tools": set(), "big": {"eve@pve"}}
        report = self.cluster(*acl, groups=groups).examine()
        self.assertEqual(how(report["full_control"]), [
            'create a new user in the groups "big" and "tools" and put every right into the roles '
            "Roles and See, which gives it every right"])
        self.assertEqual(report["full_control"][0]["needs"], [
            "User.Modify on /access/groups", "Realm.AllocateUser on /access/realm/pve",
            "Sys.Modify on /access"])
        self.assertEqual(report["unknown"], [])
        # It is enough that it may change these groups, and make users in one realm.
        few = [self.BOB[0], *(entry("bob@pve", "PVEUserAdmin", f"/access/{name}")
                              for name in ("groups/tools", "groups/big", "realm/pve"))]
        report = self.cluster(*acl, groups=groups, who=few).examine()
        self.assertIn('create a new user in the groups "big" and "tools"',
                      how(report["full_control"])[0])
        # One of the two is not enough.
        for name in groups:
            some = {other: groups[other] for other in groups if other != name}
            few = [one for one in acl if one["ugid"] != name]
            self.assertEqual(self.cluster(*few, groups=some).examine()["full_control"], [])
        # If it stops early, it says so.
        with mock.patch.object(quenvelt, "TRIES", 2):
            report = self.cluster(*acl, groups=groups).examine()
        self.assertEqual((report["full_control"], report["unknown"]), ([], [quenvelt.TOO_MANY]))
        self.assertIn("Full control of Proxmox: no way found, but there may be one",
                      quenvelt.show(report))

    def test_one_password_after_the_other(self):
        """It knows the password that it has set, and the server asks for it at the next one."""
        mine = [entry(who, role, path) for who, group in (("bob@pve", "a"), ("eve@pve", "b"))
                for role, path in (("PVEAuditor", "/access"), ("PVEUserAdmin", "/access/realm/pve"),
                                   ("PVEUserAdmin", f"/access/groups/{group}"))]
        users = [{"userid": f"{name}@pve"} for name in ("bob", "eve", "ann")]
        report = self.cluster(who=[*mine, entry("ann@pve", "Administrator")], groups={
            "a": {"eve@pve"}, "b": {"ann@pve"}}, **{"/access/users": users}).examine()
        self.assertEqual(how(report["full_control"]), [
            "set a new password for eve@pve and set a new password for ann@pve, which gives it "
            "every right"])

    def test_give_itself_every_right_first(self):
        """This entry stays when it leaves the group that has the right."""
        mine = [entry("bob@pve", "PVEAuditor", "/access"), entry("ops", "All", "/access", 0),
                entry("off", "NoAccess", "/access/realm"), entry("eve@pve", "Administrator")]
        groups = {"ops": {"bob@pve"}, "off": {"bob@pve"}}
        report = self.cluster(who=[mine[1], *mine[2:], entry("ops", "PVEAuditor", "/access")],
                              groups=groups).examine()
        found = how(report["full_control"])
        self.assertEqual(found, ['take bob@pve out of the group "off" and set a new password for '
                                 "eve@pve, which gives it every right"])
        # It has nothing on the paths of the group and the realm, but may change those above.
        self.assertEqual(report["full_control"][0]["needs"], [f"{ADMIN} on /access"])

    def test_a_role_that_it_can_change(self):
        mine = [entry("bob@pve", "Roles", "/access"), entry("bob@pve", "See", "/vms/100")]
        found = self.ways(who=mine)
        self.assertEqual(how(found), [
            "put every right into the roles Roles and See and give itself every right on it"])
        self.assertEqual(found[0]["needs"], ["Sys.Modify on /access", ADMIN])
        mine[1] = entry("bob@pve", "PVEAuditor", "/vms/100")  # this one is built in
        self.assertEqual(self.ways(who=mine), [])

    def test_a_new_user_without_a_group(self):
        """In a cluster without groups, only User.Modify on all of them is enough."""
        acl = [entry("bob@pve", "All", "/vms"), entry("bob@pve", "See", "/vms/100")]
        users = [{"userid": name} for name in ("bob@pve", "root@pam")]
        for tfa, words in ({}, ""), ({"tfa": "oath"}, " with a second factor"):
            found = self.ways(*acl, **{"/access/users": users, "/access/domains": [
                {"realm": "pve", "type": "pve", **tfa}]})
            self.assertEqual(how(found), [
                f"create a new user{words} and give this user every right on /vms and give itself "
                "every right on it"])
            self.assertEqual(found[0]["needs"], [
                "User.Modify on /access/groups", "Realm.AllocateUser on /access/realm/pve",
                f"{ADMIN} on /vms", ADMIN])

    def test_backups(self):
        """What it can delete now does not count again."""
        items = [backup(100, 1), backup(100, 2), backup(101, 1)]
        more = {"/nodes/one/storage": [BACKUPS], "groups": {"ops": set()},
                "/nodes/one/storage/bk/content?backup": items,
                "roles": {"Space": SPACE, "Whole": WHOLE_STORAGE, "Backup": ["VM.Backup"]}}
        mine = [*self.BOB, entry("bob@pve", "Space", "/storage/bk"),
                entry("bob@pve", "Backup", "/vms/100")]
        found = self.cluster(entry("ops", "Backup", "/vms/101"), who=mine, **more).examine()
        self.assertEqual(how(found["backups"][0]["ways"]), ["delete them"])
        self.assertEqual(found["backups"][0]["deletable"], 2)

    # ------------------------------------------------------ pools that it does not see

    CHANGE = [BOB[0], entry("bob@pve", "Change", "/access")]  # it cannot make a new user
    DENY = entry("ops", "NoAccess", "/pool/dark")  # this only counts once it is in the group
    ADD = 'add bob@pve to the group "ops" and '

    def deletes(self, *acl, count=1, who=None, groups=None, pools=None):
        """What it can delete of the backups of guest 100, and the report."""
        report = self.cluster(
            *acl, entry("bob@pve", "Whole", "/storage/bk"), entry("see", "See", "/vms/100"),
            entry("ops", "Backup", "/vms/100"), who=who or self.CHANGE,
            groups=groups or {"ops": set(), "see": {"bob@pve"}},
            pools={"dark": ["/vms/100"]} if pools is None else pools,
            roles={"Whole": [*WHOLE_STORAGE, *SPACE], "Backup": ["VM.Backup"],
                   "Change": ["User.Modify"]},
            **{"/nodes/one/storage": [BACKUPS], "/nodes/one/storage/bk/content?backup":
               [backup(100, when) for when in range(1, count + 1)]}).examine()
        found = report["backups"][0]
        return found["ways"], (found["deletable"], found["maybe"]), quenvelt.show(report)

    def test_backups_of_a_guest_in_such_a_pool(self):
        """After a change, the pool may take away the right to delete them."""
        want = f"{self.ADD}delete 1 more of them"
        for count, now in ((1, 0), (3, 2)):  # it can prune all but the newest one now
            found, numbers, text = self.deletes(count=count)
            self.assertEqual((how(found)[-1], numbers), (want, (now + 1, 0)))
            self.assertNotIn("only", found[-1])
            self.assertIn(f"Backups it can delete: {now + 1} of {count}\n", text)
            self.assertIn(f"  bk: {now + 1}, of guests 100", text)
            found, numbers, text = self.deletes(self.DENY, count=count)
            self.assertEqual((how(found)[-1], numbers), (want, (now, 1)))
            self.assertEqual(found[-1]["only"], "if their guest is not in the pool dark and if "
                             "storage bk is not in the pool dark")
            self.assertIn(f"Backups it can delete: {now} of {count}, and maybe 1 more", text)
            self.assertIn(f"  bk: {now} and maybe 1 more, of guests 100", text)
            self.assertEqual(len(found), 1 + (now > 0))
            # What the pool gives it shows that the storage is not in there.
            shown = entry("see", "See", "/pool/dark")
            found = self.deletes(self.DENY, shown, count=count)[0]
            self.assertEqual(found[-1]["only"], "if their guest is not in the pool dark")
        # If it is in the group already, the server knows. Without User.Modify, it stays out.
        both = {"ops": {"bob@pve"}, "see": {"bob@pve"}}
        self.assertEqual(self.deletes(self.DENY, groups=both)[:2], ([], (0, 0)))
        self.assertEqual(self.deletes(groups=both)[1], (1, 0))
        self.assertEqual(self.deletes(who=self.BOB[:1])[:2], ([], (0, 0)))
        # If the pool only denies this user, the rights of now show that the guest is not in it.
        own = entry("bob@pve", "NoAccess", "/pool/dark")
        self.assertEqual(self.deletes(own, pools={})[1], (1, 0))

    def test_backups_that_it_may_not_list_yet(self):
        """It sees those of guest 100 now, and all of them once it is in the group."""
        items = [backup(100, 1), backup(100, 2), backup(101, 1), backup(101, 2)]
        answers = {"/nodes/one/storage": [BACKUPS], "/nodes/one/storage/bk/content?backup": items}
        roles = {"Whole": WHOLE_STORAGE, "Space": SPACE, "Change": ["User.Modify"],
                 "Backup": ["VM.Backup"]}
        see = [entry("see", "Space", "/storage/bk"), entry("see", "Backup", "/vms/100")]
        want = f"it gets rights on more backups in storage bk, which it may not list now, if it "
        want += 'does this first: add bob@pve to the group "ops"'
        for acl, count in (([entry("ops", "Whole", "/storage/bk")], 1),
                           ([entry("ops", "Backup", "/vms/101"), entry("see", "See", "/vms")], 1),
                           ([entry("ops", "Backup", "/vms/100")], 0)):
            listed = {"/cluster/resources": [guest(100), guest(101)],
                      "/nodes/one/qemu/101/config": {}}
            report = self.cluster(*see, *acl, who=self.CHANGE, roles=roles, **listed, **answers,
                                  groups={"ops": set(), "see": {"bob@pve"}}).examine()
            self.assertEqual(report["notes"].count(want), count, report["notes"])
            self.assertEqual(report["backups"][0]["deletable"], 2)

    def test_the_other_guest_in_such_a_pool(self):
        """A disk goes into another guest, or belongs to one."""
        two = {"/cluster/resources": [guest(100, status="stopped"), guest(101)],
               "/nodes/one/qemu/100/config": {"scsi0": "disks:vm-100-disk-0"},
               "/nodes/one/qemu/101/config": {"agent": 1}, "/nodes/one/storage": [DISKS]}
        more = {"roles": {"Disk": ["VM.Audit", "VM.Config.Disk"], "Change": ["User.Modify"],
                          "Whole": WHOLE_STORAGE, "Both": [AGENT_RIGHT, "VM.Config.Disk"],
                          "Look": [AUDIT]},
                "groups": {"ops": set(), "see": {"bob@pve"}}, "who": self.CHANGE, **two}
        acl = [entry("see", "See", "/vms"), entry("ops", "Both", "/vms/101"),
               entry("see", "See", "/vms/101"), entry("bob@pve", "Whole", "/storage/disks"),
               entry("see", "See", "/pool/dark")]  # so the storage is not in there
        for deny, want in ((), 0), ((self.DENY,), 1):
            found = self.ways(*acl, *deny, **more)
            self.assertEqual(how(found), [
                f"{self.ADD}attach its disk to guest 101 and open it there"])
            self.assertEqual("if guest 101 is not in the pool dark" in found[0]["only"], want)
        # The disk of guest 100 belongs to guest 102, on which only the group has rights.
        two["/nodes/one/qemu/100/config"] = {"scsi0": "disks:vm-102-disk-0"}
        acl = [entry("see", "See", "/vms/100"), entry("bob@pve", "Both", "/vms/101"),
               entry("bob@pve", "Look", "/storage"), entry("ops", "Disk", "/vms/102"),
               entry("see", "See", "/vms/102"), entry("see", "See", "/pool/dark")]
        more["roles"]["Both"] = ["VM.Audit", AGENT_RIGHT, "VM.Config.Disk"]
        for deny, want in ((), 0), ((self.DENY,), 1):
            found = self.ways(*acl, *deny, **{**more, **two})
            self.assertEqual(how(found), [
                f"{self.ADD}attach its disk to guest 101 and open it there"])
            self.assertEqual("if guest 102 is not in the pool dark" in found[0]["only"], want)

    def test_a_network_in_such_a_pool(self):
        """A copy needs the right on the network of the guest."""
        answers = {"/nodes/one/storage": [DISKS], "/nodes/one/network": [],
                   "/nodes/one/qemu/100/config": {"agent": 1, "net0": "virtio=x,bridge=vmbr0"}}
        roles = {"Clone": ["VM.Audit", "VM.Clone"],
                 "Use": ["SDN.Use"], "Change": ["User.Modify"], "Space": SPACE,
                 "New": ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]}
        path = "/sdn/zones/localnetwork/vmbr0"
        acl = [entry("bob@pve", "New", "/vms"), entry("bob@pve", "Clone", "/vms/100"),
               entry("bob@pve", "Space", "/storage"), entry("ops", "Use", path),
               entry("see", "See", "/pool/dark"), entry("see", "See", path)]
        for deny, want in ((), 0), ((self.DENY,), 1):
            found = self.ways(*acl, *deny, groups={"ops": set(), "see": {"bob@pve"}},
                              roles=roles, who=self.CHANGE, **answers)
            self.assertEqual(how(found), [f"{self.ADD}clone it as a new guest and open that"])
            self.assertEqual("if network vmbr0 is not in the pool dark" in found[0]["only"], want)

    def test_rights_on_one_storage_or_guest(self):
        """A note names what comes with a change and is in no list now."""
        note = "it gets rights on {}, which it may not list now, if it does this first: "
        roles = {"Fill": [*WHOLE_STORAGE, *SPACE], "Copy": ["VM.Audit", "VM.Clone"]}
        empty = {"/cluster/resources": []}

        def notes(*acl, groups=("ops",), **more):
            groups = {name: set() for name in groups}
            return self.cluster(*acl, groups=groups, roles=roles, **{**empty, **more}).examine()

        found = notes(entry("ops", "Fill", "/storage/bk"))
        self.assertEqual(len(found["notes"]), 1)
        self.assertIn(note.format("storage bk"), found["notes"][0])
        self.assertIn('the group "ops"', found["notes"][0])
        found = notes(entry("ops", "Copy", "/vms/100"))
        self.assertIn(note.format("guest 100"), found["notes"][0])
        found = notes(entry("ops", "Copy", "/vms/100"), entry("ops", "Fill", "/storage/bk"))
        self.assertIn(note.format("guest 100 and storage bk"), found["notes"][0])
        # The permission can be left over from a guest that is gone.
        gone = {"/cluster/nextid": "100"}
        self.assertEqual(notes(entry("ops", "Copy", "/vms/100"), **gone)["notes"], [])
        # Only to see its name is nothing, and what it lists already is in the report.
        self.assertEqual(notes(entry("ops", "See", "/vms/100"))["notes"], [])
        found = notes(entry("ops", "Copy", "/vms/100"), entry("bob@pve", "See", "/vms/100"),
                      **{"/cluster/resources": [guest(100)]})
        self.assertEqual(found["notes"], [])
        # So is a guest that it then gets into.
        found = notes(entry("ops", "All", "/vms/100"))
        self.assertEqual(found["notes"], [])
        self.assertEqual(len(found["guests"][0]["ways"]), 1)
        # All of them say it once.
        found = notes(entry("ops", "Copy", "/vms"), entry("ops", "Copy", "/vms/100"))
        self.assertEqual(len(found["notes"]), 1)
        self.assertIn(note.format("all guests"), found["notes"][0])
        # Of many, it describes only the first.
        names = [f"g{number}" for number in range(8)]
        acl = [entry(name, "Copy", f"/vms/{200 + n}") for n, name in enumerate(names)]
        found = notes(*acl, groups=names,
                      **{"/cluster/nextid": quenvelt.Refused(400, "x", "already exists")})
        self.assertEqual(len(found["notes"]), quenvelt.SHOWN + 1)
        self.assertIn("give it rights on more that it may not list now: guest 205, guest 206, "
                      "guest 207", found["notes"][-1])

    def test_many_groups(self):
        """One group for every guest is nothing special. It says so if it gives up."""
        numbers = range(100, 160)
        groups = {f"g{number}": set() for number in numbers}
        acl = [entry("bob@pve", "PVEAuditor", "/vms"),
               *[entry(f"g{number}", "Agent", f"/vms/{number}") for number in numbers]]
        answers = {"/cluster/resources": [guest(number) for number in numbers],
                   **{f"/nodes/one/qemu/{number}/config": {"agent": 1} for number in numbers}}
        report = self.cluster(*acl, groups=groups, **answers).examine()
        self.assertEqual(sum(bool(entry["ways"]) for entry in report["guests"]), 60)
        with mock.patch.object(quenvelt, "RESULTS", 7):
            report = self.cluster(*acl, groups=groups, **answers).examine()
        self.assertEqual(sum(bool(entry["ways"]) for entry in report["guests"]), 7)
        self.assertEqual(report["unknown"], [quenvelt.TOO_MANY])
        text = quenvelt.show(report)
        self.assertIn("Guests it can take over: at least 7 of 60", text)
        self.assertIn("Backups it can delete: at least 0 of 0", text)
        few = [entry("bob@pve", "PVEAuditor", "/vms"), *acl[1:5]]  # and it has tried them all
        for limit, unknown in ((3, [quenvelt.TOO_MANY]), (100, [])):
            with mock.patch.object(quenvelt, "RESULTS", limit):
                some = {f"g{number}": set() for number in numbers[:4]}
                report = self.cluster(*few, groups=some, **answers).examine()
            self.assertEqual(report["unknown"], unknown)

    def test_groups_that_it_may_remove(self):
        """One of these can hold it back, but it does not see the permissions of any."""
        note = "it may add and remove groups, but not see who has which rights"
        roles = {"Groups": ["Group.Allocate"], "Look": ["Sys.Audit"]}
        groups = entry("bob@pve", "Groups", "/access/groups")
        for more, want in (([], [note]), ([entry("bob@pve", "Look", "/access")], [])):
            report = self.cluster(groups, who=more, roles=roles).examine()
            self.assertEqual(report["unknown"], want)
        self.assertEqual(self.cluster(who=[], roles=roles).examine()["unknown"], [])

    def test_many_notes(self):
        """Only the first few of those that say the same for another group."""
        numbers = range(100, 100 + quenvelt.SHOWN + 3)
        groups = {f"g{number}": set() for number in numbers}
        acl = [entry("bob@pve", "PVEAuditor", "/vms"), entry("bob@pve", "Store", "/storage"),
               *[entry(f"g{number}", "Disk", f"/vms/{number}") for number in numbers]]
        roles = {"Store": [*WHOLE_STORAGE, *SPACE], "Disk": ["VM.Audit", "VM.Config.Disk"]}
        for some, shown in ((numbers, quenvelt.SHOWN), (numbers[:2], 3)):  # one, the other, both
            answers = {f"/nodes/one/qemu/{number}/config": {
                "scsi0": f"disks:vm-{number}-disk-0"} for number in some}
            report = self.cluster(*acl, groups=groups, roles=roles, **{
                "/cluster/resources": [guest(number) for number in some],
                "/nodes/one/storage": [DISKS], **answers}).examine()
            alike = [note for note in report["notes"] if note.startswith("if you control")]
            self.assertEqual(len(alike), shown)
            self.assertEqual(len({note.split(":")[1] for note in alike}), shown)
            more = [note for note in report["notes"] if " more of these" in note]
            self.assertEqual(len(more), int(shown == quenvelt.SHOWN))
            for note in more:
                self.assertRegex(note, r"^\d+ more .*: if you control the \.\.\.$")

    def test_mixes_of_many_groups(self):
        """It cannot try all, but it knows which of them take something away."""
        def world(count, *acl):
            groups = {f"g{number}": set() for number in range(count)}
            fake = self.cluster(*acl, groups=groups, roles=roles)
            return quenvelt.read_world(fake, "bob@pve", quenvelt.Rights(fake)), sorted(groups)

        def mixes(count, *acl, me="bob@pve"):
            known, names = world(count, *acl)
            climb = quenvelt.Climb(Fake({}), "bob@pve", known, quenvelt.Release("9.3.1"))
            return climb.mixes(known, names, me), climb.cut

        roles = {"Con": ["VM.Audit", "VM.Console"], "Net": ["SDN.Use"], "Pow": ["VM.PowerMgmt"]}
        names = tuple(f"g{number}" for number in range(6))
        single = [(name,) for name in names]
        found, cut = mixes(4)
        self.assertEqual((len(found), cut), (15, False))
        self.assertEqual(mixes(6), ([*single, names], False))
        self.assertEqual(mixes(6, entry("g1", "Con", "/vms/100"), entry("g2", "Con", "/vms"))[0],
                         [*single, names])
        without = [*single, names[:1] + names[2:], names]
        for acl in ([entry("g1", "NoAccess", "/storage")],
                    [entry("g1", "Pow", "/vms/100"), entry("g2", "Con", "/vms")],
                    [entry("g1", "Pow", "/vms/100"), entry("g2", "Con", "/")],
                    [entry("g1", "Pow", "/vms/100"), entry("bob@pve", "Con", "/vms")],
                    [entry("g1", "Net", "/vms/100"), entry("g1", "Con", "/vms")]):
            self.assertCountEqual(mixes(6, *acl)[0], without)
        # Nobody asks for this privilege there, and the entry of bob does not count for others.
        acl = [entry("g1", "Pow", "/vms/100"), entry("g2", "Net", "/vms")]
        self.assertEqual(len(mixes(6, *acl)[0]), 7)
        acl = [entry("g1", "Pow", "/vms/100"), entry("bob@pve", "Con", "/vms")]
        self.assertEqual(len(mixes(6, *acl, me=None)[0]), 7)
        denied = [entry(name, "NoAccess", "/storage") for name in names[:5]]
        self.assertFalse(mixes(6, *denied[:4])[1])
        self.assertTrue(mixes(6, *denied)[1])  # so it says that there may be more
        # Two of six are needed, and a third one takes the rights away.
        acl = [entry("g0", "Con", "/vms/100"), entry("g3", "Pow", "/vms/100"),
               entry("g5", "NoAccess", "/vms/100")]
        report = self.cluster(*acl, groups={name: set() for name in names}, roles=roles,
                              **{"/nodes/one/qemu/100/config": {"ostype": "l26"}}).examine()
        self.assertEqual(report["unknown"], [])
        self.assertIn("VM.PowerMgmt", report["guests"][0]["ways"][0]["needs"])

    def test_a_guest_that_may_be_in_one_of_two_pools(self):
        """Both explain its rights of now. A group has more in only one of them."""
        acl = [entry("bob@pve", "See", "/pool/a"), entry("bob@pve", "See", "/pool/b"),
               entry("ops", "Agent", "/pool/a/x"), entry("new", "Agent", "/pool/a")]
        for pool, where in ((acl[0], "a"), (acl[1], "b")):
            found = self.ways(*acl, groups={"ops": set(), "new": set()}, pools={
                where: ["/vms/100"]})
            self.assertEqual([step["only"] for step in found], [
                "if it is not in the pool b and if the agent runs in the guest and allows it"])
            self.assertTrue(how(found)[0].startswith('create a new user in the group "new"'), pool)

    def test_a_pool_that_it_only_sees_after_a_change(self):
        """The list of pools has those that it may see now, whatever it may do later."""
        roles = {"Clone": ["VM.Audit", "VM.Clone"], "Joins": ["User.Modify"],
                 "Fill": ["Pool.Audit", "Pool.Allocate", "VM.Allocate", "VM.Console",
                          "VM.PowerMgmt", "VM.Config.Options"], "Disks": SPACE,
                 "Moves": ["VM.Audit", "VM.Allocate"], "Pools": ["Pool.Audit"]}
        given = {"/nodes/one/storage": [DISKS],
                 "/cluster/resources": [guest(100, "lxc", status="stopped")],
                 "/nodes/one/lxc/100/config": {"cmode": "shell"}}
        acl = [entry("bob@pve", "PVEAuditor", "/access"),
               entry("bob@pve", "Disks", "/storage/disks"),
               entry("bob@pve", "Joins", "/access/groups"), entry("ops", "Fill", "/pool/lab")]
        first = 'add bob@pve to the group "ops" and '

        def ways(*more):
            found = self.ways(*acl, *more, who=(), groups={"ops": set()}, roles=roles,
                              pools={"lab": [], "x": []}, **given)
            return {step["how"]: step.get("only") for step in found}

        # Nothing shows that there is such a pool. An entry can be for one that never existed.
        still = "if the pool lab is still there"
        found = ways(entry("bob@pve", "Clone", "/vms/100"))
        self.assertEqual(found, {
            f"{first}clone it as a new guest in the pool lab and open that": still})
        # It may be in a pool that it does not see now, also if it sees all pools later.
        moves = f"{first}move it into the pool lab and open its console, which is a root shell"
        for more in ([], [entry("ops", "Pools", "/pool")]):
            self.assertEqual(ways(entry("bob@pve", "Moves", "/vms/100"), *more), {
                moves: f"if it is in no other pool and {still}"})
        self.assertEqual(ways(entry("bob@pve", "Moves", "/vms/100"),
                              entry("bob@pve", "Pools", "/pool")), {moves: None})

    def test_a_number_with_backups_of_both_kinds(self):
        """Each of them is a guest of its own that somebody deleted."""
        saved = [backup(150, 2, subtype="lxc"), backup(150, 1)]
        saved[0]["volid"] = saved[0]["volid"].replace("qemu", "lxc")
        report = self.cluster(
            entry("bob@pve", "Use", "/"), who=[], roles={"Use": [
                "VM.Allocate", "VM.PowerMgmt", "VM.Console", *WHOLE_STORAGE, *SPACE]},
            **{"/cluster/resources": [], "/cluster/nextid": "150",
               "/nodes/one/storage": [BACKUPS, DISKS], SAVED: "ostype: l26\n",
               "/nodes/one/storage/bk/content?backup": saved}).examine()
        self.assertEqual([(entry["id"], entry["type"]) for entry in report["guests"]],
                         [(150, "lxc"), (150, "qemu")])
        self.assertEqual([len(entry["ways"]) for entry in report["guests"]], [1, 1])

    def test_rights_that_nothing_explains(self):
        """A storage in two pools that it does not see. A note says that it is left out."""
        acl = [entry("bob@pve", "PVEAuditor", "/storage/bk"),
               entry("a", "Space", "/pool/dark"), entry("a", "Allot", "/pool/deep"),
               entry("ops", "Store", "/storage/bk")]
        roles = {"Space": SPACE, "Allot": ["Datastore.AllocateTemplate"],
                 "Store": [*WHOLE_STORAGE, *SPACE]}
        for pools, count in (({"dark": ["/storage/bk"], "deep": ["/storage/bk"]}, 1),
                             ({"dark": ["/storage/bk"]}, 0)):
            report = self.cluster(*acl, groups={"a": {"bob@pve"}, "ops": set()}, pools=pools,
                                  roles=roles, **{"/nodes/one/storage": [BACKUPS]}).examine()
            self.assertEqual(report["unknown"], [
                "the permissions that it can see do not explain its rights on /storage/bk"] * count)
        # It does not see that it is in this group, whose right counts for all storages.
        acl = [entry("bob@pve", "Space", "/storage", 0), entry("a", "Store", "/storage")]
        report = self.cluster(*acl, groups={"a": {"bob@pve"}}, roles=roles, **{
            "/access/groups": [{"groupid": "a", "users": ""}],
            "/nodes/one/storage": [BACKUPS]}).examine()
        self.assertEqual(report["unknown"], [
            "the permissions that it can see do not explain its rights on /storage, /storage/bk"])
        for many in (quenvelt.SHOWN, quenvelt.SHOWN + 2):
            names = [f"/storage/bk{number}" for number in range(many)]
            acl = [entry("a", "Space", "/pool/dark"), entry("a", "Allot", "/pool/deep"),
                   *(entry(who, role, name) for name in names
                     for who, role in (("bob@pve", "PVEAuditor"), ("ops", "Store")))]
            stores = [{**BACKUPS, "storage": name[9:]} for name in names]
            report = self.cluster(*acl, groups={"a": {"bob@pve"}, "ops": set()}, roles=roles,
                                  pools=dict.fromkeys(("dark", "deep"), names),
                                  **{"/nodes/one/storage": stores}).examine()
            told = report["unknown"][0]
            self.assertEqual(told.count("/storage/bk"), quenvelt.SHOWN)
            self.assertEqual(told.endswith(" and 2 more"), many > quenvelt.SHOWN)
            self.assertEqual("more" in told, many > quenvelt.SHOWN)
        report = self.cluster(*acl, groups={"a": {"bob@pve"}}, pools={
            "dark": ["/storage/bk"], "deep": ["/storage/bk"]}, roles=roles, who=self.BOB[:1],
            **{"/nodes/one/storage": [BACKUPS]}).examine()
        self.assertEqual(report["unknown"], [])  # it can change nothing

    def test_leave_a_group_that_denies_a_pool(self):
        """It does not know the guests in there, but that it gets rights on them."""
        acl = [entry("all", "Agent", "/vms"), entry("off", "NoAccess", "/pool/dark")]
        groups = {"all": {"bob@pve"}, "off": {"bob@pve"}}
        report = self.cluster(*acl, groups=groups).examine()
        want = 'it gets rights on what is in pool dark, which it may not list now, if it does'
        self.assertEqual([note[: len(want)] for note in report["notes"]], [want])
        self.assertIn('take bob@pve out of the group "off"', report["notes"][0])
        report = self.cluster(*acl, groups={**groups, "off": set()}).examine()
        self.assertEqual(report["notes"], [])

    # ------------------------------------------ what one way or one change says about others

    def test_nothing_on_one_guest(self):
        """The server lists a guest for the account of now. Another one may have no right on it."""
        acl = [entry("ops", "Agent", "/vms"), entry("bob@pve", "See", "/vms")]
        want = [f'create a new user in the group "ops" and {self.RUNS}']
        self.assertEqual(how(self.ways(*acl, groups={"ops": set()})), want)
        for number in (100, 101):
            deny = [entry("ops", "NoAccess", f"/vms/{number}"),
                    entry("bob@pve", "See", f"/vms/{number}")]
            found = self.ways(*acl, *deny, groups={"ops": set()})
            self.assertEqual(how(found), want if number != 100 else [])

    def test_a_node_after_a_change(self):
        """Another group lets it use the monitor of version 8, or share a folder of the node."""
        roles = {"Whole": ["Sys.Modify"], "Watch": ["VM.Audit", "VM.Monitor"],
                 "Folder": ["Mapping.Modify", "Mapping.Use"], "Look": ["Mapping.Audit"],
                 "Disk": ["VM.Audit", "VM.Config.Disk", "VM.PowerMgmt", AGENT_RIGHT]}

        # On version 8, one who may change all users could make a token for root@pam.
        who = [self.BOB[0], entry("bob@pve", "See", "/vms"),
               *(entry("bob@pve", "PVEUserAdmin", f"/access/{path}")
                 for path in ("groups/ops", "groups/own", "realm/pve"))]

        def control(*acl, version="9.3.1", **more):
            groups = {"ops": set(), "own": {"bob@pve"}}
            return self.cluster(*acl, groups=groups, roles=roles, who=who,
                                **{"/version": {"version": version}}, **more).examine()

        monitor = entry("ops", "Whole", "/", 0), entry("ops", "Watch", "/vms/100")
        report = control(*monitor, version="8.4.1")
        want = ('add bob@pve to the group "ops" and run commands as root on node one with the '
                "monitor of guest 100")
        self.assertEqual(how(report["full_control"]), [want])
        self.assertEqual(report["full_control"][0]["needs"][-2:],
                         ["Sys.Modify on /", "VM.Monitor on guest 100"])
        self.assertEqual(control(*monitor)["full_control"], [])
        for part in monitor:
            self.assertEqual(control(part, version="8.4.1")["full_control"], [])
        # One of the two is what it has already.
        mine = entry("bob@pve", "Watch", "/vms/100")
        report = control(monitor[0], mine, version="8.4.1")
        self.assertEqual(how(report["full_control"]), [want])
        folder = entry("ops", "Folder", "/mapping"), entry("ops", "Disk", "/vms/100")
        report = control(*folder)
        self.assertEqual(len(report["full_control"]), 1)
        self.assertIn("share a folder of node one", report["full_control"][0]["how"])
        self.assertEqual(control(folder[0])["full_control"], [])
        self.assertEqual(control(folder[1])["full_control"], [])
        # It may not list this one now, so it does not know if it is still there.
        folder = entry("ops", "Folder", "/mapping/dir/share"), folder[1]
        gone = {"/cluster/mapping/dir": []}
        only = control(*folder, **gone)["full_control"][0]["only"]
        self.assertIn("if the folder mapping share is still there", only)
        sees = entry("bob@pve", "Look", "/mapping/dir/share")
        self.assertEqual(control(*folder, sees, **gone)["full_control"], [])
        report = control(*folder, sees, **{"/cluster/mapping/dir": [{"id": "share"}]})
        self.assertNotIn("still there", report["full_control"][0]["only"])
        # Without a change it is the shorter way.
        report = control(*monitor, *(entry("bob@pve", e["roleid"], e["path"], 0) for e in monitor),
                         version="8.4.1")
        self.assertEqual(how(report["full_control"]), [
            "run commands as root on node one with the monitor of guest 100"])

    def test_backups_that_need_another_account_first(self):
        """The conditions for this account also count for what it can delete."""
        factor, broken = "if ann@pve has no second factor", quenvelt.Refused(500, "broken")
        sees = [entry("bob@pve", "PVEAuditor", "/access"),
                entry("bob@pve", "Change", "/access/groups")]
        resets = entry("bob@pve", "Realm", "/access/realm/pve")
        stores = [entry(who, "Store", "/storage/bk") for who in ("bob@pve", "ann@pve")]
        ann = entry("ann@pve", "Backup", "/vms/100")
        own = entry("bob@pve", "Backup", "/vms/100")
        ops = [entry("ops", "Backup", "/vms/100")]
        roles = {"Change": ["User.Modify"], "Realm": ["Realm.AllocateUser"],
                 "Backup": ["VM.Backup"], "Store": [*WHOLE_STORAGE, *SPACE]}

        def counts(*acl, factors=broken, number=1, turn=False):
            fake = Cluster("bob@pve", [*sees, *stores, *acl], roles, {"ops": set()}, **{
                "/access/users": [{"userid": "bob@pve"}, {"userid": "ann@pve"}],
                "/access/domains": [{"realm": "pve", "type": "pve"}],
                "/access/tfa": factors, "/nodes/one/storage": [BACKUPS],
                "/nodes/one/storage/bk/content?backup": [
                    backup(100, when) for when in range(1, number + 1)]})
            climb = quenvelt.climb

            def turned(*args):
                full, found, unknown = climb(*args)
                return full, found[::-1], unknown

            with mock.patch.object(quenvelt, "climb", turned if turn else climb):
                self.found = fake.examine()["backups"][0]
            return self.found["deletable"], self.found["maybe"]

        self.assertEqual(counts(ann, resets), (0, 1))
        self.assertEqual(self.found["ways"], [{
            "how": "set a new password for ann@pve and delete 1 more of them", "only": factor,
            "needs": ["User.Modify on /access/groups", "Realm.AllocateUser on /access/realm/pve",
                      "VM.Backup", "Datastore.AllocateSpace on /storage/bk"]}])
        self.assertEqual(counts(ann, resets, number=2), (1, 1))  # it can prune the older one
        self.assertEqual(counts(ann, resets, factors=[]), (1, 0))
        self.assertEqual(counts(ann, resets, own), (1, 0))
        self.assertEqual(counts(ann), (0, 0))
        for turn in (False, True):  # a way without a condition counts first
            self.assertEqual(counts(ann, resets, *ops, turn=turn), (1, 0))
            self.assertEqual(len(self.found["ways"]), 1)
            self.assertIn('add bob@pve to the group "ops"', self.found["ways"][0]["how"])

    def test_a_note_names_the_condition(self):
        """What it gets later may depend on the second factor of another account."""
        acl = [entry("bob@pve", "PVEAuditor", "/access"),
               entry("bob@pve", "PVEUserAdmin", "/access"),
               entry("ann@pve", "PVEVMUser", "/vms")]
        for factors, end in (([], ""), (quenvelt.Refused(500, "broken"),
                                        " (if ann@pve has no second factor)")):
            fake = Cluster("bob@pve", acl, **{
                "/access/users": [{"userid": "bob@pve"}, {"userid": "ann@pve"}],
                "/access/domains": [{"realm": "pve", "type": "pve"}], "/access/tfa": factors})
            note = [note for note in fake.examine()["notes"] if "may not list now" in note]
            self.assertEqual(note, [
                "it gets rights on all guests, which it may not list now, if it does this first: "
                f"set a new password for ann@pve{end}"])

    def test_a_hidden_pool_that_takes_rights_away(self):
        """Its own entry on a storage does not count then, and this is no contradiction."""
        acl = [entry("bob@pve", "PVEAuditor", "/access"),
               entry("bob@pve", "PVEUserAdmin", "/access"),
               entry("bob@pve", "PVEAuditor", "/storage/bk"), entry("ops", "PVEVMUser", "/vms"),
               entry("bob@pve", "NoAccess", "/pool/lab")]
        fake = Cluster("bob@pve", acl, groups={"ops": set()}, pools={"lab": ["/storage/bk"]}, **{
            "/access/users": [{"userid": "bob@pve"}]})
        self.assertEqual(fake.on("/storage/bk"), {})
        report = fake.examine()
        self.assertEqual(report["unknown"], [])
        self.assertIn('rights on all guests', report["notes"][0])
        # Without such a pool, the server does not say why.
        fake = Cluster("bob@pve", acl[:-1], groups={"ops": set()}, **{
            "/access/users": [{"userid": "bob@pve"}]})
        rights_of = fake.rights_of
        fake.rights_of = lambda who, path: {} if path == "/storage/bk" else rights_of(who, path)
        rights = quenvelt.Rights(fake)
        self.assertIsNone(quenvelt.read_world(fake, "bob@pve", rights))

    def test_a_login_server_of_its_own(self):
        """Such a realm believes whatever its server says, and it may choose another server."""
        roles, realm = {"Realms": ["Realm.Allocate"]}, entry("bob@pve", "Realms", "/access/realm")
        sees = entry("bob@pve", "PVEAuditor", "/access")
        ann = entry("ann@corp", "Administrator", "/")

        def full(*acl, kind="ldap", user="bob@pve", factors=(), users=({"userid": "ann@corp"},),
                 **more):
            domains = [{"realm": "pve", "type": "pve"}, {"realm": "corp", "type": kind, **more}]
            fake = self.cluster(*acl, who=(), roles=roles, user=user, **{
                "/access/domains": domains, "/access/tfa": list(factors),
                "/access/users": [{"userid": "bob@pve"}, *users]})
            report = fake.examine()
            self.text = quenvelt.show(report)
            self.maybe = report["maybe"]["users"]
            return report["full_control"]

        want = ("send the logins of the realm corp to an {} of its own and log in as ann@corp, "
                "which gives it every right")
        for kind, server in (("ldap", "LDAP server"), ("ad", "LDAP server"),
                             ("openid", "OpenID provider")):
            found = full(ann, sees, realm, kind=kind)
            self.assertEqual(found, [{"how": want.format(server),
                                      "needs": ["Realm.Allocate on /access/realm"]}])
        ldap = want.format("LDAP server")
        self.assertEqual(full(ann, sees, realm, kind="pam"), [])
        self.assertEqual(full(ann, sees), [])
        # The right on one realm is not enough to change it.
        self.assertEqual(full(ann, sees, entry("bob@pve", "Realms", "/access/realm/corp")), [])
        # Nobody there who can do more
        self.assertEqual(full(sees, realm), [])
        self.assertEqual(self.maybe, [])
        self.assertEqual(full(entry("ann@corp", "PVEVMUser", "/vms"), sees, realm), [])
        # Members of a group, and a token that does this
        fake = self.cluster(entry("ops", "Administrator"), sees, realm, who=(), roles=roles,
                            groups={"ops": {"ann@corp"}}, **{
                                "/access/users": [{"userid": "ann@corp"}],
                                "/access/domains": [{"realm": "corp", "type": "ldap"}]})
        self.assertEqual(how(fake.examine()["full_control"]), [ldap])
        token = [entry("bob@pve!t", "Realms", "/access/realm"),
                 entry("bob@pve!t", "PVEAuditor", "/access")]
        self.assertEqual(how(full(ann, sees, realm, *token, user="bob@pve!t")), [ldap])
        own = [{**step, "ugid": "ann@corp!t"} for step in token]  # its user can do more than this
        own += [entry("ann@corp", role, "/access/realm") for role in ("Administrator", "Realms")]
        self.assertEqual(how(full(ann, *own, user="ann@corp!t")), [ldap])
        # Proxmox does not ask for a second factor after a login at an OpenID provider. The users
        # stay if the realm is deleted, so it can be made again for such a provider.
        factor = [{"userid": "ann@corp", "entries": [{"id": "x"}]}]
        again = ("delete the realm corp, add it again with an {} of its own and log in as "
                 "ann@corp, which gives it every right")
        change = entry("bob@pve", "PVEUserAdmin", "/access")
        right = entry("bob@pve", "Realms", "/access/realm")
        for kind, words in (("openid", want), ("ldap", again), ("ad", again)):
            words = words.format("OpenID provider")
            for more in ({"tfa": "oath"}, {"tfa": "oath", "factors": factor},
                         {"factors": factor}):
                self.assertEqual(full(ann, sees, realm, kind=kind, **more), [
                    {"how": words, "needs": ["Realm.Allocate on /access/realm"]}])
            self.assertEqual(how(full(ann, sees, change, right, factors=factor, kind=kind)),
                             [words])  # there is no need to change the user first
        # One that is switched off does not count.
        off = [{"userid": "ann@corp", "entries": [{"id": "x", "enable": 0}]}]
        self.assertEqual(full(ann, sees, realm, factors=off),
                         [{"how": ldap, "needs": ["Realm.Allocate on /access/realm"]}])
        # It does not list the second factors of all users, and not if one is switched off.
        some, unsure = {**sees, "propagate": 0}, quenvelt.NOT_SWITCHED_OFF.format("ann@corp")
        for kind, words in (("openid", want), ("ldap", again)):
            self.assertEqual(full(ann, some, realm, users=(), kind=kind), [
                {"how": words.format("OpenID provider"), "only": unsure,
                 "needs": ["Realm.Allocate on /access/realm"]}])
        fake = self.cluster(ann, some, realm, entry("bob@pve", "PVEUserAdmin", "/access/groups/x"),
                            who=(), roles=roles, groups={"x": {"ann@corp"}}, **{
                                "/access/users": [{"userid": "bob@pve"}, {"userid": "ann@corp"}],
                                "/access/domains": [{"realm": "corp", "type": "ldap"}]})
        self.assertEqual([step for step in fake.examine()["full_control"] if "only" in step], [])
        # One that is switched off stays so, unless it may change this user.
        off = [{"userid": "ann@corp", "enable": 0}]
        for kind in ("ldap", "openid"):
            self.assertEqual(full(ann, sees, realm, users=off, kind=kind), [])
            found = full(ann, sees, change, realm, users=off, kind=kind)
            self.assertIn("switched off, but it can switch it on", found[0]["only"])
            self.assertIn("User.Modify on /access/groups", found[0]["needs"])
        # Another user of the realm may only have rights on a guest.
        report = self.cluster(entry("ann@corp", "Agent", "/vms/100"), sees, realm,
                              entry("bob@pve", "See", "/vms"), who=(), roles=roles,
                              **{"/access/domains": [{"realm": "corp", "type": "ldap"}],
                                 "/access/users": [{"userid": "ann@corp"}]}).examine()
        self.assertEqual(report["full_control"], [])
        first = ldap.removesuffix(", which gives it every right")
        self.assertEqual(how(report["guests"][0]["ways"]), [f"{first} and {self.RUNS}"])
        # Without the permissions of the others, it cannot say more than that it can log in.
        self.assertEqual(full(ann, realm, users=()), [])
        self.assertEqual(self.maybe, ["*"])
        self.assertIn("MAYBE", self.text)
        self.assertIn("can log in as these users: some that it may not list", self.text)
        full(ann, realm, entry("bob@pve", "PVEUserAdmin", "/access/groups"),
             users=[{"userid": "ann@corp"}])
        self.assertEqual(self.maybe[0], "ann@corp")
        self.assertNotIn("*", self.maybe)
        users = [{"userid": name} for name in ("ann@corp", "eve@pve", "bob@corp")]
        for right, more in (("PVEAuditor", []), ("See", ["*"])):
            acl = [{**step, "ugid": "bob@corp"}
                   for step in (realm, entry("", right, "/access/groups"))]
            full(ann, *acl, users=users, user="bob@corp")
            self.assertEqual(self.maybe, ["ann@corp", *more])
        # A user that it can also make a token for is only named once.
        fake = self.cluster(ann, realm, entry("bob@pve", "PVEUserAdmin", "/access/groups/x"),
                            who=(), roles=roles, groups={"x": {"ann@corp"}}, **{
                                "/version": {"version": "8.4.1"}, "/access/users": users,
                                "/access/domains": [{"realm": "corp", "type": "ldap"}]})
        self.assertEqual(sorted(fake.examine()["maybe"]["users"]), ["*", "ann@corp", "bob@corp"])
        full(ann, realm, kind="pam")
        self.assertNotIn("MAYBE", self.text)

    def test_a_realm_that_is_gone_but_its_users_have_rights(self):
        """Adding the same realm can make an existing account or its remaining ACL useful."""
        roles = {"Realms": ["Realm.Allocate"]}
        sees = entry("bob@pve", "PVEAuditor", "/access")
        manages = entry("bob@pve", "Realms", REALMS)
        domains = [{"realm": name, "type": name} for name in ("pve", "pam")]

        def look(version="9.3.1", state="on", group=False, realm="corp", right=manages):
            name = f"ann@{realm}"
            account = {"userid": name, "enable": state != "off",
                       "expire": 1 if state == "expired" else 0}
            if group:
                account["groups"] = "ops"
            acl = [entry("ops" if group else name, "Administrator"), sees,
                   *([right] if right else [])]
            fake = self.cluster(*acl, who=(), roles=roles,
                                groups={"ops": {name}} if group else {}, **{
                "/version": {"version": version}, "/access/domains": domains,
                "/access/users": [{"userid": "bob@pve"}, *([] if state == "gone" else [account])],
                "/access/tfa": [{"userid": name, "entries": [{"id": "x"}]}]})
            return fake.examine()["full_control"]

        for version, state, group in itertools.product(
                ("8.4.1", "9.3.1"), ("on", "gone"), (False, True)):
            # A group member is still known when its account is not listed, so leave that case to
            # the tests for incomplete user lists; a known missing account uses its own ACL here.
            if group and state == "gone":
                continue
            with self.subTest(version=version, state=state, group=group):
                ways = look(version, state, group)
                self.assertTrue(ways)
                self.assertTrue(all("add the realm corp with an OpenID provider" in w["how"]
                                    for w in ways))
                self.assertTrue(all("only" not in w for w in ways))
                self.assertEqual("let it create ann@corp again" in ways[0]["how"], state == "gone")
        for state in ("off", "expired"):
            self.assertEqual(look(state=state), [])
        for realm in ("pve", "pam"):
            self.assertEqual(look(realm=realm), [])
        self.assertEqual(look(right=None), [])
        self.assertEqual(look(right=entry("bob@pve", "Realms", f"{REALMS}/corp")), [])
        self.assertIn("add the realm corp-prod", look(realm="corp-prod")[0]["how"])

    def test_what_a_login_from_a_provider_cannot_do(self):
        """Such a user has no password in Proxmox, which some changes ask for.

        A realm with an LDAP server gives the user one, but a second factor counts there.
        """
        roles = {"Realms": ["Realm.Allocate"], "Change": ["User.Modify", "Realm.AllocateUser"],
                 "Joins": ["User.Modify"]}
        needs = [f"Realm.Allocate on {REALMS}", "User.Modify on /access/groups",
                 "Realm.AllocateUser on /access/realm/pve"]
        first = {"ldap": "send the logins of the realm corp to an LDAP server of its own",
                 "openid": "delete the realm corp, add it again with an LDAP server of its own",
                 None: "add the realm corp with an LDAP server of its own"}
        end = (" and log in as ann@corp and set a new password for eve@pve, which gives it every "
               "right")
        sees, gone = entry("bob@pve", "PVEAuditor", "/access"), "if ann@corp has no second factor"
        past = "if it gets past the second factor of ann@corp"

        def full(kind, *more, factors=(), user="bob@pve", names=("ann@corp", "eve@pve"),
                 sees=sees, groups=None, **settings):
            realms = [{"realm": "pve", "type": "pve"}]
            if kind:
                realms.append({"realm": "corp", "type": kind, **settings})
            fake = self.cluster(
                sees, entry("eve@pve", "Administrator"), entry("bob@pve", "Realms", REALMS, 0),
                entry("ann@corp", "Change", "/access"), *more, who=(), roles=roles, user=user,
                groups=groups, **{
                    "/access/domains": realms, "/access/tfa": factors, "/access/users": [
                        {"userid": name} for name in ("bob@pve", *names)]})
            return {step["how"]: step.get("only") for step in fake.examine()["full_control"]}

        factor = [{"userid": "ann@corp", "entries": [{"id": "x"}]}]
        off = [{"userid": "ann@corp", "entries": [{"id": "x", "enable": 0}]}]
        broken = quenvelt.Refused(500, "broken")
        for kind, words in first.items():
            both = f"{gone} and if eve@pve has no second factor"
            for factors, only in (((), None), (off, None), (factor, past), (broken, both)):
                self.assertEqual(full(kind, factors=factors), {words + end: only})
            # The second factor of the realm is a setting of the realm, but not that of the user.
            strict = "switch off the second factor of the realm corp, " if kind == "ldap" else ""
            for factors, only in (((), None), (factor, past)):
                self.assertEqual(full(kind, factors=factors, tfa="oath"),
                                 {strict + words + end: only})
            # Whoever may change this user can remove it, but not with a token.
            member = {"groups": {"x": {"ann@corp"}}}
            change = entry("bob@pve", "Joins", "/access/groups/x")
            self.assertEqual(full(kind, change, factors=factor, **member),
                             {f"remove the second factor of ann@corp, {words}{end}": None})
            token = [entry("bob@pve!t", role, path, stays) for role, path, stays in (
                ("Joins", "/access/groups/x", 1), ("Realms", REALMS, 0),
                ("PVEAuditor", "/access", 1))]
            self.assertEqual(full(kind, change, *token, factors=factor, user="bob@pve!t",
                                  **member), {words + end: past})
            # It does not list the second factors of all users, whatever it may do later.
            some, unsure = {**sees, "propagate": 0}, quenvelt.NOT_SWITCHED_OFF.format("ann@corp")
            self.assertEqual(full(kind, sees=some, names=("eve@pve",)),
                             {words + end: f"{unsure} and {gone}"})
            joins = [entry("bob@pve", "Joins", f"/access/groups/{name}")
                     for name in ("look", "ops")]
            groups = {"look": set(), "ops": {"bob@pve"}}
            # Even if it can change every user, this one may be gone.
            for role in ("PVEAuditor", "Joins"):
                found = full(kind, *joins, entry("look", role, "/access/groups"), sees=some,
                             names=("eve@pve",), groups=groups)
                self.assertEqual(found, {words + end: f"{unsure} and {gone}"})
        self.assertEqual(self.cluster(
            sees, entry("eve@pve", "Administrator"), entry("bob@pve", "Realms", REALMS, 0),
            entry("ann@corp", "Change", "/access"), who=(), roles=roles, **{
                "/access/domains": [{"realm": "pve", "type": "pve"},
                                    {"realm": "corp", "type": "ldap"}],
                "/access/users": [{"userid": name} for name in ("bob@pve", "ann@corp", "eve@pve")]
            }).examine()["full_control"][0]["needs"], needs)

    def test_a_group_from_a_provider(self):
        """Whoever adds a realm says in which groups its users are, if their names fit."""
        roles = {"Realms": ["Realm.Allocate"]}
        sees = entry("bob@pve", "PVEAuditor", "/access")
        realm = entry("bob@pve", "Realms", "/access/realm")

        def full(group, version="9.3.1", realms=(), acl=(sees, realm), role="Administrator",
                 listed=()):
            fake = self.cluster(
                *acl, entry(group, role), who=(), roles=roles, groups={group: set()},
                **{"/access/domains": [{"realm": "pve", "type": "pve"}, *realms],
                   "/version": {"version": version}, "/nodes/one/apt/versions": list(listed)})
            self.report = fake.examine()
            return self.report["full_control"]

        end = 'log in as a new user in the group "{}", which gives it every right'
        new = "add the realm {} with an OpenID provider of its own and "
        found = full("staff-office")
        self.assertEqual(found, [{"how": new.format("office") + end.format("staff-office"),
                                  "needs": ["Realm.Allocate on /access/realm"]}])
        self.assertEqual(len(full("staff-office", "8.4.1")), 1)
        # The package counts, and a node with an older version of Proxmox VE can have a new one.
        newer = "with libpve-access-control 8.2.1 or later"
        audit, listed = entry("bob@pve", "PVEAuditor", "/nodes"), [
            {"Package": "libpve-access-control", "OldVersion": "8.2.0"}]
        for version in ("8.3.1", None):  # None is an answer without a version
            self.assertEqual([step["only"] for step in full("staff-office", version)], [newer])
            for package, count in (("8.2.0", 0), ("8.2.1", 1), ("8.2.2", 1)):
                listed[0]["OldVersion"] = package
                found = full("staff-office", version, acl=(sees, realm, audit), listed=listed)
                self.assertEqual([step.get("only") for step in found], [None] * count, package)
        self.assertEqual(full("staff-office", acl=(sees,)), [])
        for group in ("staff", "-office", "staff-", "staff-o", "staff-1st", "staff-pam",
                      "staff-" + "x" * 33):
            groups = [{"realm": "pam", "type": "pam"}]
            self.assertEqual(full(group, realms=groups), [], group)
        # Every - can be the one between both names.
        self.assertIn("add the realm b-cd with", full("a-b-cd")[0]["how"])
        # A realm that is there can get another server, but not one that is built in.
        office = {"realm": "office", "type": "openid"}
        self.assertEqual(how(full("staff-office", realms=[office])), [
            "send the logins of the realm office to an OpenID provider of its own and "
            + end.format("staff-office")])
        for kind in ("ldap", "ad"):
            self.assertEqual(how(full("staff-office", realms=[{**office, "type": kind}])), [
                "delete the realm office, add it again with an OpenID provider of its own and "
                + end.format("staff-office")])
        for kind in ("pam", "pve"):
            self.assertEqual(full("staff-office", realms=[{**office, "type": kind}]), [])
        # A group with fewer rights
        full("staff-office", role="Agent", acl=(sees, realm, entry("bob@pve", "See", "/vms")))
        join = 'log in as a new user in the group "staff-office"'
        self.assertEqual(how(self.report["guests"][0]["ways"]),
                         [new.format("office") + f"{join} and {self.RUNS}"])
        # If it does not see what the groups may do, it can only say which ones it can join.
        sees = entry("bob@pve", "PVEAuditor", "/access/groups")
        listed[0]["OldVersion"] = "8.2.0"
        for version, more, want in (("9.3.1", (), ["staff-office"]), ("8.3.1", (audit,), []),
                                    ("8.3.1", (), ["staff-office"])):
            found = full("staff-office", version, acl=(sees, realm, *more), listed=listed)
            self.assertEqual(found, [])
            self.assertEqual(self.report["maybe"]["groups"], want)

    def test_permissions_of_a_group_or_user_that_is_gone(self):
        """They can stay, such as after the sync of a realm, and count for a new one again."""
        end = ", which gives it every right"
        users = [entry("bob@pve", role, "/access") for role in ("PVEAuditor", "Users")]
        roles = {"Users": ["User.Modify", "Realm.AllocateUser"], "Realms": ["Realm.Allocate"]}

        def full(*acl, who=None, kind="ldap", listed=("bob@pve",), **more):
            fake = self.cluster(*acl, who=who, roles=roles, **{
                "/access/users": [{"userid": name} for name in listed],
                "/access/domains": [{"realm": "pve", "type": "pve"},
                                    {"realm": "corp", "type": kind}], **more})
            self.report = fake.examine()
            return self.report["full_control"]

        old = entry("old", "Administrator")
        found = full(old)
        self.assertEqual(how(found), ['create the group "old" again and add bob@pve to the group '
                                      f'"old"{end}'])
        self.assertIn("Group.Allocate on /access/groups", found[0]["needs"])
        self.assertEqual(how(full(old, groups={"old": set()})),
                         ['add bob@pve to the group "old", which can do everything'])
        self.assertEqual(full(old, who=users), [])  # it cannot make a group
        self.assertEqual(self.report["unknown"], [])
        # A user that is gone, and one that is not
        eve = entry("eve@pve", "Administrator")
        found = full(eve)
        self.assertEqual(how(found), [f"create the user eve@pve again{end}"])
        self.assertEqual(found[0]["needs"], ["User.Modify on /access/groups",
                                             "Realm.AllocateUser on /access/realm/pve"])
        self.assertEqual(how(full(eve, listed=("bob@pve", "eve@pve"))),
                         ["set a new password for eve@pve, who can do everything"])
        self.assertEqual(full(entry("eve@corp", "Administrator")), [])  # it has no password there
        # An OpenID provider creates what is missing, whatever else the account may do.
        realms = [entry("bob@pve", "PVEAuditor", "/access"),
                  entry("bob@pve", "Realms", "/access/realm")]
        send = "delete the realm corp, add it again with an OpenID provider of its own"
        for kind, words in (("ldap", send), ("openid", "send the logins of the realm corp to an "
                                             "OpenID provider of its own")):
            found = full(entry("eve@corp", "Administrator"), who=realms, kind=kind)
            self.assertEqual(how(found), [
                f"{words}, let it create eve@corp again and log in as this user{end}"])
            self.assertEqual(found[0]["needs"], ["Realm.Allocate on /access/realm"])
        self.assertEqual(how(full(entry("staff-corp", "Administrator"), who=realms)), [
            f'{send}, let it create the group "staff-corp" again and log in as a new user in the '
            f'group "staff-corp"{end}'])
        self.assertEqual(full(eve, who=realms), [])
        # In other cases it only knows the name.
        see = {**entry("bob@pve", "PVEAuditor", "/access"), "propagate": 0}
        some = [see, entry("bob@pve", "PVEUserAdmin", "/access/realm/pve"),
                entry("bob@pve", "All", "/access/groups/old")]
        found = full(old, who=some)
        self.assertEqual(how(found), [
            'create a new user in the group "old", which can do everything'])
        self.assertEqual(found[0]["only"], 'if the group "old" still exists')
        # The same if it may change every user, and only an entry on that group hides it.
        some = [entry("bob@pve", "PVEAuditor", "/access"),
                entry("bob@pve", "PVEUserAdmin", "/access")]
        hides = entry("bob@pve", "Realms", "/access/groups/old")
        for acl, only in (([*some, hides], 'if the group "old" still exists'), (some, None)):
            report = self.cluster(old, who=acl, roles=roles).examine()
            first = report["full_control"][0]
            self.assertEqual(first.get("only"), only)
            self.assertIn(f"Full control of Proxmox: {'MAYBE' if only else 'YES'}",
                          quenvelt.show(report))

    def test_a_user_with_only_an_entry_left(self):
        """The list does not have this one, but it may also be one that the account cannot see."""
        # With this one, it sees who is in a group, but not if these users are still there.
        roles, still = {"All": [ADMIN, "Group.Allocate"]}, "if the account eve@pve is still there"
        acl = [entry("bob@pve", "PVEAuditor", "/access"), entry("eve@pve", "Administrator"),
               entry("bob@pve", "All", "/access/groups"),
               entry("bob@pve", "PVEUserAdmin", "/access/realm/pve")]
        for listed, groups, only in (
            (("bob@pve",), {}, still), (("bob@pve", "eve@pve"), {}, None),
            (("bob@pve",), {"a": {"eve@pve"}}, still),
        ):
            found = self.cluster(*acl, who=(), roles=roles, groups=groups, **{
                "/access/users": [{"userid": name} for name in listed]}).examine()
            ways = [step for step in found["full_control"] if "set a new password" in step["how"]]
            self.assertEqual([step.get("only") for step in ways], [only], (listed, groups))

    def test_a_member_of_a_group_who_is_gone(self):
        """The sync of a realm can remove a user, but not from the groups. Nobody can use it."""
        roles = {"Users": ["User.Modify"], "Realms": ["Realm.Allocate"]}
        sees = entry("bob@pve", "PVEAuditor", "/access")
        for blocked in (False, True):  # it sees all users, or only those in this group
            more = [sees, entry("bob@pve", "Users", "/access/groups/ops")]
            if blocked:
                more.append(entry("bob@pve", "NoAccess", "/access/groups"))
            for name, version, listed in itertools.product(
                ("amy@corp", "amy@pve"), ("8.4.21", "9.1.2", "9.3.1"), (True, False)
            ):
                there = ["bob@pve", *([name] if listed else [])]
                report = self.cluster(
                    *more, entry("ops", "Administrator"), who=(), roles=roles,
                    groups={"ops": {name}}, **{
                        "/version": {"version": version},
                        "/access/users": [{"userid": one} for one in there],
                        "/access/domains": [{"realm": "pve", "type": "pve"},
                                            {"realm": "corp", "type": "ldap"}]}).examine()
                want = [f"make an API token for {name}, who can do everything"]
                want = want if listed and version == "8.4.21" else []
                self.assertEqual(how(report["full_control"]), want, (name, version, blocked))
                told = [text for text in report["unknown"] if f"for {name}" in text]
                self.assertEqual(len(told), int(listed and version == "9.1.2"), told)
        # An OpenID provider lets the server create this user again, who is still in the group.
        for listed in (True, False):
            there = ["bob@pve", *(["amy@sso"] if listed else [])]
            report = self.cluster(
                sees, entry("bob@pve", "Realms", "/access/realm"), entry("ops", "Administrator"),
                who=(), roles=roles, groups={"ops": {"amy@sso"}}, **{
                    "/access/users": [{"userid": one} for one in there],
                    "/access/domains": [{"realm": "sso", "type": "openid"}]}).examine()
            again = "log in as amy@sso" if listed else "let it create amy@sso again and log in as "
            step = report["full_control"][0]
            self.assertIn(again, step["how"])
            self.assertIsNone(step.get("only"))

    def test_the_role_that_it_changes_first(self):
        """Without this step, the server refuses the rest."""
        roles = {"Edit": ["Sys.Modify", "Sys.Audit"], "Other": ["VM.Audit"]}
        root, first = "make an API token for root@pam", "put every right into the role Edit and "
        ops = 'add bob@pve to the group "ops"'
        top = [entry("bob@pve", "Edit", "/access")]
        beside = [*top, entry("bob@pve", "Users", "/access/groups")]
        roles["Users"] = ["User.Modify"]
        for acl, version, want in (
            (top, "8.4.21", first + root),
            (beside, "8.4.21", root),
            (top, "9.3.1", f"{first}{ops}, which can do everything"),
            (beside, "9.3.1", f"{ops}, which can do everything"),
        ):
            found = self.cluster(*acl, entry("ops", "Administrator"), who=(), roles=roles,
                                 groups={"ops": set()},
                                 **{"/version": {"version": version}}).examine()
            self.assertEqual(found["full_control"][0]["how"], want)
            if acl is top:  # the same if this entry does not go down to the groups
                here = {**top[0], "propagate": 0}
                found = self.cluster(here, entry("ops", "Administrator"), who=(), roles=roles,
                                     groups={"ops": set()},
                                     **{"/version": {"version": version}}).examine()
                self.assertEqual(found["full_control"][0]["how"], want)
        found = self.cluster(*top, entry("ops", "Other"), who=(), roles=roles,
                             groups={"ops": set()}).examine()["full_control"][0]
        self.assertEqual(found["how"], f"{first}the role Other and {ops}")

    def test_which_groups_a_user_leaves(self):
        """A move to other groups says so, even if the user only has to leave one."""
        roles = {"Joins": ["User.Modify"], "Runs": ["VM.Audit", AGENT_RIGHT]}
        acl = [entry("bob@pve", "PVEAuditor", "/access"), entry("bob@pve", "Runs", "/vms"),
               entry("off", "NoAccess", "/vms/100")]
        some = [entry("bob@pve", "Joins", f"/access/groups/{name}") for name in ("off", "mine")]
        whole = [entry("bob@pve", "Joins", "/access/groups")]
        for more, where in ((some, 'move bob@pve from its groups to the group "mine"'),
                            (whole, 'take bob@pve out of the group "off"')):
            found = self.ways(*acl, *more, who=(), roles=roles,
                              groups={"off": {"bob@pve"}, "mine": set()})
            self.assertTrue(found[0]["how"].startswith(f"{where} and run commands"),
                            found[0]["how"])

    def test_users_that_it_does_not_see(self):
        """One of these may be gone, but not the permissions of that user."""
        see = {**entry("bob@pve", "PVEAuditor", "/access"), "propagate": 0}
        realm = entry("bob@pve", "PVEUserAdmin", "/access/realm/pve")
        team = entry("bob@pve", "PVEUserAdmin", "/access/groups/team")
        eve = entry("eve@pve", "Administrator")
        note = "it may not see if these users still exist: eve@pve. If one does not, it can create"
        roles = {"Groups": ["Group.Allocate"]}

        def noted(*acl, listed=("bob@pve",)):
            fake = self.cluster(*acl, who=(), groups={"team": set()}, roles=roles, **{
                "/access/users": [{"userid": name} for name in listed],
                "/access/domains": [{"realm": name, "type": kind} for name, kind in (
                    ("pve", "pve"), ("pam", "pam"), ("corp", "ldap"))]})
            report = fake.examine()
            self.assertEqual(report["full_control"], [])
            found = [text for text in report["notes"] if "these users still exist" in text]
            self.assertEqual([text for text in found if not text.startswith(note)], [])
            return bool(found)

        self.assertTrue(noted(see, realm, team, eve))
        self.assertFalse(noted(see, realm, eve))
        self.assertFalse(noted(see, team, eve))
        self.assertFalse(noted(see, realm, team))
        self.assertFalse(noted(see, realm, team, entry("eve@corp", "Administrator")))
        realms = {**realm, "path": "/access/realm"}  # the others have no password here
        for name in ("eve@corp", "eve@pam"):
            self.assertFalse(noted(see, realms, team, entry(name, "Administrator")))
        self.assertTrue(noted(see, realms, team, eve))
        both = ("bob@pve", "eve@pve")
        self.assertFalse(noted(see, realm, team, entry("eve@pve", "See"), listed=both))
        # A new user has to be in a group, and this one is gone or may be.
        gone = entry("old", "See", "/vms/100")
        old = entry("bob@pve", "PVEUserAdmin", "/access/groups/old")
        self.assertFalse(noted(see, realm, old, gone, eve))
        self.assertTrue(noted(see, realm, old, gone, eve,
                              entry("bob@pve", "Groups", "/access/groups")))
        note = note[: note.index(" can create")] + (
            ' can create that user again (if the group "old" still exists), who then has the')
        self.assertTrue(noted(see, realm, {**old, "roleid": "All"}, gone, eve))
        many = [entry(f"u{number}@pve", "Administrator") for number in range(7)]
        fake = self.cluster(see, realm, team, *many, who=(), groups={"team": set()})
        self.assertIn("u3@pve, u4@pve and 2 more. If", quenvelt.show(fake.examine()))

    def test_members_of_a_group_that_it_does_not_see(self):
        """It could be one of them, if it knew their names."""
        see = {**entry("bob@pve", "PVEAuditor", "/access"), "propagate": 0}
        realm = entry("bob@pve", "Realms", "/access/realm")
        text = 'it may not see who is in the group "ops", and could log in as one of these users'
        for role, acl, want in (
            ("Administrator", [see, realm], [text]), ("Administrator", [see], []),
            ("Administrator", [entry("bob@pve", "PVEAuditor", "/access"), realm], []),
        ):
            fake = self.cluster(*acl, entry("ops", role), who=(), groups={"ops": {"ann@corp"}},
                                roles={"Realms": ["Realm.Allocate"]}, **{
                                    "/access/users": [{"userid": "bob@pve"}],
                                    "/access/domains": [{"realm": "corp", "type": "ldap"}]})
            if not want and realm in acl:
                fake.answers["/access/users"].append({"userid": "ann@corp", "groups": "ops"})
            report = fake.examine()
            self.assertEqual(report["unknown"], want)
            self.assertEqual("may be one" in quenvelt.show(report), bool(want))

    def test_the_members_of_a_pool_cannot_be_read(self):
        """The report says that ways can be missing."""
        for answers, noted in (({}, 0), ({"/pools": quenvelt.Refused(500, "broken")}, 1)):
            fake = Cluster("bob@pve", [entry("bob@pve", "PVEAuditor")],
                           pools={"lab": ["/vms/100"]}, **answers)
            notes = [note for note in fake.examine()["notes"]
                     if note.startswith("the members of the pool lab could not be read")]
            self.assertEqual(len(notes), noted)

    def test_a_group_that_it_does_not_see_can_hold_a_user_back(self):
        """Its permissions can take away what the user has, and so it matters who is in it."""
        roles = {"Realms": ["Realm.Allocate"], "Agent": ["VM.Audit", AGENT_RIGHT]}
        realm = entry("bob@pve", "Realms", "/access/realm")
        hold = 'if ann@corp is not in the group "hold"'

        def look(*acl, inherited=0, users=(), kind="ldap", version="9.3.1"):
            see = {**entry("bob@pve", "PVEAuditor", "/access"), "propagate": inherited}
            fake = self.cluster(
                see, realm, *acl, entry("ann@corp", "Agent", "/vms"),
                entry("bob@pve", "PVEAuditor", "/vms"), who=(), roles=roles,
                groups={"hold": {"ann@corp"}}, **{
                    "/version": {"version": version},
                    "/cluster/resources": [guest(100)],
                    "/nodes/one/qemu/100/config": {"agent": 1},
                    "/access/users": [{"userid": "bob@pve"}, *users],
                    "/access/domains": [{"realm": "corp", "type": kind}]})
            return fake.examine()["guests"][0]["ways"]

        holds = entry("hold", "NoAccess", "/vms/100")
        for kind in ("ldap", "openid"):
            found = look(holds, kind=kind)
            self.assertTrue(found)
            for step in found:
                left = "out of all groups" in step["how"]
                self.assertEqual(hold in step["only"], not left, step)
        # Another role there can take away less than it adds, but it replaces what comes from above.
        self.assertTrue(all(hold in step["only"] for step in look(
            entry("hold", "PVEAuditor", "/vms/100"), version="8.4.1")))
        # It does not matter if the group only adds something, or if it sees who is in it.
        for found in (look(entry("hold", "Agent", "/vms/100")), look(),
                      look(entry("hold", "NoAccess", "/storage/x"), users=[
                          {"userid": "ann@corp", "groups": ""}])):
            self.assertTrue(found)
            self.assertNotIn("hold", str(found))
        found = look(holds, inherited=1, users=[{"userid": "ann@corp", "groups": "hold"}])
        self.assertTrue(found)
        self.assertTrue(all("out of all groups" in step["how"] for step in found))

    def test_an_own_provider_changes_the_groups_of_a_user(self):
        """It says in which groups a user is, and the realm can have the user leave all others."""
        roles = {"Realms": ["Realm.Allocate"], "Edit": ["Sys.Modify"]}
        sees = entry("bob@pve", "PVEAuditor", "/access")
        realm = entry("bob@pve", "Realms", "/access/realm")

        def full(*acl, kind="openid", version="9.3.1", **groups):
            fake = self.cluster(sees, realm, *acl, who=(), roles=roles, groups=groups, **{
                "/version": {"version": version}, "/access/users": [
                    {"userid": name, "groups": ",".join(g for g in groups if name in groups[g])}
                    for name in ("bob@pve", "ann@corp")],
                "/access/domains": [{"realm": "pve", "type": "pve"},
                                    {"realm": "corp", "type": kind}]})
            self.found = fake.examine()["full_control"]
            return how(self.found)

        send = "send the logins of the realm corp to an OpenID provider of its own"
        again = "delete the realm corp, add it again with an OpenID provider of its own"
        end = "log in as ann@corp, which gives it every right"
        ann, deny = entry("ann@corp", "Administrator"), entry("deny", "NoAccess", "/access")
        self.assertEqual(full(ann), [f"{send} and {end}"])
        # A group holds this user back on one path, and leaving it needs no right on users.
        edit = entry("ann@corp", "Edit")
        fill = "log in as ann@corp and put every right into the role Edit" + end[end.index(","):]
        for kind, words in (("openid", send), ("ldap", again)):
            self.assertEqual(full(edit, deny, kind=kind, deny={"ann@corp"}),
                             [f"{words} that takes ann@corp out of all groups and {fill}"])
            found = full(edit, deny, kind=kind, version="8.3.1", deny={"ann@corp"})
            self.assertEqual(found, [f"{words} that takes ann@corp out of all groups and {fill}"])
            self.assertEqual(self.found[0]["only"], "with libpve-access-control 8.2.1 or later")
            self.assertEqual(full(ann, kind=kind, version="8.3.1")[0].count("groups"), 0)
            self.assertNotIn("only", self.found[0])
        own = entry("ann@corp", "NoAccess", "/access")
        self.assertEqual(full(edit, own, deny, deny={"ann@corp"}), [])
        # It can also put the user into groups with the name of the realm.
        see, ops = entry("ann@corp", "See", "/vms"), entry("ops-corp", "Administrator")
        for kind, words in (("openid", send), ("ldap", again)):
            found = full(see, ops, kind=kind, **{"ops-corp": set()})
            self.assertEqual(found, [f'{words} that puts ann@corp into the group "ops-corp" and '
                                     + end])
        # This user has two groups, and may only be in one of them.
        both = {"ops-corp": {"ann@corp"}, "deny": {"ann@corp"}}
        found = full(entry("ops-corp", "Edit"), deny, **both)
        self.assertEqual(found, [f'{send} that puts ann@corp only into the group "ops-corp" and '
                                 + fill])

    def test_delete_a_group_that_holds_it_back(self):
        """The permissions of a group go with it, and that takes no right on its members."""
        roles = {"Groups": ["Group.Allocate"]}
        acl = [entry("bob@pve", "PVEAuditor", "/access"), entry("bob@pve", "Agent"),
               entry("deny", "NoAccess", "/vms/100")]
        may = entry("bob@pve", "Groups", "/access/groups")
        found = self.ways(*acl, may, who=(), roles=roles, groups={"deny": {"bob@pve"}})
        self.assertEqual(how(found), [f'delete the group "deny" and {self.RUNS}'])
        self.assertEqual(found[0]["needs"], ["Group.Allocate on /access/groups", AGENT_RIGHT])
        self.assertEqual(self.ways(*acl, who=(), roles=roles, groups={"deny": {"bob@pve"}}), [])
        # The right to change users is enough to leave the group, and others may need it.
        found = self.ways(*acl, entry("bob@pve", "PVEUserAdmin", "/access/groups"), who=(),
                          groups={"deny": {"bob@pve"}})
        self.assertIn('take bob@pve out of the group "deny"', found[0]["how"])

    def test_set_a_password_before_removing_its_group(self):
        roles = {"Users": ["User.Modify"], "Realm": ["Realm.AllocateUser"],
                 "Groups": ["Group.Allocate"]}
        mine = [entry("bob@pve", "PVEAuditor", "/access"),
                entry("bob@pve", "Users", "/access/groups/deny"),
                entry("bob@pve", "Realm", "/access/realm/pve"),
                entry("bob@pve", "Groups", "/access/groups"),
                entry("bob@pve", "See", "/vms/100")]
        others = [entry("eve@pve", "Agent", "/vms"),
                  entry("deny", "NoAccess", "/vms/100")]
        for version in ("8.4.21", "9.3.1"):
            agent = "VM.Monitor" if version.startswith("8") else AGENT_RIGHT
            roles["Agent"] = ["VM.Audit", agent]
            for members in ({"eve@pve"}, {"bob@pve", "eve@pve"}):
                found = self.ways(*others, who=mine, roles=roles, groups={"deny": members},
                                  **{"/version": {"version": version}})
                self.assertEqual(how(found), ["set a new password for eve@pve and delete the "
                                             'group "deny" and log in as eve@pve and ' + self.RUNS])
                self.assertIn("Group.Allocate on /access/groups", found[0]["needs"])
                self.assertIn("Realm.AllocateUser on /access/realm/pve", found[0]["needs"])
        roles["Agent"] = ["VM.Audit", AGENT_RIGHT]
        for missing in ("Users", "Realm", "Groups"):
            less = [one for one in mine if one["roleid"] != missing]
            self.assertEqual(self.ways(*others, who=less, roles=roles,
                                      groups={"deny": {"eve@pve"}}), [])
        own = entry("eve@pve", "NoAccess", "/vms/100")
        self.assertEqual(self.ways(*others, own, who=mine, roles=roles,
                                  groups={"deny": {"eve@pve"}}), [])

    def test_group_removals_keep_the_right_until_the_last_one(self):
        roles = {"Users": ["User.Modify"], "Realm": ["Realm.AllocateUser"],
                 "Groups": ["Group.Allocate"]}
        acl = [entry("bob@pve", "PVEAuditor", "/access"),
               entry("bob@pve", "Users", "/access/groups/a"),
               entry("bob@pve", "Realm", "/access/realm/pve"),
               entry("bob@pve", "See", "/vms/100"), entry("eve@pve", "Agent", "/vms"),
               *(entry(name, "NoAccess", "/vms/100") for name in ("a", "b"))]
        groups = {name: {"bob@pve", "eve@pve"} for name in ("a", "b")}
        for last, first in (("a", "b"), ("b", "a")):
            found = self.ways(*acl, entry(last, "Groups", "/access/groups"), who=(),
                              roles=roles, groups=groups)
            self.assertEqual(len(found), 1)
            self.assertIn(f'delete the group "{first}" and delete the group "{last}"',
                          found[0]["how"])
            self.assertTrue(found[0]["how"].endswith("log in as eve@pve and " + self.RUNS))
        self.assertEqual(self.ways(*acl, who=(), roles=roles, groups=groups), [])

    def test_give_rights_to_another_account(self):
        """This helps if an entry for the account itself is in the way further down."""
        sees = entry("bob@pve", "PVEAuditor", "/access")
        less = entry("bob@pve", "See", "/vms/100")
        deny = entry("deny", "NoAccess", "/vms/100")
        team = entry("bob@pve", "Users", "/access/groups/team")
        realm = entry("bob@pve", "PVEUserAdmin", "/access/realm/pve")
        give = {**entry("bob@pve", "Hand", "/vms"), "propagate": 0}
        eve, takes = entry("eve@pve", "Agent", "/vms/100"), "give itself every right on it"
        roles = {"Users": ["User.Modify"], "Hand": [ADMIN], "Realms": ["Realm.Allocate"],
                 "Pools": ["Pool.Allocate", "Pool.Audit", "VM.Audit", AGENT_RIGHT]}

        def ways(*acl, version="9.3.1", groups=None, user="bob@pve", pools=None, **more):
            groups = {"team": {"eve@pve"}, **(groups or {})}
            names = {"bob@pve", "eve@pve", "ann@corp"}
            fake = self.cluster(sees, *acl, who=(), roles=roles, groups=groups, user=user,
                                pools=pools, **{
                "/version": {"version": version}, "/access/tfa": [], "/access/users": [
                    {"userid": name, "groups": ",".join(g for g in groups if name in groups[g])}
                    for name in sorted(names)],
                "/access/domains": [{"realm": "pve", "type": "pve"},
                                    {"realm": "corp", "type": "openid"}], **more})
            self.report = fake.examine()
            self.assertEqual(self.report["full_control"], [])
            return how(next((g["ways"] for g in self.report["guests"] if g["id"] == 100), []))

        # A token with limits is not refused for another user, but has no right that nobody gives.
        gives = "give {} every right on /vms and "
        limited = "make a limited API token for eve@pve and "
        want = [limited + gives.format("it") + self.RUNS]
        for version in ("9.3.1", "9.2.31"):
            self.assertEqual(ways(less, team, give, eve, version=version), want)
        self.assertEqual(ways(less, team, eve), [])
        self.assertEqual(ways(less, give, eve), [])
        self.assertEqual(ways(less, team, give, entry("eve@pve", "NoAccess", "/vms/100")), [])
        # A group is in the way, and not an entry of its own.
        self.assertEqual(ways(deny, team, give, eve, groups={"deny": {"bob@pve"}}), want)
        # It never has more than its user, who may need these rights first.
        self.assertEqual(ways(less, team, give),
                         [limited + gives.format("it and eve@pve") + takes])
        # An old version does not refuse the token of a user, which has all rights of that user.
        token = "make an API token for eve@pve and "
        self.assertEqual(ways(less, team, give, eve, version="8.4.1"), [token + self.RUNS])
        self.assertEqual(ways(less, team, give, version="8.4.1"),
                         [token + gives.format("this user") + takes])
        # A user of its own, in any group that it may change
        new = 'create a new user in the group "team" and '
        self.assertEqual(ways(less, team, realm, give), [new + gives.format("this user") + takes])
        # Nothing is in the way.
        self.assertEqual(ways(entry("bob@pve", "See", "/vms"), team, give, eve), [takes])
        needs = [step["needs"] for g in self.report["guests"] for step in g["ways"]]
        self.assertEqual(needs, [[f"{ADMIN} on /vms"]])
        # A login server of its own
        self.assertEqual(ways(less, give, entry("bob@pve", "Realms", "/access/realm")), [
            "send the logins of the realm corp to an OpenID provider of its own and log in as a "
            f"new user and {gives.format('this user')}{takes}"])
        # Without the right to change all permissions, it can pass on a role with what it has.
        pool, lab = entry("bob@pve", "Pools", "/pool/lab"), {"lab": ["/vms/100"]}
        out = entry("bob@pve", "NoAccess", "/vms/100")
        self.assertEqual(ways(out, team, realm, pool, pools=lab), [
            f"{new}give this user the role Pools on /pool/lab and {self.RUNS}"])
        self.assertEqual(ways(out, team, pool, pools=lab), [
            f"{limited}give it and eve@pve the role Pools on /pool/lab and {self.RUNS}"])
        self.assertEqual(ways(out, team, pool, eve, pools=lab), [
            f"{limited}give it the role Pools on /pool/lab and {self.RUNS}"])

    def test_complementary_rights_on_the_same_guest(self):
        roles = {"Users": ["User.Modify"], "Realm": ["Realm.AllocateUser"],
                 "Cloud": ["VM.Audit", "VM.Allocate", "VM.Config.Cloudinit"],
                 "Media": ["VM.Audit", "VM.Config.CDROM", "VM.PowerMgmt"]}
        mine = [entry("bob@pve", "PVEAuditor", "/access"),
                entry("bob@pve", "Users", "/access/groups/team"),
                entry("bob@pve", "Realm", "/access/realm/pve")]
        config = {"agent": 0, "ostype": "l26", "ide2": "none,media=cdrom"}

        def ways(*acl, version="9.3.1", own=None):
            return self.ways(*acl, who=mine, roles=roles if own is None else own,
                             groups={"team": {"eve@pve"}}, **{
                                 "/version": {"version": version},
                                 "/nodes/one/qemu/100/config": config})

        for version in ("8.4.21", "9.3.1"):
            for stays in (0, 1):
                acl = [entry("bob@pve", "Cloud", "/vms/100", stays),
                       entry("eve@pve", "Media", "/vms/100")]
                found = ways(*acl, version=version)
                self.assertEqual(len(found), 1)
                self.assertIn("give this user the role Cloud on /vms/100", found[0]["how"])
                self.assertIn("add a cloud-init drive", found[0]["how"])
                self.assertEqual(found[0]["only"], CLOUD)
                self.assertIn("VM.Allocate on /vms/100", found[0]["needs"])
        for missing in ("VM.Allocate", "VM.Config.Cloudinit", "VM.Config.CDROM"):
            less = {name: [right for right in rights if right != missing]
                    for name, rights in roles.items()}
            self.assertEqual(ways(*acl, own=less), [])
        self.assertEqual(ways(acl[0], entry("eve@pve", "Media", "/vms/101")), [])
        self.assertEqual(ways(*acl, entry("eve@pve", "NoAccess", "/vms/100")), [])

    def test_remove_an_entry_that_gives_it_less(self):
        """Some rights on a path are enough to remove the entries of others there."""
        roles = {"Less": ["VM.Audit", "VM.Allocate"]}
        sees = [entry("bob@pve", "PVEAuditor", "/access")]
        whole = entry("bob@pve", "Agent", "/vms")

        def ways(*acl, groups=None, user="bob@pve", **more):
            return self.ways(*sees, *acl, who=(), roles=roles, groups=groups, user=user, **more)

        found = ways(whole, entry("bob@pve", "Less", "/vms/100"))
        self.assertEqual(found, [{
            "how": f"remove the permissions of bob@pve on /vms/100 and {self.RUNS}",
            "needs": ["VM.Allocate on /vms/100", AGENT_RIGHT],
            "only": "if the agent runs in the guest and allows it"}])
        # It needs this right there, and it can only remove what it has itself.
        roles["Other"] = ["VM.Audit", "VM.Console"]
        self.assertNotIn("remove", str(ways(whole, entry("bob@pve", "Other", "/vms/100"))))
        self.assertNotIn("remove", str(ways(whole, entry("bob@pve", "NoAccess", "/vms/100"))))
        self.assertNotIn("remove", str(ways(entry("bob@pve", "Less", "/vms/100"))))
        # The entries of its groups
        groups = {"a": {"bob@pve"}, "b": {"bob@pve"}, "c": set()}
        acl = [entry(name, "Less", "/vms/100") for name in "abc"]
        found = ways(entry("bob@pve", "Agent", "/vms"), *acl, groups=groups)
        self.assertIn('remove the permissions of the group "a" and the group "b" on /vms/100 and',
                      found[0]["how"])
        # A token has those of its user as well.
        token = [{**step, "ugid": "bob@pve!t", "type": "token"} for step in (sees[0], whole)]
        found = ways(whole, entry("bob@pve", "Less", "/vms/100"), *token, user="bob@pve!t")
        self.assertEqual(found, [])  # it has no right on this guest itself
        roles["More"] = ["VM.Audit", "VM.Allocate", AGENT_RIGHT]
        for user in ("bob@pve", "ops!review@pve", "a!!b!@pve"):  # a name can have a ! as well
            see = ("PVEAuditor", "/access")
            token = [entry(f"{user}!t", *see), entry(f"{user}!t", "Agent", "/vms")]
            less = entry(f"{user}!t", "Less", "/vms/100")
            both = [entry(user, *see), entry(user, "More", "/vms")]
            found = ways(*both, *token, less, user=f"{user}!t")
            self.assertIn(f"remove the permissions of {user}!t on /vms/100 and", found[0]["how"])
            low = entry(user, "Less", "/vms/100")
            found = ways(*both, low, *token, less, user=f"{user}!t")
            self.assertIn(f"of {user} and {user}!t on /vms/100 and", found[0]["how"])
            found = ways(*both, low, user=user)
            self.assertIn(f"remove the permissions of {user} on /vms/100 and", found[0]["how"])
        whole = entry("bob@pve", "Agent", "/vms")
        # Without the right to see all entries, there is only a note.
        fake = self.cluster(whole, entry("bob@pve", "Less", "/vms/100"), who=(), roles=roles)
        self.assertEqual(fake.examine()["notes"], [
            "with VM.Allocate on /vms/100, it may remove the permissions there that give it less "
            f"than it has on others. This would add: {AGENT_RIGHT}"])

    def test_remove_an_entry_on_another_path(self):
        """The same goes for storages, pools and networks, and for some of them at once."""
        roles = {"Store": ["Datastore.Allocate", AUDIT], "Space": [*SPACE, AUDIT],
                 "Net": ["SDN.Allocate", "SDN.Audit"], "Both": ["SDN.Use", "SDN.Audit"],
                 "Copy": ["VM.Audit", "VM.Clone"], "Pool": ["Pool.Allocate", "Pool.Audit"],
                 "New": ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT, "Pool.Audit"]}
        sees = [entry("bob@pve", "PVEAuditor", "/access")]
        lan = "/sdn/zones/localnetwork/vmbr0"
        config = {"agent": 1, "scsi0": "disks:vm-100-disk-0", "net0": "virtio=x,bridge=vmbr0"}
        answers = {"/nodes/one/storage": [DISKS], "/nodes/one/qemu/100/config": config}
        acl = [*sees, entry("bob@pve", "New", "/vms"), entry("bob@pve", "Copy", "/vms/100"),
               entry("bob@pve", "Space", "/storage"), entry("bob@pve", "Both", "/sdn")]
        store, net = entry("bob@pve", "Store", "/storage/disks"), entry("bob@pve", "Net", lan)

        def ways(*more, version="9.3.1", **given):
            return self.ways(*acl, *more, who=(), roles=roles,
                             **{**answers, "/version": {"version": version}, **given})

        end = " and clone it as a new guest and open that"
        self.assertEqual(how(ways()), [end[5:]])
        self.assertEqual(how(ways(store)),
                         [f"remove the permissions of bob@pve on /storage/disks{end}"])
        for version, only in (("9.3.1", False), ("9.2.1", True), ("8.4.1", None)):
            found = [step for step in ways(net, version=version) if lan in step["how"]]
            old = ["with libpve-access-control 9.2.3 or later" in step["only"] for step in found]
            self.assertEqual(old, [] if only is None else [only], version)
        self.assertEqual(how(ways(net, store)), [
            f"remove the permissions of bob@pve on {lan}, /storage/disks{end}"])
        self.assertIn("with libpve-access-control 9.2.3 or later",
                      ways(net, store, version="9.2.1")[0]["only"])
        # It only names those that matter, also if it could remove others.
        spare = entry("bob@pve", "Store", "/storage/spare")
        self.assertEqual(how(ways(store, spare)),
                         [f"remove the permissions of bob@pve on /storage/disks{end}"])
        # The rights of a pool do not count for new guests in it while it has less there.
        acl[1] = entry("bob@pve", "New", "/pool")
        self.assertEqual(ways(entry("bob@pve", "Pool", "/pool/lab"), pools={"lab": []})[0]["how"],
                         "remove the permissions of bob@pve on /pool/lab and clone it as a new "
                         "guest in the pool lab and open that")

    def test_a_better_way_after_a_change(self):
        """A way under a condition does not hide one without any."""
        acl = [entry("viewers", "PVEVMUser", "/vms/100"), entry("ops", "All", "/vms/100")]
        want = 'add bob@pve to the group "ops" and give itself every right on it'
        for order in (1, -1):
            groups = dict([("viewers", {"bob@pve"}), ("ops", set())][::order])
            found = self.ways(*acl[::order], groups=groups)
            self.assertEqual(how(found)[-1], want)
            self.assertNotIn("only", found[-1])
            self.assertIn("boot menu", found[0]["only"])
        # Two groups lead to a way, and only one of them without a condition.
        for name, other in (("a", "z"), ("z", "a")):
            acl = entry(name, "All", "/vms/100"), entry(other, "Agent", "/vms/100")
            found = self.ways(*acl, groups={"a": set(), "z": set()})
            self.assertEqual(how(found), [want.replace("ops", name)])
        # Without the right to change groups, or if it is in there already
        self.assertEqual(len(self.ways(*acl, who=self.BOB[:1], groups={"a": set()})), 0)
        found = self.ways(entry("ops", "All", "/vms/100"), groups={"ops": {"bob@pve"}})
        self.assertEqual(how(found), ["give itself every right on it"])

    def test_a_pool_that_it_does_not_see(self):
        """A pool may take away what a group gives, and the server only says so for now."""
        acl = [entry("ops", "Agent", "/vms/100"), entry("bob@pve", "NoAccess", "/pool/dark"),
               entry("eve@pve", "NoAccess", "/pool/dark")]
        more = {"groups": {"ops": set()}, "pools": {"dark": ["/vms/100"]}}
        self.assertEqual(how(self.ways(*acl, **more)), [
            f'create a new user in the group "ops" and {self.RUNS}'])  # nothing denies this one
        # It may only change the users that are there.
        more.update(roles={"Change": ["User.Modify"]},
                    who=[self.BOB[0], entry("bob@pve", "Change", "/access")])
        found = self.ways(*acl, **more)
        self.assertTrue(found[0]["only"].startswith("if it is not in the pool dark and "))
        # If it is in the group already, the server knows.
        self.assertEqual(self.ways(*acl, **{**more, "groups": {"ops": {"bob@pve"}}}), [])
        # Without the entry on the pool, nothing takes the right away.
        found = self.ways(acl[0], **more)
        self.assertNotIn("pool", found[0]["only"])
        # The group itself is denied on all pools, of which it may not even see the names.
        acl = [entry("ops", "NoAccess", "/pool"), entry("ops", "Agent", "/vms/100")]
        found = self.ways(*acl, **more)
        self.assertTrue(found[0]["only"].startswith(quenvelt.DENYING_POOL.format("it")))
        # One that it can read settles it, and so does one whose rights it has.
        look, more["groups"] = entry("look", "PVEAuditor", "/pool"), {"ops": set(),
                                                                      "look": {"bob@pve"}}
        self.assertEqual(self.ways(*acl, look, **{**more, "pools": {"dark": ["/vms/100"]}}), [])
        found = self.ways(*acl, look, **{**more, "pools": {"dark": ["/vms/101"]}})
        self.assertNotIn("pool", found[0]["only"])
        # If the server does not say who is in the pool, what it may do on the guest does.
        error = {"/pools": quenvelt.Refused(500, "x")}
        self.assertEqual(self.ways(*acl, look, **more, **error), [])
        found = self.ways(*acl, look, **{**more, "pools": {"dark": ["/vms/101"]}}, **error)
        self.assertNotIn("pool", found[0]["only"])

    def test_the_pool_that_explains_its_rights(self):
        """The rights that it has on a guest can show in which pool it is."""
        acl = [entry("bob@pve", "PVEVMUser", "/pool/dark"), entry("ops", "NoAccess", "/pool/dark"),
               entry("ops", "Agent", "/vms/100")]
        with mock.patch.dict(Cluster.BUILT_IN, {"PVEVMUser": ["VM.Audit"]}):
            found = self.ways(*acl, groups={"ops": set()}, pools={"dark": ["/vms/100"]})
        self.assertEqual(len(found), 1)
        self.assertNotIn("pool", found[0]["only"])  # its own entry beats that of the group

    def test_what_it_could_not_read(self):
        """This has to be in the report as well if it only matters after a change."""
        drive = {"/nodes/one/qemu/100/config": {"ide2": "x:vm-100-cloudinit,media=cdrom"}}
        roles = {"Cloud": ["VM.Audit", "VM.Config.Cloudinit", "VM.PowerMgmt"]}
        pending, look = "/nodes/one/qemu/100/pending", entry("bob@pve", "See", "/vms/100")
        errors = quenvelt.Refused(403, "x"), quenvelt.Refused(500, "x"), quenvelt.NoAnswer("late")
        acl = entry("ops", "Cloud", "/vms/100"), entry("viewers", "See", "/vms/100")
        for error in errors:
            for member in ("ops", "viewers"):
                groups = {name: {"bob@pve"} if name == member else set()
                          for name in ("ops", "viewers")}
                report = self.cluster(*acl, groups=groups, roles=roles, **drive,
                                      **{pending: error}).examine()["guests"][0]
                self.assertEqual(len(report["ways"]), 1)
                self.assertIn("if no waiting change of it prevents it", report["ways"][0]["only"])
                self.assertEqual(len(report["unknown"]), 1)
                self.assertTrue(report["unknown"][0].startswith(quenvelt.LATER_UNREAD))
                self.assertEqual("ops" in report["unknown"][0], member != "ops")
        # It asked before the change already, because of a right that is not enough alone.
        half = {**roles, "Half": ["VM.Audit", "VM.Config.Cloudinit"]}
        groups = {"ops": set(), "viewers": {"bob@pve"}}
        report = self.cluster(acl[0], entry("viewers", "Half", "/vms/100"), groups=groups,
                              roles=half, **drive, **{pending: errors[0]}).examine()["guests"][0]
        self.assertEqual(len(report["ways"]), 2)
        for step in report["ways"]:
            self.assertIn("if no waiting change of it prevents it", step["only"])
        # Another group has a way that needs none of this.
        groups = {"ops": set(), "viewers": {"bob@pve"}, "best": set()}
        report = self.cluster(*acl, entry("best", "All", "/vms/100"), groups=groups, roles=roles,
                              **drive, **{pending: errors[0]}).examine()["guests"][0]
        self.assertEqual(report["unknown"], [])
        self.assertIn('"best"', report["ways"][0]["how"])
        # The drive goes away with the next start.
        later = [{"key": "ide2", "value": "x:vm-100-cloudinit,media=cdrom", "delete": 1}]
        groups.pop("best")
        found = self.ways(*acl, groups=groups, roles=roles, **drive, **{pending: later})
        self.assertEqual(found, [])
        self.assertIsNotNone(look)

    def test_a_note_of_another_change(self):
        """The best way comes from one group, and only another one needs the snapshots."""
        acl = [entry("bob@pve", "See", "/vms/100"), entry("agents", "Agent", "/vms/100"),
               entry("ops", "Back", "/vms/100")]
        roles = {"Back": ["VM.Audit", "VM.Snapshot.Rollback"]}
        report = self.cluster(*acl, groups={"agents": set(), "ops": set()}, roles=roles, **{
            "/nodes/one/qemu/100/snapshot": quenvelt.Refused(500, "x")}).examine()["guests"][0]
        self.assertEqual(how(report["ways"]),
                         [f'create a new user in the group "agents" and {self.RUNS}'])
        self.assertEqual(len(report["unknown"]), 1)
        self.assertIn("its snapshots could not be read (500 x)", report["unknown"][0])
        self.assertIn('"ops"', report["unknown"][0])

    def test_all_changes_share_one_limit(self):
        """It reads only so many older backups, however many groups it could join."""
        days, names = [1, 2, 3], ["a", "b", "c"]
        numbers = [100, 101, 102]
        listed = [backup(number, day) for number in numbers for day in days]
        more = zip(names, ("VM.Config.CPU", "VM.Config.Memory", "VM.Config.HWType"))
        roles = {"Whole": WHOLE_STORAGE, "Space": SPACE, **{
            name: ["VM.Allocate", "VM.PowerMgmt", "VM.Console", right] for name, right in more}}
        acl = [entry("bob@pve", "Whole", "/storage/bk"),
               entry("bob@pve", "Space", "/storage/disks"),
               *(entry(name, name, "/vms") for name in names),
               *(entry("bob@pve", "See", f"/vms/{number}") for number in numbers)]
        for limit, groups in ((0, names), (1, names), (2, names), (1, names[:1])):
            answers = {f"/nodes/one/qemu/{number}/config": {"ostype": "win10"}
                       for number in numbers}
            cluster = self.cluster(*acl, groups=dict.fromkeys(groups, set()), roles=roles, **{
                "/cluster/resources": [guest(number, status="stopped") for number in numbers],
                "/nodes/one/storage": [BACKUPS, DISKS], SAVED: "ostype: win10\n", **answers,
                "/nodes/one/storage/bk/content?backup": listed})
            asked, get = set(), cluster.get

            def count(url, get=get, asked=asked, **params):
                if url == "/nodes/one/vzdump/extractconfig":
                    asked.add(params["volume"])
                return get(url, **params)

            cluster.get = count
            with mock.patch.object(quenvelt, "OLDER_IN_ALL", limit):
                report = cluster.examine()
            newest = {backup(number, 3)["volid"] for number in numbers}
            self.assertLessEqual(newest, asked)
            self.assertEqual(len(asked - newest), limit)
            self.assertIn("older backups of it in storage bk were not read", str(report["guests"]))

    def test_all_changes_wait_for_agents_together(self):
        """It waits only so long for them, and keeps the answers for the next change."""
        numbers = range(100, 106)
        agents = {f"/nodes/one/qemu/{number}/agent/info": {"result": {"supported_commands": [
            {"name": "guest-exec", "enabled": True}]}} for number in numbers}
        configs = {f"/nodes/one/qemu/{number}/config": {"agent": 1} for number in numbers}
        roles = {"Look": ["VM.Audit", "VM.GuestAgent.Audit"],
                 "Run": ["VM.Audit", "VM.GuestAgent.Audit", AGENT_RIGHT]}
        acl = [entry("bob@pve", "Look", "/vms"), entry("bob@pve", "Run", "/vms/100"), *(
            entry(name, "Run", f"/vms/{number}") for name, some in (("a", numbers[1:4]),
                                                                    ("b", numbers[3:]))
            for number in some)]
        for patience, count in ((1, 1), (3, 2), (99, 6)):
            clock = [0.0]

            def later(clock=clock):
                clock[0] += 2.0  # it looks at the clock before and after a question
                return clock[0]

            cluster = self.cluster(*acl, groups={"a": set(), "b": set()}, roles=roles, **{
                "/cluster/resources": [guest(number) for number in numbers], **agents, **configs})
            with mock.patch.object(quenvelt, "PATIENCE", patience):
                with mock.patch("time.monotonic", later):
                    report = cluster.examine()
            asked = [url for url, _ in cluster.asked if url.endswith("/agent/info")]
            self.assertEqual(len(asked), count)
            only = [entry["ways"][0].get("only") for entry in report["guests"]]
            self.assertEqual(only.count(None), count)
            self.assertEqual(len(only), len(numbers))

    def test_what_it_cannot_know(self):
        """It says so if it may change something, but not see what this leads to."""
        blind = [entry("bob@pve", "Change", "/access"), entry("bob@pve", "PVEAuditor", "/vms")]
        report = self.cluster(who=blind, roles={"Change": ["Sys.Modify"]}).examine()
        self.assertEqual(report["unknown"],
                         ["it may change roles, but not see who has which rights"])
        # The members of a group are hidden, so its own rights look wrong.
        acl = [entry("bob@pve", "PVEAuditor", "/access"), entry("ops", "PVEUserAdmin", "/access"),
               entry("bob@pve", "NoAccess", "/access/groups/ops"),
               entry("bob@pve", "PVEUserAdmin", "/access/groups")]
        report = self.cluster(who=acl, groups={"ops": set()}).examine()
        self.assertEqual(report["unknown"], [])

    def test_tokens(self):
        """A token with limits gets nothing from the groups of its user."""
        user = "bob@pve!t"
        token = [entry(user, "PVEAuditor", "/access"), entry(user, "PVEUserAdmin", "/access")]
        ops = entry("ops", "Agent", "/vms/100")
        more = {"groups": {"ops": set()}, "user": user, "who": [*self.BOB, *token]}
        found = self.ways(ops, limited={user: 0}, **more)
        self.assertEqual(how(found), [f'add bob@pve to the group "ops" and {self.RUNS}'])
        found = self.ways(ops, limited={user: 1}, **more)
        self.assertEqual(how(found), [f'create a new user in the group "ops" and {self.RUNS}'])
        # If it may not read this and the permissions do not tell, it takes the smaller one.
        report = self.cluster(ops, limited={user: None}, **more).examine()
        self.assertEqual(how(report["guests"][0]["ways"]), how(found))
        self.assertIn("if this token has limits", report["unknown"][0])


    def test_a_right_above_all_pools(self):
        """What it gives itself there also goes to what is in the pools below."""
        take, me = "give itself every right on it", "bob@pve"
        note = (f"it can give itself every right on what is in the pools under /pool with {ADMIN} "
                "on /pool, but may not see what that is")
        roles = {"Mod": [ADMIN], "See": ["VM.Audit"], "Pools": ["Pool.Audit"]}
        above, sees = entry(me, "Mod", "/pool", 0), entry(me, "Pools", "/pool")
        every = entry(me, "PVEAuditor", "/access")
        for entries, inside, want, told in (
            ([above, sees], "a", "/pool", []), ([above, sees], None, None, []),
            ([above, sees, every], "a", "/pool", []), ([above, every], "a", None, [note]),
            ([above], "a", None, [note]), ([entry(me, "Mod", "/pool/b"), sees], "a", None, []),
            ([entry(me, "Mod", "/pool/a", 0), sees], "a/b", "/pool/a", []),
            ([entry(me, "Mod", "/pool/a/b/c", 0)], "a", None, []),  # there is none below it
            ([entry(me, "Mod", "/pool/a/b", 0)], "a", None, [note.replace("/pool", "/pool/a/b")]),
            ([above, sees, entry(me, "NoAccess", "/vms/100")], "a", None, []),
            # An entry of its own on the pool or the guest
            ([above, sees, entry(me, "Pools", "/pool/a")], "a", None, []),
            ([above, sees, entry(me, "NoAccess", "/pool/a"), every], "a", None, []),
            ([above, sees, entry(me, "NoAccess", "/vms/100"), every], "a", None, []),
        ):
            pools = {"a": [], **({inside: ["/vms/100"]} if inside else {})}
            fake = Cluster(me, [entry(me, "See", "/vms"), *entries], roles, pools=pools,
                           **{"/cluster/resources": [guest(100)],
                              "/nodes/one/qemu/100/config": {}})
            report = fake.examine()
            found = [step for guest in report["guests"] for step in guest["ways"]]
            self.assertEqual([(step["needs"], step.get("only")) for step in found
                              if step["how"] == take],
                             [([f"{ADMIN} on {want}"], None)] if want else [], (entries, inside))
            told_too = [line for line in report["unknown"] if "in the pools under" in line]
            self.assertEqual(told_too, told, entries)
            self.assertEqual(ADMIN in quenvelt.Rights(fake).ask("/vms/100"), bool(want), entries)
            # An entry above the guests can take all rights on new ones away.
            fake.acl.append(entry(me, "NoAccess", "/vms"))
            rights = quenvelt.Rights(fake)
            rights.who, rights.world = me, quenvelt.read_world(fake, me, rights)
            if rights.world:
                there = rights.below("/pool")
                self.assertNotIn(ADMIN, rights.in_pool(there), entries)
                fake.acl.pop()
                rights.world = quenvelt.read_world(fake, me, rights)
                self.assertEqual(ADMIN in rights.in_pool(there), above in entries, entries)

    def test_no_access_below_a_right_that_stays(self):
        """An entry of its own that takes all rights away still counts after it adds one above."""
        take, me = "give itself every right on it", "bob@pve"
        only, pool = "if it and its groups have no entry on /vms/100", " and no pool takes these "
        roles = {"Mod": [ADMIN], "See": ["VM.Audit"], "Keep": WHOLE_STORAGE}
        above, every = entry(me, "Mod", "/vms", 0), entry(me, "PVEAuditor", "/access")
        denied, there = entry(me, "NoAccess", "/vms/100"), entry(me, "See", "/vms")
        for entries, pools, want in (
            ([above, denied], {}, only + pool + "rights away"),  # it cannot tell
            ([above], {}, only + pool + "rights away"),
            ([above, denied, there], {}, False), ([above, there], {}, None),
            ([above, denied, every], {}, False), ([above, every], {}, None),
            ([above, {**denied, "type": "group", "ugid": "ops"}, every], {}, False),
            ([above, entry(me, "NoAccess", "/pool/a"), every], {"a": ["/vms/100"]},
             "if no pool takes these rights away"),
        ):
            fake = Cluster(me, [entry(me, "Keep", "/storage/bk"), *entries], roles, {"ops": {me}},
                           pools, **{
                               "/cluster/resources": [guest(100)], "/nodes/one/storage": [BACKUPS],
                               "/nodes/one/qemu/100/config": {}, SAVED: "ostype: l26\n",
                               "/nodes/one/storage/bk/content?backup": [backup(100, 1)]})
            found = [step for guest in fake.examine()["guests"] for step in guest["ways"]]
            found = [step.get("only") for step in found if step["how"] == take]
            self.assertEqual(found, [] if want is False else [want], (entries, pools))


class Leads(unittest.TestCase):
    """What may lead to more, in clusters with nodes of different versions too."""

    OPS = {"/access/groups": ["User.Modify"], "/access/realm/pve": ["Realm.AllocateUser"]}

    def look(self, rights, second=None, first="9.3.1", users=(), **answers):
        nodes = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/version": second,
                 "/nodes/two/storage": [], "/nodes/two/network": []} if second else {}
        fake = Fake(rights, rights, answers={
            "/version": {"version": first}, "/nodes/one/version": {"version": first},
            "/access/groups": [{"groupid": "ops", "users": "root@pam"}], **nodes,
            "/access/users": [{"userid": name} for name in ("bob@pve", "root@pam", *users)],
            "/cluster/resources": [guest(100)], "/nodes/one/qemu/100/config": {}, **answers})
        report = quenvelt.examine(fake, "bob@pve")
        return report, quenvelt.show(report)

    def test_no_lead_because_of_an_older_node(self):
        for version in ("9.3.1", "8.4.1"):
            report, text = self.look({"/vms": ["VM.Audit"]}, {"version": version})
            self.assertEqual(report["maybe"], {"groups": [], "users": [], "tokens": []})
            self.assertIn("Full control of Proxmox: no\n", text)
            self.assertIn("take over: 0 of 1", text)
            report, text = self.look({"/access/groups": ["Group.Allocate"]}, {"version": version})
            self.assertIn("add and remove groups", report["unknown"][0])
            self.assertIn("no way found, but there may be one", text)

    def test_leads_do_not_hide_what_is_unknown(self):
        """Then there may also be more guests."""
        report, text = self.look({**self.OPS, "/vms": ["VM.Audit"]})
        self.assertEqual(report["maybe"], {"groups": ["ops"], "users": [], "tokens": []})
        self.assertEqual(report["unknown"],
                         ["it may change users, but not see who has which rights"])
        self.assertIn("take over: at least 0 of 1", text)

    def test_the_condition_is_for_the_tokens(self):
        package = f"with {quenvelt.OLD_PACKAGE}"
        for second, first, only in (
            (None, "9.2.10", package),
            (quenvelt.Refused(500, "x"), "9.3.1",
             f"if you connect to node two and it has {quenvelt.OLD_PACKAGE}"),
        ):
            report, text = self.look(self.OPS, second, first)
            self.assertEqual(report["maybe"], {"groups": ["ops"], "users": [],
                                               "tokens": ["root@pam"], "only": only})
            self.assertIn(f"these users: root@pam\n      but only {only}\n", text)

    def test_an_older_node_adds_to_the_leads(self):
        report, _ = self.look(self.OPS, {"version": "8.4.1"})
        self.assertEqual(how(report["full_control"]), ["make an API token for root@pam"])
        self.assertEqual(report["maybe"], {"groups": ["ops"], "users": [], "tokens": []})
        # Here, it cannot log in as eve, but the older node gives it a token for her.
        rights = {"/access/groups/ops": ["User.Modify"]}
        ops = {"/access/groups": [{"groupid": "ops", "users": "eve@pve"}]}
        for version, tokens in (("9.3.1", []), ("8.4.1", ["eve@pve"])):
            report, text = self.look(rights, {"version": version}, users=["eve@pve"], **ops)
            self.assertEqual(report["maybe"]["tokens"], tokens)
            self.assertEqual(report["maybe"]["users"], [])
            self.assertEqual("if you connect to node two, which is older" in text, bool(tokens))
            # If it can log in as her here too, she is only there once.
            report, _ = self.look({**rights, "/access/realm/pve": ["Realm.AllocateUser"]},
                                  {"version": version}, users=["eve@pve"], **ops)
            self.assertEqual((report["maybe"]["users"], report["maybe"]["tokens"]),
                             (["eve@pve"], []))


class Screens(unittest.TestCase):
    """A virtual machine without a screen shows nobody its boot menu."""

    def ask(self, vga, *more, **config):
        rights = {"/vms": ["VM.Audit", "VM.Console", "VM.PowerMgmt", *more],
                  "/storage/iso": [AUDIT]}
        config = {"ostype": "l26", "scsi0": "disks:vm-100-disk-0", "agent": 0, **config}
        fake = Fake(rights, rights, answers={
            "/cluster/resources": [guest(100)],
            "/nodes/one/storage": [{"storage": "iso", "type": "dir", "content": "iso"}],
            "/nodes/one/storage/iso/content?iso": [{"volid": "iso:iso/live.iso"}],
            "/nodes/one/qemu/100/config": {**config, **({"vga": vga} if vga else {})}})
        return quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]

    def test_boot_menu(self):
        port = "if it shows its boot menu on the serial port"
        for vga, serial, count, words in (
            (None, {}, 1, None), ("virtio,memory=64", {}, 1, None), ("memory=64", {}, 1, None),
            ("none", {}, 0, None), ("type=none", {}, 0, None), ("memory=4,type=none", {}, 0, None),
            ("none", {"serial0": "socket"}, 1, port), ("serial0", {"serial0": "socket"}, 1, port),
            ("none", {"serial0": "/dev/ttyS0"}, 0, None),
            ("serial0", {"serial0": "/dev/ttyS0"}, 0, None),
            ("serial0", {"serial0": "/dev/ttyS0", "serial1": "socket"}, 1, port),
        ):
            found = self.ask(vga, **serial)
            self.assertEqual(len(found), count, vga)
            for step in found:
                self.assertEqual(port in step["only"], bool(words), vga)

    def test_who_restarts_it(self):
        """A new screen is there after the next start, which a backup can bring as well."""
        shows, menu = "delete its setting vga, ", "start a root shell from its boot menu"
        restart = {"VM.PowerMgmt": f"restart it and {menu}",
                   "VM.Backup": f"restart it with a backup and {menu}",
                   "VM.Audit": f"press Ctrl+Alt+Del on its console and {menu}"}
        for right, words in restart.items():
            rights = {"/vms": ["VM.Audit", "VM.Console", "VM.Config.HWType", right],
                      "/storage/bk": ["Datastore.AllocateSpace"]}
            fake = Fake(rights, rights, answers={
                "/cluster/resources": [guest(100)],
                "/nodes/one/storage": [{"storage": "bk", "type": "dir", "content": "backup"}],
                "/nodes/one/storage/bk/content?backup": [],
                "/nodes/one/qemu/100/config": {"ostype": "l26", "vga": "none"}})
            step = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"][0]
            self.assertEqual(step["how"], shows + words)
            self.assertLessEqual({right, "VM.Console", "VM.Config.HWType"} - {"VM.Audit"},
                                 set(step["needs"]))
            self.assertEqual(quenvelt.LATER in step["only"], right == "VM.Audit")

    def test_another_cd(self):
        for vga, count in ((None, 2), ("none", 0)):
            self.assertEqual(len(self.ask(vga, "VM.Config.CDROM")), count)
        # It takes one more privilege to give it a screen.
        found = self.ask("none", "VM.Config.CDROM", "VM.Config.HWType")
        self.assertEqual(len(found), 2)
        for step in found:
            self.assertTrue(step["how"].startswith("delete its setting vga, "), step)
            self.assertIn("VM.Config.HWType", step["needs"])
        self.assertNotIn("VM.Config.HWType", self.ask(None, "VM.Config.HWType")[0]["needs"])

    def test_no_system(self):
        self.assertEqual(self.ask(None, ostype=""), self.ask(None, ostype="other"))


class Details(unittest.TestCase):
    def test_every_run_gives_the_same(self):
        """The order in a set of words is another one each time that Python starts."""
        rights = {"/vms": ["VM.Audit", "VM.Config.Disk", "VM.Config.CDROM", "VM.Allocate",
                           "VM.PowerMgmt"], "/sdn": ["SDN.Use"],
                  "/storage": ["Datastore.AllocateSpace", "Datastore.AllocateTemplate", AUDIT]}
        code = (
            "import json, sys, test_quenvelt as t; r = json.loads(sys.argv[1]); "
            "print(json.dumps(t.quenvelt.examine(t.Fake(r, r, answers=json.loads(sys.argv[2])), "
            "'bob@pve')))"
        )
        answers = {
            "/nodes/one/storage": [
                {"storage": "a", "type": "dir", "content": "images,rootdir,iso,vztmpl"}],
            "/cluster/resources": [guest(200, "lxc")],
            "/nodes/one/lxc/200/config": {"rootfs": "a:200/vm-200-disk-0.raw"}}
        found = {
            subprocess.run([sys.executable, "-B", "-c", code, json.dumps(rights),
                            json.dumps(answers)], stdout=subprocess.PIPE, check=True,
                           cwd=os.path.dirname(os.path.abspath(__file__)),
                           env={**os.environ, "PYTHONHASHSEED": str(seed)}).stdout
            for seed in range(8)
        }
        self.assertEqual(len(found), 1)
        self.assertIn(b"attach its disk to a new container", found.pop())

    def ways(self, rights, answers):
        fake = Fake(rights, rights, answers=answers)
        return quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]

    def test_the_node_is_off(self):
        rights = {"/vms": ["VM.Audit", "VM.Console", "VM.PowerMgmt", "VM.Config.Options"]}
        off = f"{quenvelt.UNREAD} and once somebody starts node two again"  # it answers nothing
        for status, only in (("online", None), ("offline", off)):
            found = self.ways(rights, {
                "/nodes": [{"node": "one"}, {"node": "two", "status": status}],
                "/nodes/two/storage": [], "/nodes/two/network": [],
                "/nodes/two/lxc/200/config": {"cmode": "tty"},
                "/cluster/resources": [guest(200, "lxc", node="two")]})
            self.assertEqual([step.get("only") for step in found], [only])

    def test_a_node_that_is_off_and_a_backup(self):
        """Another node can restore the backup, if it gets to the storage."""
        rights = {"/vms": ["VM.Audit", "VM.Console", "VM.PowerMgmt", "VM.Config.Options",
                           "VM.Backup", "VM.Allocate"],
                  "/storage": ["Datastore.AllocateSpace", AUDIT], "/sdn": ["SDN.Use"]}
        both = [{**DISKS, "shared": 1}, {**BACKUPS, "shared": 1}]
        file = {"volid": "bk:backup/vzdump-lxc-200-2026_01_01-00_00_00.tar.zst", "vmid": 200,
                "ctime": 5, "subtype": "lxc", "content": "backup"}
        found = self.ways(rights, {
            "/nodes": [{"node": "one"}, {"node": "two", "status": "offline"}],
            "/nodes/one/storage": both, "/nodes/one/storage/bk/content?backup": [file],
            "/nodes/one/vzdump/extractconfig": "cmode: shell\nrootfs: disks:x,size=1G\n",
            "/cluster/resources": [guest(200, "lxc", node="two")]})
        self.assertTrue(any(step["how"].startswith("restore its backup") for step in found), found)
        for step in found:
            self.assertEqual("once somebody starts node two again" in step.get("only", ""),
                             not step["how"].startswith("restore its backup"), step)

    def test_a_template_on_another_node(self):
        """A node makes a container only from a template that it has."""
        rights = {"/vms": ["VM.Audit", "VM.Config.Disk", "VM.Allocate", "VM.PowerMgmt"],
                  "/storage": ["Datastore.AllocateSpace", "Datastore.AllocateTemplate", AUDIT],
                  "/sdn": ["SDN.Use"]}
        templates = {"storage": "t", "type": "dir", "content": "vztmpl"}
        for there, count in (([], 0), ([templates], 1)):
            found = self.ways(rights, {
                "/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/network": [],
                "/nodes/one/storage": [templates], "/nodes/two/storage": [DISKS, *there],
                "/cluster/resources": [guest(200, "lxc", node="two")],
                "/nodes/two/lxc/200/config": {"rootfs": "disks:200/vm-200-disk-0.raw"}})
            self.assertEqual(sum("to a new container" in text for text in how(found)), count)

    def test_a_cloud_init_file_of_its_own(self):
        """The node then ignores the password and the keys in the settings."""
        rights = {"/vms": ["VM.Audit", "VM.Config.Cloudinit", "VM.PowerMgmt"]}
        drive = {"ostype": "l26", "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        for own, before in (({}, ""), ({"cicustom": "network=local:snippets/n.yaml"}, ""),
                            ({"cicustom": "user=local:snippets/u.yaml"},
                             "delete its setting cicustom, ")):
            found = self.ways(rights, {"/cluster/resources": [guest(100)],
                                       "/nodes/one/qemu/100/config": {**drive, **own}})
            self.assertEqual(how(found), [
                f"{before}set a new password or SSH key with cloud-init and restart it"])

    def test_a_lock_counts_once(self):
        locked = guest(200, "lxc", status="stopped", lock="backup")
        step = {"how": "x", "needs": ["VM.PowerMgmt"], "only": quenvelt.lock_of(locked)}
        self.assertEqual(quenvelt.unlocked(locked, dict(step), set()), step)

    def test_a_pool_that_is_not_the_first(self):
        """Two pools that give nothing do not end the search."""
        less = ["Pool.Audit", "Pool.Allocate"]
        rights = {"/vms": ["VM.Audit", "VM.Allocate"], "/pool/a": less, "/pool/b": less,
                  "/pool/c": [*less, "VM.Console", "VM.PowerMgmt"]}
        fake = Fake(rights, {"/vms": rights["/vms"]}, answers={
            "/pools": [{"poolid": name} for name in "abc"], "/cluster/resources": [guest(100)],
            "/nodes/one/qemu/100/config": {"ostype": "l26"}})
        found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
        self.assertTrue(how(found)[0].startswith("move it into the pool c and "), found)

    def test_the_monitor_of_a_guest_on_a_newer_node(self):
        rights = {"/": ["Sys.Modify"], "/vms": ["VM.Audit", "VM.Monitor", "VM.PowerMgmt"]}
        for node, count in (("one", 0), ("two", 1)):
            fake = Fake(rights, rights, answers={
                "/nodes": [{"node": "one"}, {"node": "two"}],
                "/nodes/two/version": {"version": "8.4.1"}, "/nodes/two/storage": [],
                "/nodes/two/network": [], "/cluster/resources": [guest(100, node=node)],
                f"/nodes/{node}/qemu/100/config": {}})
            found = quenvelt.examine(fake, "bob@pve")["full_control"]
            self.assertEqual(sum("with the monitor of guest 100" in h for h in how(found)), count)

    def test_what_is_kept_is_not_changed(self):
        """Every pool gets the same copies, and one of these may be changed later."""
        finder = quenvelt.Guests.__new__(quenvelt.Guests)
        finder.copied, finder.places, finder.numbers = (None, {}), [], []
        finder.copies = mock.Mock(return_value=[{"how": "x", "needs": ["a"]}])
        finder.release = mock.Mock(return_value=(9, 3, 1))
        source, one = ("s", [], None), guest(100)
        for config, calls in (({"a": 1}, 1), ({"a": 2}, 2)):
            for _ in range(3):
                found = finder.copies_once(one, (source, config, None), {}, finder.new_guests,
                                           False, False)
                self.assertEqual(found, [{"how": "x", "needs": ["a"]}])
                found[0]["needs"].append("b")
                found[0]["only"] = "c"
            self.assertEqual(finder.copies.call_count, calls)
        finder.copies_once(guest(101), (source, config, None), {}, finder.new_guests, False, False)
        self.assertEqual(finder.copies.call_count, 3)
        finder.release.return_value = (8, 4, 1)  # another guess, see Nodes.either
        finder.copies_once(guest(101), (source, config, None), {}, finder.new_guests, False, False)
        self.assertEqual(finder.copies.call_count, 4)

    def test_a_copy_if_the_version_is_unknown(self):
        """What it takes for one version is not what it takes for the other."""
        rights = {"/vms": ["VM.Audit", "VM.Backup", "VM.Allocate", "VM.PowerMgmt", "VM.Console"],
                  "/storage": ["Datastore.AllocateSpace"], "/sdn": ["SDN.Use"]}
        found = self.ways(rights, {
            "/nodes": [{"node": "one"}, {"node": "two"}, {"node": "three"}],
            "/nodes/two/network": [], "/nodes/three/network": [], "/nodes/three/storage": [],
            "/nodes/two/version": quenvelt.Refused(500, "x"),
            "/nodes/three/version": quenvelt.Refused(500, "x"),  # this one does not matter
            "/nodes/two/storage": [DISKS, BACKUPS], "/nodes/two/storage/bk/content?backup": [],
            "/nodes/two/lxc/200/config": {"cmode": "shell"},
            "/cluster/resources": [guest(200, "lxc", node="two", status="stopped")]})
        found = {step.get("only"): step["how"] for step in found if "back it up" in step["how"]}
        self.assertEqual(found, {
            "if node two runs Proxmox VE 9":
                "back it up, restore it with unprivileged=1 as a new guest and open that",
            "if node two runs Proxmox VE 8": "back it up, restore it as a new guest and open that"})


class Together(unittest.TestCase):
    """What one setting, state or right changes about several ways at once."""

    BOOT = {"ostype": "l26"}

    def look(self, rights, configs, stores=(DISKS,), version="9.3.1", new=(), **more):
        """The ways by the number of the guest. configs has the kind, the settings, and the rest."""
        answers = {
            "/version": {"version": version},
            "/nodes/one/storage": list(stores),
            "/cluster/resources": [
                {**guest(number, kind), **rest} for number, (kind, _, rest) in configs.items()],
        }
        for number, (kind, config, rest) in configs.items():
            answers[f"/nodes/{rest.get('node', 'one')}/{kind}/{number}/config"] = config
        fake = Fake(rights, {"/vms": new}, answers={**answers, **more})
        report = quenvelt.examine(fake, "bob@pve")
        self.assertTrue(quenvelt.show(report))
        return {entry["id"]: entry["ways"] for entry in report["guests"]}

    def test_a_new_snapshot_does_not_bring_a_new_disk(self):
        """What waits for the next start is not in it, and going back to it drops that."""
        fast = {"storage": "fast", "type": "lvmthin", "content": "images,rootdir"}
        once, takes = "once somebody restarts guest 100", quenvelt.TAKES_SNAPSHOTS
        for version, status, hotplug, volume, right, want in (
            ("9.3.1", "running", "0", "vm-101-disk-0", "VM.Console", [once]),
            ("9.3.1", "running", "disk", "vm-101-disk-0", "VM.Console", []),
            # Without a snapshot, Ctrl+Alt+Del opens the guest, but shows no new disk.
            ("9.3.1", "running", "0", "101/vm-101-disk-0.raw", "VM.Console", [once]),
            ("9.3.1", "running", "disk", "101/vm-101-disk-0.raw", "VM.Console", []),
            ("8.4.21", "stopped", "0", "vm-101-disk-0", "VM.Monitor", []),
            ("8.4.21", "stopped", "0", "101/vm-101-disk-0.raw", "VM.Monitor", None),
            ("8.4.21", "stopped", "0", "hidden", "VM.Monitor", [takes]),
            ("8.4.21", "stopped", "disk", "101/vm-101-disk-0.raw", "VM.Monitor", []),
        ):
            store = {**DISKS, "type": "dir" if "/" in volume else "lvmthin"}
            sees = [] if volume == "hidden" else [AUDIT]
            found = self.look(
                {"/vms/100": ["VM.Audit", "VM.Config.Disk", "VM.Snapshot", right],
                 "/vms/101": ["VM.Audit"], "/storage/fast": [AUDIT],
                 "/storage/disks": ["Datastore.Allocate", *sees]},
                {100: ("qemu", {**self.BOOT, "agent": 1, "scsi0": "fast:vm-100-disk-0",
                                "hotplug": hotplug}, {"status": status}),
                 101: ("lxc", {"rootfs": f"disks:{volume}", "unprivileged": 1}, {})},
                [fast, store], version)
            case = version, status, hotplug, volume
            into = [step for step in found[101] if "to guest 100" in step["how"]]
            self.assertEqual(len(into), int(want is not None), case)
            for part in (once, takes) if into else ():
                self.assertEqual(part in into[0]["only"], part in want, case)

    def test_another_guest_for_a_disk_without_snapshots(self):
        """The best way into 100 takes a new snapshot, which works with some of the disks only."""
        opens = ["VM.Audit", "VM.Console", "VM.Config.Disk"]
        off, own = {"status": "stopped"}, {"storage": "own", "type": "lvmthin", "content": "images"}
        for volume, others, want in (
            ("200/vm-200-disk-0.qcow2", True, "guest 100"),
            ("200/vm-200-disk-0.raw", True, "guest 101"),
            ("200/vm-200-disk-0.qcow2", False, "guest 100"),
            ("200/vm-200-disk-0.raw", False, None),
        ):
            for hotplug in ("0", "disk"):
                guests = {100: ("qemu", {**self.BOOT, "scsi0": "own:x", "hotplug": "0"}, off),
                          200: ("qemu", {**self.BOOT, "scsi0": f"disks:{volume}"}, off)}
                if others:
                    guests[101] = "qemu", {**self.BOOT, "scsi0": "own:y", "hotplug": hotplug}, {}
                found = self.look(
                    {"/vms/100": [*opens, "VM.Snapshot"], "/vms/101": opens,
                     "/vms/200": ["VM.Audit", "VM.Config.Disk"],
                     "/storage/disks": [AUDIT], "/storage/own": [AUDIT]},
                    guests, [DISKS, own], "8.4.21")
                case = volume, others, hotplug
                self.assertIn("restart it with a snapshot", how(found[100])[-1])
                into = [step for step in found[200] if "to guest" in step["how"]]
                self.assertEqual(len(into), int(want is not None), case)
                if want:
                    self.assertIn(f"to {want}", into[0]["how"], case)
                    waits = want == "guest 101" and hotplug == "0"
                    self.assertEqual("once somebody restarts" in into[0]["only"], waits, case)

    def test_going_back_for_the_disks_of_others(self):
        """It loses data, so the report does not have it if a copy is as good. But a copy cannot
        open the disk of another guest."""
        snapshot = "/nodes/one/qemu/102/snapshot"
        off = {**self.BOOT, "scsi0": "disks:vm-102-disk-0", "agent": 0}
        mine = ["VM.Audit", "VM.Config.Disk", "VM.Snapshot.Rollback", "VM.PowerMgmt", AGENT_RIGHT]
        for more in ([], ["VM.Migrate"]):
            found = self.look(
                {"/vms/101": ["VM.Audit", "VM.Config.Disk"], "/vms/102": [*mine, *more],
                 "/storage/disks": [AUDIT]},
                {101: ("qemu", {**self.BOOT, "scsi0": "disks:vm-101-disk-0"}, {}),
                 102: ("qemu", off, {})}, [{**DISKS, "type": "rbd"}],
                **{snapshot: [{"name": "old", "snaptime": 1}],
                   f"{snapshot}/old/config": {**off, "agent": 1}})
            self.assertEqual(["go back" in step for step in how(found[102])], [not more])
            self.assertEqual(
                how(found[101]),
                ["attach its disk read-only to guest 102, which first loses everything newer, "
                 "and open it there"])

    def test_which_disks_have_snapshots(self):
        """The same as volume_has_feature says in the storages of Proxmox VE."""
        yes, unsure = None, "if "
        for its_type, volume, old, new, copy_old, copy_new, box in (
            ("dir", "100/vm-100-disk-0.qcow2", yes, yes, yes, yes, False),
            ("dir", "100/vm-100-disk-0.raw", False, False, False, False, False),
            ("nfs", "100/vm-100-disk-0.vmdk", False, False, False, False, False),
            ("dir", "100/base-100-disk-0.qcow2", False, False, yes, yes, False),
            ("dir", "9/base-9-disk-0.qcow2/100/vm-100-disk-0.qcow2", yes, yes, yes, yes, False),
            ("btrfs", "100/vm-100-disk-0.raw", yes, yes, yes, yes, yes),
            ("btrfs", "100/vm-100-disk-0.subvol", yes, yes, yes, yes, False),
            ("btrfs", "100/vm-100-disk-0.vmdk", False, False, False, False, yes),
            ("lvm", "vm-100-disk-0", False, False, False, False, False),
            ("lvm", "vm-100-disk-0.qcow2", False, yes, False, yes, False),
            ("lvmthin", "vm-100-disk-0", yes, yes, yes, yes, yes),
            ("lvmthin", "base-100-disk-0", False, False, yes, yes, yes),
            ("rbd", "vm-100-disk-0", yes, yes, yes, yes, yes),
            ("zfspool", "vm-100-disk-0", yes, yes, False, False, yes),
            ("zfs", "vm-100-disk-0", yes, yes, False, False, False),
            ("iscsi", "0.0.1.lun", False, False, False, False, False),
            ("esxi", "x/y.vmdk", False, False, False, False, False),
            ("new", "vm-100-disk-0", unsure, unsure, unsure, unsure, unsure),
        ):
            guests = object.__new__(quenvelt.Guests)
            guests.storages = {"disks": {"type": its_type}}
            for version, takes, copies in (((8, 4), old, copy_old), ((9, 3), new, copy_new)):
                guests.release = lambda _, version=version: version
                for kind, name, answer, want in (
                    ("qemu", "scsi0", guests.takes_snapshots, takes),
                    ("qemu", "scsi0", guests.copies_snapshots, copies),
                    ("lxc", "rootfs", guests.copies_snapshots, box),
                ):
                    said = answer(kind, "one", {name: f"disks:{volume},size=8G", "memory": 512})
                    said = unsure if said and said.startswith(unsure) else said
                    self.assertIs(said, want, (its_type, volume, version, kind))
            # The server also looks at the drive for cloud-init when it clones, but at no other CD.
            guests.release = lambda _: (9, 3)
            for cd, fits in (("vm-100-cloudinit", its_type in ("lvmthin", "rbd")), ("x.iso", True)):
                config = {"ide2": f"disks:{cd},media=cdrom"}
                self.assertIsNone(guests.takes_snapshots("qemu", "one", config))
                if its_type not in ("new", "btrfs"):
                    self.assertIs(guests.copies_snapshots("qemu", "one", config),
                                  None if fits else False, (its_type, cd))

    def test_a_snapshot_that_it_takes_for_the_copy(self):
        """Without one, somebody has to stop the container first."""
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        for its_type, volume, want in (
            ("lvmthin", "vm-100-disk-0", ("clone a snapshot of it", None)),
            ("lvmthin", "base-9-disk-0", ("clone it", "once somebody stops it")),
            ("zfspool", "subvol-100-disk-0", ("clone a snapshot of it", None)),
            ("dir", "100/vm-100-disk-0.raw", ("clone it", "once somebody stops it")),
            ("btrfs", "100/vm-100-disk-0.subvol", ("clone it", "once somebody stops it")),
        ):
            found = self.look(
                {"/vms/100": ["VM.Audit", "VM.Clone", "VM.Snapshot"], "/storage/disks": SPACE},
                {100: ("lxc", {"cmode": "shell", "rootfs": f"disks:{volume}"}, {})},
                [{**DISKS, "type": its_type}], new=new)[100]
            self.assertEqual([(step["how"], step.get("only")) for step in found],
                             [(f"{want[0]} as a new guest and open that", want[1])], its_type)

    def test_no_restart_on_a_node_that_is_off(self):
        """The other one comes first, also if its name does not."""
        box = {100: ("lxc", {"cmode": "tty", "rootfs": "hidden:x"}, {})}
        mine = {"/vms/100": ["VM.Audit", "VM.Console", "VM.Config.Options", "VM.Migrate"]}
        off = {"node": "a", "status": "offline"}
        for others, node, waits in (([off, {"node": "two"}], "two", False), ([off], "a", True)):
            found = self.look(mine, box, version="8.4.21", **{
                "/nodes": [{"node": "one"}, *others], "/nodes/two/storage": []})[100]
            self.assertIn(f"by moving it to node {node}", found[0]["how"])
            self.assertEqual("once somebody starts node a again" in found[0]["only"], waits)

    def test_a_change_that_waits_while_nobody_knows_the_state(self):
        """If it is off, the next start ends this way."""
        shell, tty = {"cmode": "shell", "rootfs": "disks:x"}, [{"key": "cmode", "pending": "tty"}]
        for status, more, want in (
            ("unknown", ["VM.PowerMgmt"], "if it runs now"), ("unknown", [], "if it runs now"),
            ("running", [], None),
        ):
            mine = {"/vms/100": ["VM.Audit", "VM.Console", *more]}
            state = {"/nodes/one/lxc/100/status/current": quenvelt.Refused(500, "x")}
            for waits, only in ((tty, want), ([], "once it runs" if want and not more else None)):
                found = self.look(mine, {100: ("lxc", shell, {"status": status})}, **state, **{
                    "/nodes/one/lxc/100/pending": waits})[100]
                self.assertEqual([step.get("only") for step in found], [only], (status, more))

    def test_a_copy_does_not_hide_the_way_into_the_guest_itself(self):
        """Only the guest itself can open the disks of others."""
        mine = ["VM.Audit", "VM.Allocate", "VM.Config.Disk"]
        both = {number: ("qemu", {**self.BOOT, "scsi0": f"disks:vm-{number}-disk-0"}, {})
                for number in (101, 102)}
        for more in ([], ["VM.Migrate"]):
            found = self.look(
                {"/vms/101": ["VM.Audit", "VM.Config.Disk"], "/vms/102": [*mine, *more],
                 "/pool/lab": ["Pool.Audit", "Pool.Allocate", "VM.Console"],
                 "/storage/disks": [AUDIT]},
                both, [{**DISKS, "type": "rbd"}], **{"/pools": [{"poolid": "lab"}]})
            self.assertEqual(how(found[101]),
                             ["attach its disk read-only to guest 102 and open it there"])
            # The report only has the best one.
            self.assertEqual(len(found[102]), 1)
            self.assertEqual("migrate it" in found[102][0]["how"], bool(more))
            self.assertNotIn("spare", str(found))

    def test_a_lock_leaves_the_console(self):
        keys = "press Ctrl+Alt+Del on its console and start a root shell from its boot menu"
        again = "restart it and start a root shell from its boot menu"
        for lock, status, more, want in (
            ("backup", "running", ["VM.PowerMgmt"], [again, keys]),
            ("backup", "running", [], [keys]), (None, "running", ["VM.PowerMgmt"], [again]),
            ("backup", "stopped", ["VM.PowerMgmt"], None),
        ):
            state = {"status": status, **({"lock": lock} if lock else {})}
            config = {**self.BOOT, "scsi0": "disks:x", **({"lock": lock} if lock else {})}
            found = self.look({"/vms/100": ["VM.Audit", "VM.Console", *more]},
                              {100: ("qemu", config, state)})[100]
            if want:
                self.assertEqual(how(found), want, (lock, status))
            self.assertEqual(keys in how(found), status == "running" and bool(lock))
            for step in found:
                locked = "not locked any more" in step.get("only", "")
                self.assertEqual(locked, bool(lock) and "VM.PowerMgmt" in step["needs"])

    def test_a_right_that_hides_no_way_into_a_copy(self):
        """The way into the copy has to fit the versions that can make it."""
        cloud = {**self.BOOT, "ide2": "disks:vm-100-cloudinit,media=cdrom", "template": 1,
                 "scsi0": "disks:base-100-disk-0"}
        listed = {"/nodes/one/storage/bk/content?backup": [backup(100, 1)]}
        rights = {"/storage/bk": ["Datastore.Allocate", AUDIT], "/storage/disks": SPACE}
        new = ["VM.Allocate", "VM.PowerMgmt", "VM.Console"]
        text = "\n".join(f"{name}: {value}" for name, value in cloud.items())
        for version in ("9.2.1", "9.2.24", "9.3.1"):
            for more in ([], ["VM.Config.Network"]):
                found = self.look({"/vms/100": ["VM.Audit"], **rights},
                                  {100: ("qemu", cloud, {"template": 1})}, [BACKUPS, DISKS],
                                  version, [*new, *more], **listed, **{SAVED: text})[100]
                self.assertEqual(
                    how(found), ["restore its backup with template=0 as a new guest and open that"])
        # Without the right to start it, a restore cannot add a drive. The other way is still there.
        for more in ([], ["VM.Config.CDROM"]):
            found = self.look(rights, {}, [BACKUPS, DISKS], "8.4.21",
                              ["VM.Allocate", "VM.Config.Cloudinit", *more],
                              **listed, **{SAVED: quenvelt.Refused(500, "x")})[100]
            self.assertEqual([step for step in how(found) if "restore" in step],
                             ["restore its backup as a new guest and open that"], more)

    def test_a_way_for_one_version_does_not_hide_the_others(self):
        """The node does not say its version, and only 9 has other start commands."""
        shared = {**DISKS, "type": "rbd", "shared": 1}
        nodes = {"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/storage": [shared]}
        for says, count in (({"version": "8.4.21"}, 1), (quenvelt.Refused(500, "x"), 2)):
            nodes["/nodes/two/version"] = says
            found = self.look(
                {"/vms/100": ["VM.Audit", "VM.Config.Disk", AGENT_RIGHT],
                 "/vms/101": ["VM.Audit", "VM.Config.Options"], "/storage/disks": WHOLE_STORAGE},
                {100: ("qemu", {**self.BOOT, "agent": 1, "scsi0": "disks:vm-100-disk-0"}, {}),
                 101: ("lxc", {"rootfs": "disks:vm-101-disk-0", "cmode": "tty"}, {"node": "two"})},
                [shared], **nodes)[101]
            self.assertEqual(len(found), count, found)
            self.assertIn("attach its disk", how(found)[-1])
        step = quenvelt.way
        for only, version in (
            ("if node two runs Proxmox VE 9 and after its next restart", "9"),
            ("if node a and node b run Proxmox VE 8", "8"),
            ("if the server runs Proxmox VE 8", "8"),
            ("if node two runs Proxmox VE 9.2.33 or later", None), (None, None),
        ):
            self.assertEqual(quenvelt.version_in(step("x", only=only)), version)

    def test_a_new_snapshot_without_what_waits(self):
        """The account can start it, but then the agent is off."""
        waits = [{"key": "agent", "value": "1", "pending": "0"}]
        for version, right in (("8.4.21", "VM.Monitor"), ("9.3.1", AGENT_RIGHT)):
            for mine, count in ((["VM.PowerMgmt", "VM.Snapshot"], 1), (["VM.PowerMgmt"], 0)):
                for changes in (waits, []):
                    found = self.look(
                        {"/vms/100": ["VM.Audit", right, *mine], "/storage/disks": [AUDIT]},
                        {100: ("qemu", {**self.BOOT, "agent": 1, "scsi0": "disks:x"},
                               {"status": "stopped"})},
                        [{**DISKS, "type": "rbd"}], version,
                        **{"/nodes/one/qemu/100/pending": changes})[100]
                    self.assertEqual(len(found), count if changes else 1)
                    snapshot = "start it with a snapshot" in str(found)
                    self.assertEqual(snapshot, bool(changes and count))
                    if snapshot and version == "9.3.1":
                        self.assertIn("VM.PowerMgmt", found[0]["needs"])

    def test_a_machine_in_a_pool_of_its_own(self):
        """To make this pool takes a right too."""
        rights = {"/": ["Sys.Modify"]}
        fake = Fake(rights, {"/": [], "/pool": ["Pool.Allocate", "VM.Allocate", "VM.Monitor"]},
                    answers={"/version": {"version": "8.4.21"}, "/cluster/resources": []})
        found = quenvelt.examine(fake, "bob@pve")["full_control"]
        self.assertEqual(found[0]["needs"][1],
                         "Pool.Allocate, VM.Allocate, VM.Monitor on a new guest in a new pool")

    def test_rights_that_only_a_pool_has(self):
        """After a move into the pool, the guest can do more for the disks of others and a folder.
        The pools exclude each other, so one with fewer rights may not hide the other."""
        folder, disk = ["Mapping.Modify", "Mapping.Use"], "VM.Config.Disk"
        enters = ["Pool.Allocate", "VM.PowerMgmt"]
        for version, agent in (("8.4.21", "VM.Monitor"), ("9.3.1", AGENT_RIGHT)):
            hot, memory = {"hotplug": "disk,memory"}, {"memory": "current=2048", "hotplug": "disk"}
            hot["memory"], plain = 2048, {"memory": 2048}
            for its, extra, pools, want in (
                (plain, [], {"lab": [disk]}, f"{disk} on /pool/lab"),
                (plain, [], {"lab": []}, None),
                (plain, [disk], {"lab": []}, f"{disk}, VM.Allocate on guest 100"),
                (hot, [disk], {"lab": ["VM.Config.HWType"]}, "VM.Config.HWType on /pool/lab"),
                (hot, [], {"lab": [disk], "repair": [disk, "VM.Config.HWType"]},
                 "VM.Config.HWType on /pool/repair"),
                (hot, [], {"lab": [disk, "VM.Config.HWType"], "repair": [disk]},
                 "VM.Config.HWType on /pool/lab"),
                (hot, [], {"lab": [disk], "repair": [disk]}, None),
                *(((memory, [], {"lab": [disk], "repair": [disk, "VM.Config.Memory"]},
                    "VM.Config.Memory on /pool/repair"),) if version < "9" else ()),
            ):
                roles = {name: [agent, *enters, *some] for name, some in pools.items()}
                roles.update(mine=["VM.Audit", "VM.Allocate", *extra], folders=folder,
                             see=["Sys.Audit", "Pool.Audit"], other=["VM.Audit", disk],
                             stores=[AUDIT])
                paths = {"mine": "/vms/100", "other": "/vms/200", "stores": "/storage/disks",
                         "folders": "/mapping/dir", **{name: f"/pool/{name}" for name in pools}}
                acl = [entry("bob@pve", role, path) for role, path in paths.items()]
                acl += [entry("bob@pve", "see", path) for path in ("/access", "/pool")]
                off = {"status": "stopped"}
                fake = Cluster("bob@pve", acl, roles, pools={name: [] for name in pools}, **{
                    "/version": {"version": version}, "/nodes/one/storage": [DISKS],
                    "/pools": [{"poolid": name} for name in pools],
                    "/cluster/resources": [{**guest(100), **off}, {**guest(200), **off}],
                    "/nodes/one/qemu/100/config": {
                        "ostype": "win10", "agent": 1, "scsi0": "disks:x", **its},
                    "/nodes/one/qemu/200/config": {
                        "ostype": "win10", "scsi0": "disks:200/vm-200-disk-0.raw"}})
                report, case = quenvelt.examine(fake, "bob@pve"), (version, its, extra, pools)
                found = report["full_control"]
                self.assertEqual(["share a folder" in step["how"] for step in found],
                                 [True] * bool(want), case)
                for step in found:
                    self.assertIn(want, step["needs"], case)
                    self.assertIn("if it gets into guest 100", step["only"], case)
                    self.assertNotIn("once somebody", step["only"], case)
                ways = {each["id"]: each["ways"] for each in report["guests"]}
                self.assertEqual(any("to guest 100" in one for one in how(ways[200])),
                                 bool(extra or any(disk in some for some in pools.values())), case)
                self.assertEqual(len(ways[100]), 1, case)  # the others are only for the disks

    def test_the_right_to_start_comes_with_the_next_pool(self):
        """It can change the disks in the first pool only, and start the guest in the other."""
        plug, power = "VM.Config.HWType", ["VM.PowerMgmt"]
        for first, then, hotplug, want in (
            (["Pool.Allocate"], power, "disk", 1), (["Pool.Allocate"], [], "disk", 0),
            ([], power, "disk", 0), (["Pool.Allocate", plug], power, "disk,memory", 1),
            # Each setting is changed in the stage that actually grants its privilege.
            (["Pool.Allocate"], [*power, plug], "disk,memory", 1),
            (["Pool.Allocate"], power, "disk,memory", 0),
        ):
            roles = {"old": ["VM.Allocate", "VM.Config.Disk", *first],
                     "lab": ["Pool.Allocate", AGENT_RIGHT, *then], "mine": ["VM.Audit"],
                     "folders": ["Mapping.Modify", "Mapping.Use"],
                     "see": ["Sys.Audit", "Pool.Audit"]}
            acl = [entry("bob@pve", role, path) for role, path in (
                ("old", "/pool/old"), ("lab", "/pool/lab"), ("mine", "/vms/100"),
                ("folders", "/mapping/dir"), ("see", "/access"), ("see", "/pool"))]
            fake = Cluster("bob@pve", acl, roles, pools={"old": ["/vms/100"], "lab": []}, **{
                "/pools": [{"poolid": "old"}, {"poolid": "lab"}],
                "/cluster/resources": [{**guest(100), "status": "stopped", "pool": "old"}],
                "/nodes/one/qemu/100/config": {
                    "ostype": "win10", "agent": 1, "memory": 2048, "scsi0": "disks:x",
                    "hotplug": hotplug}})
            report, case = quenvelt.examine(fake, "bob@pve"), (first, then, hotplug)
            self.assertEqual(len(report["full_control"]), want, case)
            for step in report["full_control"]:
                self.assertNotIn("once somebody", step["only"])
                for need in ("VM.PowerMgmt", "Pool.Allocate"):
                    self.assertIn(f"{need} on /pool/lab", step["needs"], case)
                self.assertIn("Pool.Allocate on /pool/old", step["needs"], case)
            self.assertNotIn("not looked into for guest 100", str(report["unknown"]), case)

    def test_config_reset_requires_settings_in_final_pool(self):
        """A restore/rollback discards settings prepared with rights of the old pool."""
        for version, stage, reset in itertools.product(
            ("8.4.21", "9.3.1"), ("before", "after", "split"), ("snapshot", "restore")
        ):
            with self.subTest(version=version, stage=stage, reset=reset):
                roles = {
                    "old": ["Pool.Audit", "Pool.Allocate", "VM.Allocate"],
                    "lab": ["Pool.Audit", "Pool.Allocate", "VM.PowerMgmt", "VM.Console",
                            "VM.Snapshot.Rollback" if reset == "snapshot" else "VM.Backup"],
                    "mine": ["VM.Audit"], "folders": ["Mapping.Modify", "Mapping.Use"],
                    "see": ["Sys.Audit", "Pool.Audit"], "storage": [AUDIT, *SPACE],
                    "backups": [AUDIT, "Datastore.Allocate"],
                }
                roles["lab" if stage == "after" else "old"].append("VM.Config.Disk")
                roles["old" if stage == "before" else "lab"].append("VM.Config.HWType")
                acl = [entry("bob@pve", role, path) for role, path in (
                    ("old", "/pool/old"), ("lab", "/pool/lab"), ("mine", "/vms/100"),
                    ("folders", "/mapping/dir"), ("see", "/access"), ("see", "/pool"),
                    ("storage", "/storage/disks"), ("backups", "/storage/bk"))]
                current = {"ostype": "win10", "agent": 0, "memory": 2048,
                           "scsi0": "disks:vm-100-disk-0", "hotplug": "disk,memory"}
                saved = {**current, "ostype": "l26"}
                more = {
                    "/nodes/one/qemu/100/snapshot": [{"name": "before", "snaptime": 1796083200}],
                    "/nodes/one/qemu/100/snapshot/before/config": saved,
                } if reset == "snapshot" else {
                    "/nodes/one/storage/bk/content?backup": [backup(100, 1796083200)],
                    SAVED: "".join(f"{key}: {value}\n" for key, value in saved.items()),
                }
                fake = Cluster("bob@pve", acl, roles, pools={"old": ["/vms/100"], "lab": []}, **{
                    "/version": {"version": version},
                    "/pools": [{"poolid": "old"}, {"poolid": "lab"}],
                    "/nodes/one/storage": [{**DISKS, "type": "zfspool"}, BACKUPS],
                    "/cluster/resources": [{**guest(100), "status": "stopped", "pool": "old"}],
                    "/nodes/one/qemu/100/config": current, **more,
                })
                report = quenvelt.examine(fake, "bob@pve")
                name = "snapshot before" if reset == "snapshot" else "restore its backup"
                self.assertTrue(any(name in step["how"] for step in report["guests"][0]["ways"]))
                self.assertEqual(
                    bool(report["full_control"]), stage == "after", report["full_control"])
                if stage == "after":
                    self.assertTrue(any("VM.Config.Disk" in need and
                                        ("/pool/lab" in need or "in the pool lab" in need)
                                        for need in report["full_control"][0]["needs"]))

    def test_a_sure_way_does_not_hide_the_rights_of_a_pool(self):
        """It gets into the guest now, but only changes its disks after a move into the pool."""
        now, shell = "VM.Console", "open its console, which is a root shell"
        for more, count in (([now, "VM.Allocate"], 1), ([now], 0), (["VM.Allocate"], 1)):
            roles = {"mine": ["VM.Audit", *more], "other": ["VM.Audit"],
                     "pool": ["Pool.Allocate", "Pool.Audit", "VM.Config.Disk", now],
                     "less": ["Pool.Allocate", "Pool.Audit", now], "stores": WHOLE_STORAGE,
                     "see": ["Sys.Audit", "Pool.Audit"]}
            acl = [entry("bob@pve", role, path) for role, path in (
                ("mine", "/vms/100"), ("other", "/vms/200"), ("pool", "/pool/lab"),
                ("less", "/pool/first"), ("stores", "/storage/disks"), ("see", "/access"),
                ("see", "/pool"))]
            fake = Cluster("bob@pve", acl, roles, pools={"first": [], "lab": []}, **{
                "/nodes/one/storage": [{**DISKS, "type": "zfspool"}],
                "/pools": [{"poolid": "first"}, {"poolid": "lab"}],
                "/cluster/resources": [guest(100, "lxc"), guest(200, "lxc")],
                "/nodes/one/lxc/100/config": {
                    "rootfs": "disks:subvol-100-disk-0", "cmode": "shell"},
                "/nodes/one/lxc/200/config": {"rootfs": "disks:subvol-200-disk-0"}})
            ways = {each["id"]: each["ways"]
                    for each in quenvelt.examine(fake, "bob@pve")["guests"]}
            first = "" if now in more else "move it into the pool first and "
            self.assertEqual(how(ways[100]), [first + shell])
            into = [step for step in ways[200] if "to guest 100" in step["how"]]
            self.assertEqual(how(into), ["attach its disk to guest 100 and open it there"] * count)
            for step in into:
                self.assertIn("VM.Config.Disk on /pool/lab", step["needs"])

    def test_a_pool_with_a_way_that_opens_no_other_disk(self):
        """A pool can bring a better way for the guest alone, or not bring the right to its disks.
        That may not hide what the account can do with it for others."""
        disk, folder = "VM.Config.Disk", ["Mapping.Modify", "Mapping.Use"]
        snapshot, off = ["VM.Console", "VM.Snapshot"], {"status": "stopped"}
        for status, mine, pools, want in (
            (off, [], {"lab": [disk, *snapshot]}, "once somebody starts it"),
            (off, [], {"lab": [disk, *snapshot, "VM.Migrate"]}, "once somebody starts it"),
            (off, [disk], {"lab": [*snapshot, "VM.Migrate"]}, "once somebody starts it"),
            (off, [], {"lab": [*snapshot, "VM.Migrate"]}, None),
            ({}, [], {"lab": [disk, "VM.Monitor"]}, "after its next restart"),
            ({}, [], {"lab": [disk, "VM.Monitor"],
                      "repair": [disk, "VM.Monitor", "VM.PowerMgmt"]}, "if it gets into guest 100"),
        ):
            roles = {name: ["Pool.Allocate", *some] for name, some in pools.items()}
            roles.update(mine=["VM.Audit", "VM.Allocate", *mine], folders=folder,
                         see=["Sys.Audit", "Pool.Audit"], stores=[AUDIT])
            acl = [entry("bob@pve", name, f"/pool/{name}") for name in pools]
            acl += [entry("bob@pve", role, path) for role, path in (
                ("mine", "/vms/100"), ("folders", "/mapping/dir"), ("see", "/access"),
                ("see", "/pool"), ("stores", "/storage/disks"))]
            fake = Cluster("bob@pve", acl, roles, pools={name: [] for name in pools}, **{
                "/version": {"version": "8.4.21"}, "/pools": [{"poolid": name} for name in pools],
                "/nodes/one/storage": [{**DISKS, "type": "zfspool"}],
                "/cluster/resources": [{**guest(100), **status}],
                "/nodes/one/qemu/100/config": {
                    **self.BOOT, "agent": 1, "memory": 2048, "scsi0": "disks:vm-100-disk-0"}})
            found, case = quenvelt.examine(fake, "bob@pve")["full_control"], (status, mine, pools)
            self.assertEqual(len(found), int(want is not None), case)
            for step in found:
                self.assertTrue(step["only"].startswith(want), (case, step["only"]))

    def test_a_pool_for_a_guest_that_is_open_already(self):
        """A sure way into it now does not end the search, if a pool lets it change more."""
        plug = "VM.Config.HWType"
        for pools, count in (({"some": [], "lab": [plug]}, 1), ({"some": []}, 0)):
            roles = {name: ["Pool.Allocate", "Pool.Audit", *more] for name, more in pools.items()}
            roles.update(mine=["VM.Audit", "VM.Allocate", "VM.Config.Disk", "VM.Config.Cloudinit",
                               "VM.PowerMgmt"], folders=["Mapping.Modify", "Mapping.Use"],
                         see=["Sys.Audit", "Pool.Audit"])
            acl = [entry("bob@pve", name, f"/pool/{name}") for name in pools]
            acl += [entry("bob@pve", role, path) for role, path in (
                ("mine", "/vms/100"), ("folders", "/mapping/dir"), ("see", "/access"),
                ("see", "/pool"))]
            fake = Cluster("bob@pve", acl, roles, pools={name: [] for name in pools}, **{
                "/pools": [{"poolid": name} for name in pools], "/cluster/resources": [guest(100)],
                "/nodes/one/qemu/100/config": {
                    **self.BOOT, "memory": 2048, "hotplug": "disk,memory", "scsi0": "disks:x",
                    "ide2": "disks:vm-100-cloudinit,media=cdrom"}})
            report = quenvelt.examine(fake, "bob@pve")
            self.assertEqual(how(report["guests"][0]["ways"]),
                             ["set a new password or SSH key with cloud-init and restart it"])
            self.assertEqual([f"{plug} on /pool/lab" in step["needs"]
                              for step in report["full_control"]], [True] * count)

    def test_the_monitor_with_the_rights_of_the_next_pool(self):
        """Version 8 asks for VM.Monitor on the guest when it is already in the pool. To start it,
        the account can use a right that it has before or after the move."""
        monitor, power, allocate = "VM.Monitor", "VM.PowerMgmt", "VM.Allocate"
        text = "run commands as root on node one with the monitor of guest 100"
        for version, status, mine, pool, want, only in (
            ("8.4.21", "running", [allocate], [monitor], "move guest 100 into", None),
            ("8.4.21", "stopped", [allocate], [monitor, power], "move guest 100 into", None),
            ("8.4.21", "stopped", [allocate, power], [monitor], "move guest 100 into", None),
            ("8.4.21", "stopped", [allocate], [monitor], "move guest 100 into",
             "once somebody starts it"),
            ("8.4.21", "stopped", [allocate, monitor], [power], "move guest 100 into", None),
            ("8.4.21", "running", [allocate, monitor], [power], "", None),
            ("8.4.21", "running", [], [monitor], None, None),
            ("9.3.1", "running", [allocate], ["VM.Audit"], None, None),
        ):
            roles = {"mine": ["VM.Audit", *mine], "pool": ["Pool.Allocate", "Pool.Audit", *pool],
                     "host": ["Sys.Modify"], "see": ["Sys.Audit", "Pool.Audit"]}
            acl = [entry("bob@pve", role, path) for role, path in (
                ("mine", "/vms/100"), ("pool", "/pool/lab"), ("see", "/access"), ("see", "/pool"))]
            fake = Cluster("bob@pve", [*acl, entry("bob@pve", "host", "/", 0)], roles,
                           pools={"lab": []}, **{
                "/version": {"version": version}, "/nodes/one/version": {"version": version},
                "/pools": [{"poolid": "lab"}],
                "/cluster/resources": [{**guest(100), "status": status}],
                "/nodes/one/qemu/100/config": {"scsi0": "disks:vm-100-disk-0", "ostype": "win11"}})
            found = quenvelt.examine(fake, "bob@pve")["full_control"]
            if want is None:
                self.assertEqual(found, [])
                continue
            self.assertEqual(how(found), [f"{want} the pool lab and {text}" if want else text])
            self.assertEqual(found[0].get("only"), only)
            needs = ["Sys.Modify on /"]
            if want:
                needs += ["VM.Allocate on guest 100", "Pool.Allocate on /pool/lab"]
            for right in [monitor, power] if status == "stopped" and not only else [monitor]:
                needs.append(f"{right} on {'guest 100' if right in mine else '/pool/lab'}")
            self.assertEqual(found[0]["needs"], needs)
            if [status, mine, pool] != ["stopped", [allocate, power], [monitor]]:
                continue
            # The rights of the old pool are gone after the move, so it has to start it before.
            roles["mine"] += ["Pool.Allocate", "Pool.Audit"]
            fake = Cluster("bob@pve", [entry("bob@pve", "mine", "/pool/old"), *acl[1:],
                                       entry("bob@pve", "host", "/", 0)], roles,
                           pools={"lab": [], "old": ["/vms/100"]}, **{
                "/version": {"version": version}, "/nodes/one/version": {"version": version},
                "/pools": [{"poolid": "lab"}, {"poolid": "old"}],
                "/cluster/resources": [{**guest(100), "status": status, "pool": "old"}],
                "/nodes/one/qemu/100/config": {"scsi0": "disks:vm-100-disk-0", "ostype": "win11"}})
            found = quenvelt.examine(fake, "bob@pve")["full_control"]
            self.assertEqual(how(found), [f"start guest 100, move it into the pool lab and {text}"])
            self.assertEqual(found[0]["needs"], [
                "Sys.Modify on /", "VM.Allocate on guest 100", "Pool.Allocate on /pool/old",
                "Pool.Allocate on /pool/lab", "VM.Monitor on /pool/lab",
                "VM.PowerMgmt on guest 100"])

    def test_the_disk_of_a_guest_with_the_rights_of_the_next_pool(self):
        disk = "disks:200/vm-200-disk-0.qcow2"
        secret, space = "if its disk is not encrypted", "Datastore.AllocateSpace on /storage/disks"
        into = ["VM.Allocate", "Pool.Allocate on /pool/lab"]
        whole = "Datastore.Allocate on /storage/disks"
        for status, mine, pool, storage, words, needs, only, reads in (
            ("stopped", ["VM.Allocate"], ["VM.Clone"], SPACE, "copy its disk",
             [*into, "VM.Clone on /pool/lab", space], secret, True),
            ("stopped", [], ["VM.Clone"], SPACE, None, None, None, None),
            ("stopped", ["VM.Allocate"], ["VM.Audit"], SPACE, None, None, None, None),
            ("running", ["VM.Allocate"], ["VM.PowerMgmt"], WHOLE_STORAGE,
             "stop it, attach its disk", [*into, "VM.PowerMgmt on /pool/lab", whole], secret, None),
            ("stopped", ["VM.Allocate"], ["VM.PowerMgmt"], WHOLE_STORAGE, "attach its disk",
             [*into, "VM.PowerMgmt on /pool/lab", whole], secret, None),
            ("stopped", ["VM.Allocate"], ["VM.Config.Disk"], [AUDIT], "attach its disk",
             [*into, "VM.Config.Disk on /pool/lab", "Datastore.Audit on /storage/disks"],
             f"{secret} and for more than its files once somebody starts it", None),
        ):  # fmt: skip
            # Guest 201 uses the disk of guest 200 too.
            acl = [entry("bob@pve", "mine", "/vms/200", 0), entry("bob@pve", "see", "/vms/201", 0),
                   entry("bob@pve", "helper", "/vms/101", 0), entry("bob@pve", "lab", "/pool/lab"),
                   entry("bob@pve", "disks", "/storage/disks"), entry("bob@pve", "pools", "/pool"),
                   entry("bob@pve", "acl", "/access")]
            roles = {"mine": ["VM.Audit", *mine], "see": ["VM.Audit"], "disks": storage,
                     "pools": ["Pool.Audit"],
                     "helper": ["VM.Audit", "VM.Config.Disk", "VM.Console", "VM.PowerMgmt"],
                     "lab": ["Pool.Audit", "Pool.Allocate", *pool], "acl": ["Sys.Audit"]}
            settings = {"scsi0": disk, "ostype": "win11", "hotplug": "disk"}
            fake = Cluster("bob@pve", acl, roles, pools={"lab": []}, **{
                "/pools": [{"poolid": "lab"}], "/nodes/one/storage": [{**DISKS, "type": "dir"}],
                "/cluster/resources": [{**guest(n), "status": status} for n in (101, 200, 201)],
                "/nodes/one/qemu/101/config": {"ostype": "l26", "hotplug": "disk"},
                "/nodes/one/qemu/200/config": settings, "/nodes/one/qemu/201/config": settings})
            found = {g["id"]: g["ways"] for g in quenvelt.examine(fake, "bob@pve")["guests"]}
            about = [step for step in found[200] if "move it into the pool lab" in step["how"]]
            if words is None:
                self.assertEqual(about, [])
                self.assertNotIn("move guest 200", str(found[201]))
                continue
            self.assertEqual(how(about), [
                f"move it into the pool lab and {words} to guest 101 and open it there"])
            self.assertEqual(about[0]["needs"], [
                *needs, "VM.Config.Disk, VM.Console, VM.PowerMgmt on guest 101"])
            self.assertEqual(about[0]["only"], f"{only} and if it gets into guest 101")
            self.assertEqual(about[0].get("reads"), reads)
            if pool != ["VM.Clone"]:
                continue
            # Its owner may also be another guest than the one that uses it.
            moved = [step for step in found[201] if "move guest 200" in step["how"]]
            self.assertEqual(how(moved), [
                f"move guest 200 into the pool lab and {words} to guest 101 and open it there"])
            self.assertEqual(moved[0]["needs"], [
                "VM.Allocate on guest 200", *about[0]["needs"][1:]])

    def test_a_disk_with_the_number_of_the_guest_that_gets_it(self):
        """The server lets a guest have a disk with its number, whatever the other rights are."""
        note = ("if you control the system of one of these guests: 200, you can open the disks of "
                "others in it: 201. The account can attach them there with VM.Config.Disk")
        disk, control = ["VM.Config.Disk"], ["VM.Console", "VM.PowerMgmt"]
        for volume, helper, storage, listed, want, told in (
            ("disks:200/vm-200-disk-1.qcow2", disk + control, [AUDIT], True, True, []),
            ("disks:200/vm-200-disk-1.qcow2", disk + control, SPACE, True, True, []),
            ("disks:200/vm-200-disk-1.qcow2", disk + control, [], False, True, []),
            ("disks:00200/vm-200-disk-1.qcow2", disk + control, [AUDIT], True, True, []),
            ("disks:200/vm-200-disk-1.qcow2", control, [AUDIT], True, False, []),
            ("disks:300/vm-300-disk-1.qcow2", disk + control, [AUDIT], True, False, []),
            ("disks:201/vm-201-disk-1.qcow2", disk + control, [AUDIT], True, False, []),
            ("disks:200/vm-200-disk-1.qcow2", disk, [AUDIT], True, False, [note]),
            ("disks:201/vm-201-disk-1.qcow2", disk, [AUDIT], True, False, []),
        ):  # fmt: skip
            roles = {"helper": ["VM.Audit", *helper], "see": ["VM.Audit"], "acl": ["Sys.Audit"],
                     "storage": storage}
            acl = [entry("bob@pve", "helper", "/vms/200"), entry("bob@pve", "see", "/vms/201"),
                   entry("bob@pve", "acl", "/access")]
            acl += [entry("bob@pve", "storage", "/storage/disks")] if storage else []
            fake = Cluster("bob@pve", acl, roles, **{
                "/nodes/one/storage": [{**DISKS, "type": "dir"}] if listed else [],
                "/cluster/resources": [guest(200), {**guest(201), "status": "stopped"}],
                "/nodes/one/qemu/200/config": {"ostype": "l26", "hotplug": "disk"},
                "/nodes/one/qemu/201/config": {"ostype": "win11", "scsi0": volume}})
            found = quenvelt.examine(fake, "bob@pve")
            ways = found["guests"][1]["ways"]
            self.assertEqual(how(ways), ["attach its disk to guest 200 and open it there"] * want)
            for step in ways:
                self.assertEqual(step["needs"], [
                    "VM.Config.Disk, VM.Console, VM.PowerMgmt on guest 200"])
            notes = [line for line in found["notes"] if line.startswith("if you control")]
            self.assertEqual(notes, told)
            # That does not help if the storage is switched off, or not there.
            for off in ({"enabled": 0}, {"active": 0}) if listed else ():
                fake.answers["/nodes/one/storage"] = [{**DISKS, "type": "dir", **off}]
                found = quenvelt.examine(fake, "bob@pve")
                self.assertEqual(found["guests"][1]["ways"], [])
                self.assertNotIn("if you control", str(found["notes"]))

    def test_a_move_and_an_entry_on_the_guest(self):
        """The entry of its group hides what the account gives itself on /vms, also in a pool."""
        roles = {"All": [ADMIN, "VM.Audit"], "Big": ["VM.Audit", "VM.Allocate"],
                 "Pool": ["Pool.Allocate", "Pool.Audit"]}
        moves = "move it into the pool lab and give itself every right on it"
        for stays, hidden in ((0, True), (1, True), (1, False)):
            acl = [entry("bob@pve", "All", "/vms", stays), entry("bob@pve", "Pool", "/pool"),
                   entry("bob@pve", "PVEAuditor", "/access")]
            acl += [entry("ops", "Big", "/vms/100")] if hidden else []
            answers = {"/pools": [{"poolid": "lab"}], "/cluster/resources": [guest(100)],
                       "/nodes/one/qemu/100/config": {"agent": 0, "ostype": "l26"}}
            fake = Cluster("bob@pve", acl, roles, {"ops": {"bob@pve"}}, {"lab": []}, **answers)
            ways = how(quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"])
            self.assertTrue(ways)
            self.assertNotIn(moves, ways)

    def test_a_pool_inside_another_that_it_cannot_see(self):
        """The guest may be in there, and then a move into another pool takes more."""
        only = "if it is in no other pool"
        roles = {"Move": ["VM.Allocate", "VM.Audit"], "See": ["Sys.Audit"],
                 "Runs": [AGENT_RIGHT, "VM.Audit", "Pool.Allocate", "Pool.Audit"],
                 "Pools": ["Pool.Audit", "Pool.Allocate"], "Less": ["VM.Config.Options"]}
        for stays, sees, unsure in ((1, True, False), (0, True, True), (0, False, True),
                                    (1, False, False)):
            acl = [entry("bob@pve", *more) for more in (
                ("Move", "/vms"), ("Runs", "/pool/lab"), ("Pools", "/pool"),
                ("Pools", "/pool/prod", stays), ("Less", "/pool/prod"))]
            acl += [entry("bob@pve", "See", "/access")] if sees else []
            fake = Cluster("bob@pve", acl, roles, pools={"lab": [], "prod": [], "prod/db": []}, **{
                "/pools": [{"poolid": name} for name in ("lab", "prod", "prod/db")[: 2 + stays]],
                "/cluster/resources": [guest(100)],
                "/nodes/one/qemu/100/config": {"agent": 1, "ostype": "l26"}})
            found = quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]
            self.assertTrue(how(found)[0].startswith("move it into the pool lab and run commands"))
            self.assertEqual(only in found[0]["only"], unsure, (stays, sees))
        # The entry of a pool that is not listed is enough to know that there is one.
        acl = [entry("bob@pve", "Move", "/vms"), entry("bob@pve", "Runs", "/pool/lab"),
               entry("bob@pve", "Pools", "/pool"), entry("bob@pve", "See", "/access"),
               entry("bob@pve", "Less", "/pool/prod")]
        fake = Cluster("bob@pve", acl, roles, pools={"lab": [], "prod": ["/vms/100"]}, **{
            "/pools": [{"poolid": "lab"}], "/cluster/resources": [guest(100)],
            "/nodes/one/qemu/100/config": {"agent": 1, "ostype": "l26"}})
        for step in quenvelt.examine(fake, "bob@pve")["guests"][0]["ways"]:
            self.assertTrue("move" not in step["how"] or only in step["only"], step)

    def test_the_right_on_another_guest_in_a_pool(self):
        """A need of the guest that gets the disk names that guest, not only "it"."""
        found = self.look(
            {"/vms/103": ["VM.Allocate", "VM.Audit", "VM.Config.Disk", "VM.PowerMgmt"],
             "/vms/100": ["VM.Audit"], "/pool/lab": ["Pool.Audit", "VM.Config.Options"],
             "/storage/dir": ["Datastore.Allocate", "Datastore.AllocateSpace", AUDIT]},
            {number: ("lxc", {"rootfs": f"dir:{number}/vm-{number}-disk-0.raw", "unprivileged": 1,
                              "ostype": system}, {"status": "stopped"})
             for number, system in ((100, "debian"), (103, "unmanaged"))},
            [{"storage": "dir", "type": "dir", "content": "backup,rootdir"}],
            **{"/pools": [{"poolid": "lab"}], "/nodes/one/storage/dir/content?backup": []})
        needs = str([step["needs"] for step in found[100]])
        self.assertIn("VM.Config.Options on guest 103 in the pool lab", needs)
        self.assertNotIn(" on it", needs)

    def test_the_newest_backup_after_a_move(self):
        """Datastore.Allocate only prunes. The pool adds the right to delete the last one."""
        note = ("it can also delete the newest backup of guest 100 in storage bk once it moves the "
                "guest into the pool lab")
        for pool, store, saved, want in (
            (["VM.Backup"], ["Datastore.Allocate", *SPACE], [100], [note]),
            (["VM.Backup"], ["Datastore.Allocate"], [100], []),
            (["VM.Backup"], ["Datastore.Allocate", *SPACE], [300], []),
            ([], ["Datastore.Allocate", *SPACE], [100], []),
        ):
            roles = {"mine": ["VM.Audit", "VM.Allocate"], "store": [AUDIT, *store],
                     "pool": ["Pool.Allocate", "Pool.Audit", *pool], "see": ["Sys.Audit"]}
            acl = [entry("bob@pve", role, path) for role, path in (
                ("mine", "/vms/100"), ("pool", "/pool/lab"), ("store", "/storage/bk"),
                ("see", "/access"))]
            files = [backup(number, when) for number in saved for when in (1, 2)]
            fake = Cluster("bob@pve", acl, roles, pools={"lab": []}, **{
                "/pools": [{"poolid": "lab"}], "/cluster/resources": [guest(100)],
                "/nodes/one/storage": [BACKUPS], "/nodes/one/storage/bk/content?backup": files})
            notes = quenvelt.examine(fake, "bob@pve")["notes"]
            self.assertEqual([text for text in notes if "newest backup" in text], want)

    def test_a_restart_with_the_right_of_the_next_pool(self):
        """The guest gets the disk in the old pool, and shows it after a restart in the new one."""
        for power, want in ((["VM.PowerMgmt"], "restart that guest"), ([], None)):
            roles = {"old": ["VM.Allocate", "VM.Config.Disk", "Pool.Allocate"],
                     "mine": ["VM.Audit"], "lab": ["Pool.Allocate", AGENT_RIGHT, *power],
                     "stores": WHOLE_STORAGE,
                     "see": ["Sys.Audit", "Pool.Audit"]}
            acl = [entry("bob@pve", role, path) for role, path in (
                ("old", "/pool/old"), ("lab", "/pool/lab"), ("mine", "/vms/100"),
                ("mine", "/vms/200"), ("stores", "/storage/disks"), ("see", "/access"),
                ("see", "/pool"))]
            fake = Cluster("bob@pve", acl, roles, pools={"old": ["/vms/100"], "lab": []}, **{
                "/pools": [{"poolid": "old"}, {"poolid": "lab"}],
                "/nodes/one/storage": [{**DISKS, "type": "zfspool"}],
                "/cluster/resources": [{**guest(100), "pool": "old"},
                                       {**guest(200), "status": "stopped"}],
                "/nodes/one/qemu/100/config": {
                    "ostype": "win10", "agent": 1, "hotplug": "0", "scsi0": "disks:x"},
                "/nodes/one/qemu/200/config": {
                    "ostype": "win10", "scsi0": "disks:vm-200-disk-0"}})
            ways = quenvelt.examine(fake, "bob@pve")["guests"][-1]["ways"]
            into = [step for step in ways if "to guest 100" in step["how"]]
            self.assertEqual(len(into), 1)
            self.assertEqual("restart that guest" in into[0]["how"], bool(want))
            self.assertEqual("VM.PowerMgmt on /pool/lab" in into[0]["needs"], bool(want))
            self.assertEqual("once somebody restarts guest 100" in into[0]["only"], not want)

    def test_a_restore_that_keeps_a_container_unprivileged(self):
        """In place of such a container, one with more rights takes VM.Allocate in all versions."""
        space = [*SPACE, AUDIT]
        for version, right, now, asks in (
            ("9.3.1", "VM.Backup", 1, True), ("8.4.21", "VM.Backup", 1, True),
            ("8.4.21", "VM.Allocate", 1, False),
        ):
            found = self.look(
                {"/vms/101": ["VM.Audit", "VM.Backup"], "/storage/disks": space,
                 "/vms/102": ["VM.Audit", "VM.Console", "VM.PowerMgmt", right],
                 "/storage/bk": space},
                {101: ("lxc", {"rootfs": "disks:x", "cmode": "shell"}, {"status": "stopped"}),
                 102: ("lxc", {"rootfs": "disks:y", "cmode": "tty", "unprivileged": now},
                       {"status": "stopped"})}, [DISKS, BACKUPS], version)
            over = [step["how"] for step in found[101] if "over guest 102" in step["how"]]
            self.assertEqual(["unprivileged=1" in one for one in over], [asks], (version, right))

    def test_a_change_that_counts_at_once(self):
        """It is in a new snapshot, although the machine runs. A new boot order is not."""
        drive = {**self.BOOT, "scsi0": "disks:x", "ide2": "disks:vm-100-cloudinit,media=cdrom"}
        first = {**self.BOOT, "scsi0": "disks:x", "ide2": "none,media=cdrom",
                 "boot": "order=ide2;scsi0"}
        for config, mine, works in (
            (drive, ["VM.Config.Cloudinit"], True), (first, ["VM.Config.CDROM"], True),
            ({**first, "boot": "order=scsi0"}, ["VM.Config.CDROM", "VM.Config.Disk"], False),
            ({**drive, "ide2": "none,media=cdrom"}, ["VM.Config.Cloudinit", "VM.Config.CDROM"],
             False),
        ):
            for version in ("8.4.21", "9.3.1"):
                found = self.look(
                    {"/vms/100": ["VM.Audit", "VM.Snapshot", *mine], "/storage/disks": [AUDIT],
                     "/storage/cds": [AUDIT, "Datastore.AllocateTemplate"]},
                    {100: ("qemu", config, {})}, [{**DISKS, "type": "rbd"}, ISOS], version)[100]
                sure = [step for step in found if "with a snapshot" in step["how"]
                        and "after its next restart" not in step.get("only", "")]
                self.assertEqual(len(sure), int(works or version < "9"), (config, version))

    def test_a_snapshot_that_starts_from_a_cd(self):
        """Then it does not take the right to change the boot order."""
        now = {**self.BOOT, "scsi0": "disks:x", "ide2": "none,media=cdrom", "boot": "order=scsi0"}
        snapshot = "/nodes/one/qemu/100/snapshot"
        for boot, count in (("order=ide2;scsi0", 1), ("order=scsi0", 0)):
            found = self.look(
                {"/vms/100": ["VM.Audit", "VM.Config.CDROM", "VM.Snapshot.Rollback",
                              "VM.PowerMgmt"],
                 "/storage/disks": [AUDIT], "/storage/cds": [AUDIT, "Datastore.AllocateTemplate"]},
                {100: ("qemu", now, {})}, [{**DISKS, "type": "rbd"}, ISOS],
                **{snapshot: [{"name": "old", "snaptime": 1}],
                   f"{snapshot}/old/config": {**now, "boot": boot}})[100]
            self.assertEqual(["go back" in step for step in how(found)], [True] * count)

    def test_the_best_way_into_a_copy(self):
        """One that somebody else has to wait for comes after one with a condition of the guest."""
        found = self.look(
            {"/vms/100": ["VM.Audit", "VM.Clone"], "/storage/disks": [AUDIT, *SPACE],
             "/nodes/one": ["Sys.Audit"], "/nodes/two": ["Sys.Audit"]},
            {100: ("qemu", {**self.BOOT, "agent": 1, "scsi0": "disks:x"},
                   {"status": "stopped", "node": "two"})}, (), "9.3.1",
            ["VM.Allocate", "VM.PowerMgmt", "VM.Console", AGENT_RIGHT],
            **{"/nodes": [{"node": "one"}, {"node": "two"}], "/nodes/two/storage": [DISKS],
               "/nodes/one/version": {"version": "9.3.1"},
               "/nodes/two/version": {"version": "8.4.21"}})[100]
        self.assertEqual(how(found), ["clone it as a new guest and open that"])
        self.assertNotIn("VM.Monitor", found[0]["only"])

    def test_a_restart_that_drops_what_waits(self):
        """A normal restart applies the change, and then there is no cloud-init drive any more."""
        drive = "disks:vm-100-cloudinit,media=cdrom"
        for status in ("running", "stopped"):
            for more in ([], ["VM.PowerMgmt"]):
                found = self.look(
                    {"/vms/100": ["VM.Audit", "VM.Config.Cloudinit", "VM.Snapshot", *more],
                     "/storage/disks": [AUDIT]},
                    {100: ("qemu", {**self.BOOT, "scsi0": "disks:x", "ide2": drive},
                           {"status": status})}, [{**DISKS, "type": "rbd"}],
                    **{"/nodes/one/qemu/100/pending": [{"key": "ide2", "value": drive,
                                                        "delete": 1}]})[100]
                self.assertEqual(["with a snapshot" in step for step in how(found)],
                                 [True] * int(status == "running" or bool(more)), (status, more))

    def test_a_snapshot_with_another_hotplug(self):
        """It shows a new disk at once, so it is better for the disk of another guest."""
        now = {**self.BOOT, "scsi0": "disks:vm-102-disk-0", "hotplug": "0", "agent": 1}
        opens = ["VM.Audit", "VM.Config.Disk", "VM.Console", AGENT_RIGHT]
        snapshot = "/nodes/one/qemu/102/snapshot"
        for hotplug, want in (("disk", "which first loses everything newer"), ("0", None)):
            found = self.look(
                {"/vms/101": ["VM.Audit", "VM.Config.Disk", "VM.PowerMgmt"],
                 "/vms/102": [*opens, "VM.Snapshot.Rollback"],
                 "/storage/disks": WHOLE_STORAGE},
                {101: ("qemu", {**self.BOOT, "scsi0": "disks:vm-101-disk-0"},
                       {"status": "stopped"}), 102: ("qemu", now, {})},
                [{**DISKS, "type": "rbd"}],
                **{snapshot: [{"name": "old", "snaptime": 1}],
                   f"{snapshot}/old/config": {**now, "hotplug": hotplug}})[101]
            self.assertEqual("once somebody restarts" in found[0]["only"], not want)
            self.assertIn(want or "attach", found[0]["how"])

    def test_a_cd_that_needs_no_screen(self):
        """The right to the console takes nothing away from a CD that starts by itself."""
        serial = {**self.BOOT, "scsi0": "disks:x", "ide2": "none,media=cdrom",
                  "boot": "order=ide2;scsi0", "vga": "serial0", "serial0": "socket"}
        for more in ([], ["VM.Console"]):
            found = self.look(
                {"/vms/100": ["VM.Audit", "VM.Config.CDROM", "VM.PowerMgmt", *more],
                 "/storage/cds": [AUDIT, "Datastore.AllocateTemplate"]},
                {100: ("qemu", serial, {})}, [ISOS])[100]
            self.assertEqual(found[0]["only"], quenvelt.ENCRYPTED)

    def test_a_locked_guest_that_may_run(self):
        """Its console works in any case, if it runs."""
        for status, want in (("running", None), ("unknown", "if it runs now"), ("stopped", 0)):
            found = self.look(
                {"/vms/100": ["VM.Audit", "VM.Console", "VM.PowerMgmt"]},
                {100: ("qemu", {**self.BOOT, "scsi0": "disks:x"},
                       {"status": status, "lock": "backup"})})[100]
            keys = [step for step in found if step["how"].startswith("press Ctrl+Alt+Del")]
            self.assertEqual(len(keys), int(want != 0), status)
            for step in keys:
                self.assertEqual("if it runs now" in step["only"], bool(want), status)

    def test_a_copy_of_a_disk_in_a_folder_with_zeros(self):
        """The server asks for the right on /vms/00200 then, which nobody has an entry for."""
        for folder, above, want in (("200", [], "VM.Clone"), ("00200", [], None),
                                    ("00200", ["VM.Clone"], "VM.Clone on /vms/00200")):
            for name in ("vm-200-disk-0.raw", "vm-200-disk-0.qcow2"):
                disk = f"disks:{folder}/{name}"
                rights = {"/vms/101": ["VM.Audit", "VM.Config.Disk", AGENT_RIGHT],
                          "/vms/200": ["VM.Audit", "VM.Clone"], "/vms": above,
                          "/storage/disks": [AUDIT, *SPACE]}
                fake = Fake(rights, {"/vms": above}, answers={
                    "/nodes/one/storage": [DISKS],
                    "/cluster/resources": [guest(101), {**guest(200), "status": "stopped"}],
                    "/nodes/one/qemu/101/config": {"ostype": "win10", "agent": 1},
                    "/nodes/one/qemu/200/config": {"ostype": "win10", "scsi0": disk}})
                ways = quenvelt.examine(fake, "bob@pve")["guests"][-1]["ways"]
                copies = [step for step in ways if "copy its disk to guest 101" in step["how"]]
                self.assertEqual([step["needs"][0] for step in copies], [want] if want else [])

    def test_a_copy_of_a_disk_whose_owner_is_gone(self):
        """The server only asks for the right on the path of the old owner. A guest that exists,
        but that the account does not see, could also be on another node or be a container."""
        for free, above, want in ((True, ["VM.Clone"], "VM.Clone on guest 200"), (True, [], None),
                                  (False, ["VM.Clone"], None)):
            rights = {"/vms/101": ["VM.Audit", "VM.Config.Disk", AGENT_RIGHT],
                      "/vms/150": ["VM.Audit"], "/vms": above, "/storage/disks": [AUDIT, *SPACE]}
            answer = {"/cluster/nextid?200": "200"} if free else {}
            fake = Fake(rights, {"/vms": above}, answers={
                "/nodes": [{"node": "one"}, {"node": "two"}],
                "/nodes/one/storage": [{**DISKS, "shared": 1}],
                "/cluster/resources": [guest(101), {**guest(150), "status": "stopped"}],
                "/nodes/one/qemu/101/config": {"ostype": "win10", "agent": 1},
                "/nodes/one/qemu/150/config": {
                    "ostype": "win10", "scsi0": "disks:200/vm-200-disk-0.raw"}, **answer})
            found = quenvelt.examine(fake, "bob@pve")["guests"]
            ways = next(one["ways"] for one in found if one["id"] == 150)
            copies = [step for step in ways if "copy its disk to guest 101" in step["how"]]
            self.assertEqual([step["needs"][0] for step in copies], [want] if want else [])
            only = "if its disk is not encrypted and if it gets into guest 101"  # no node is named
            self.assertEqual([step["only"] for step in copies], [only] if want else [])

    def test_a_lock_only_keeps_it_from_more_than_the_files(self):
        """Nobody has to stop the owner of the disk, so the disk opens at once."""
        waits = "for more than its files once it is not locked any more (backup)"
        for lock, want in (({"lock": "backup"}, True), ({}, False)):
            found = self.look(
                {"/vms/100": ["VM.Audit", AGENT_RIGHT, "VM.Config.Disk"],
                 "/vms/101": ["VM.Audit", "VM.Config.Disk", "VM.PowerMgmt"],
                 "/storage/disks": WHOLE_STORAGE},
                {100: ("qemu", {**self.BOOT, "agent": 1, "scsi0": "disks:vm-100-disk-0"}, {}),
                 101: ("qemu", {**self.BOOT, "scsi0": "disks:vm-101-disk-0"},
                       {"status": "stopped", **lock})}, [{**DISKS, "type": "rbd"}])[101]
            into = [step for step in found if "to guest 100" in step["how"]]
            self.assertEqual([waits in step["only"] for step in into], [want])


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
        self.assertNotIn("Note: ", text)
        self.assertIn(f"  7000 (name not visible)\n    - {quenvelt.BLIND}\n", text)

    def test_whole_text(self):
        """Every kind of line once."""
        ways = [quenvelt.way("open it", "VM.Console", "SDN.Use", only="on Mondays")]
        entry = {"name": None, "type": "lxc", "status": None, "visible": False, "template": False,
                 "unknown": []}
        report = {
            "host": "pve",
            "user": "bob@pve",
            "version": "9.3.1",
            "full_control": [],
            "maybe": {"groups": ["ops"], "users": ["eve@pve"], "tokens": ["amy@ldap"],
                      "only": f"with {quenvelt.OLD_PACKAGE}"},
            "guests": [
                {**entry, "id": 100, "name": "web", "ways": ways},
                {**entry, "id": 101, "status": "deleted", "ways": ways},
                {**entry, "id": 102, "ways": [quenvelt.way("read it", reads=True)]},
                {**entry, "id": 103, "ways": [], "unknown": ["it rains"]},
            ],
            "backups": [
                {"storage": "a", "type": "dir", "seen": 5, "deletable": 3, "protected": 1,
                 "guests": [100, 101], "ways": ways, "unknown": ["it snows"]},
                {"storage": "b", "type": "pbs", "seen": 2, "opened": 0, "deletable": 0, "maybe": 1,
                 "protected": 0, "guests": [], "ways": [], "unknown": []},
                {"storage": "c", "type": "pbs", "seen": 0, "opened": 0, "deletable": 0,
                 "protected": 0, "guests": [], "ways": [], "unknown": []},
            ],
            "notes": ["something"],
        }
        self.assertEqual(quenvelt.show(report), WHOLE)
        # Such a server has a protection of its own, which the node may not be able to remove.
        report["backups"][1]["protected"] = 1
        want = "can remove the protection (if the backup server lets the node do that)"
        self.assertIn(f"\n    1 protected, but it {want}\n", quenvelt.show(report))
        report["backups"][1]["protected"] = 0
        reads, server = "can read the files inside", "if the backup server lets the node read"
        for seen, opened, lines in (
            (1, 0, [f"{reads} 1 backup ({server} it)"]), (1, 1, [f"{reads} 1 backup"]),
            (3, 3, [f"{reads} 3 backups"]),
            (3, 2, [f"{reads} 2 backups", f"{reads} 1 more backup ({server} it)"]),
            (3, 1, [f"{reads} 1 backup", f"{reads} 2 more backups ({server} them)"]),
        ):
            report["backups"][1].update(seen=seen, opened=opened)
            text = quenvelt.show(report).split("\n")
            known = ", in virtual machines only from known file systems"
            self.assertEqual([line for line in text if reads in line],
                             [f"  b: {line}{known}" for line in lines])
        report["full_control"] = [quenvelt.way("this is root@pam")]
        text = quenvelt.show(report)
        self.assertIn("Full control of Proxmox: YES\n  - this is root@pam\n", text)
        whole = "\nGuests and backups: all of them, because of the full control above"
        but = ", but a backup server may not let the node read or delete its backups"
        self.assertIn(f"{whole}{but}\nWithout it:\n", text)
        for notes, end in ((["something"], ""), ([f"{quenvelt.NO_STORAGES} one"], but)):
            text = quenvelt.show({**report, "backups": report["backups"][:1], "notes": notes})
            self.assertIn(f"{whole}{end}\nWithout it:\n", text)
        report["full_control"] = []
        for kind, name, want in (
            ("users", "eve@pve", "can log in as these users: eve@pve"),
            ("users", "a*b@pve", "can log in as these users: a*b@pve"),
            ("groups", "*", "can put a user into these groups: some that it may not list"),
            ("tokens", "amy@ldap", "can make an API token for these users: amy@ldap"),
        ):
            report["maybe"] = {"groups": [], "users": [], "tokens": [], "only": "today"}
            report["maybe"][kind] = [name]
            text = quenvelt.show(report)
            self.assertIn(f"MAYBE\n  - {want}\n      but ", text)
            self.assertEqual(text.count("\n      but "), 1)
        report["maybe"] = {"groups": [], "users": [], "tokens": []}
        self.assertIn("Full control of Proxmox: no", quenvelt.show(report))

    def test_other_rights(self):
        """Rights that it does not follow are named, but not if there is full control."""
        def others(rights, nodes=("one",), **answers):
            answers["/nodes"] = [{"node": node} for node in nodes]
            fake = Fake(rights, answers={f"/nodes/{node}/storage": [] for node in nodes} | answers)
            report = quenvelt.examine(fake, "bob@pve")
            return [(w["how"], w["needs"]) for w in report["others"]], quenvelt.show(report)

        found, text = others({"/nodes/one": ["Sys.PowerMgmt", "Sys.Audit"]})
        self.assertEqual(found, [("restart the node one or switch it off",
                                  ["Sys.PowerMgmt on /nodes/one"])])
        self.assertIn("\n\nWhat else it can do, which may lead further. Not all was looked into:\n"
                      "  - restart the node one or switch it off\n"
                      "      with Sys.PowerMgmt on /nodes/one", text)
        # Two nodes give one line, and only those where it has the right count.
        for rights, names in (
            (dict.fromkeys(("/nodes/one", "/nodes/two"), ["Sys.Console"]), "one, two"),
            ({"/nodes/two": ["Sys.Console"]}, "two"),
        ):
            found = others(rights, ("one", "two"))[0]
            self.assertEqual(found, [(f"open the login prompt of the node {names}",
                                      [f"Sys.Console on {path}" for path in rights])])
        for path, right in (("/", "Sys.Modify"), ("/", "Sys.Console"), ("/nodes/one", "Sys.Modify"),
                            ("/storage", "Datastore.Allocate"), ("/mapping/dir", "Mapping.Modify"),
                            ("/access/realm", "Realm.Allocate"), ("/sdn", "SDN.Allocate")):
            self.assertEqual([needs for _, needs in others({path: [right]})[0]],
                             [[f"{right} on {path}"]])
            self.assertEqual(others({path: ["Sys.Audit"]})[0], [])
        # Older versions let it set the password of a Linux account.
        realm, how_ = "/access/realm/pam", "set the password of a Linux account of the node that"
        for groups in ("/access/groups", "/access/groups/staff"):
            rights = {realm: ["Realm.AllocateUser"], groups: ["User.Modify"]}
            for version, only in (("8.4.1", None), (
                    "9.3.1", "with libpve-access-control older than 9.2.4")):
                given = {"/version": {"version": version},
                         "/access/groups": [{"groupid": "staff", "users": ""}]}
                found, text = others(rights, **given)
                if version < "9" and groups == "/access/groups":  # a token for root@pam is better
                    self.assertEqual(found, [])
                    continue
                self.assertEqual([needs for _, needs in found],
                                 [[f"Realm.AllocateUser on {realm}", f"User.Modify on {groups}"]])
                self.assertIn(how_, found[0][0])
                self.assertEqual("9.2.4" in text, only is not None)
            for path in rights:
                self.assertEqual(others({path: rights[path]}, **given)[0], [])
            listed = [{"Package": "libpve-access-control", "OldVersion": "9.2.4"}]
            given["/nodes/one/apt/versions"] = listed
            self.assertEqual(others({**rights, "/nodes/one": ["Sys.Audit"]}, **given)[0], [])
        # A right on something for all nodes is named once.
        self.assertEqual(others({"/sdn": ["SDN.Allocate"]}, ("one", "two"))[0],
                         [("change the networks of the cluster", ["SDN.Allocate on /sdn"])])
        found, text = others({"/": [ADMIN], "/nodes/one": ["Sys.PowerMgmt"]})
        self.assertEqual(found, [])
        self.assertNotIn("may lead further", text)

    def test_a_linux_password_on_one_of_the_nodes(self):
        """It counts what the node allows that somebody connects to, not only the first one."""
        package = "libpve-access-control"
        rights = {"/access/realm/pam": ["Realm.AllocateUser"],
                  "/access/groups/staff": ["User.Modify"], "/nodes": ["Sys.Audit"]}

        def ask(versions, packages, first="one", **more):
            answers = {"/nodes": [{"node": node, **more.get(node, {})} for node in versions],
                       "/version": {"version": versions[first]},
                       "/access/groups": [{"groupid": "staff", "users": ""}]}
            for node, version in versions.items():
                answers[f"/nodes/{node}/version"] = {"version": version}
                answers[f"/nodes/{node}/storage"] = []
                answers[f"/nodes/{node}/apt/versions"] = [
                    {"Package": package, "OldVersion": packages[node]}] if node in packages else []
            fake = Fake(rights, {"/nodes": ["Sys.Audit"]}, answers=answers)
            found = quenvelt.examine(fake, "bob@pve")["others"]
            self.assertTrue(all("password of a Linux account" in step["how"] for step in found))
            return [step.get("only") for step in found]

        mixed, old = {"one": "9.3.1", "two": "8.4.1"}, f"with {package} older than 9.2.4"
        for first in mixed:
            self.assertEqual(ask(mixed, {"one": "9.2.4"}, first), ["if you connect to node two"])
        new = dict.fromkeys(("one", "two"), "9.3.1")
        self.assertEqual(ask(new, {"one": "9.2.4", "two": "9.2.4"}), [])
        self.assertEqual(ask(new, {"one": "9.2.4", "two": "9.2.3"}), ["if you connect to node two"])
        self.assertEqual(ask(new, {"one": "9.2.3", "two": "9.2.3"}), [None])
        self.assertEqual(ask(new, {}), [old])
        self.assertEqual(ask(new, {"one": "9.2.4"}), [f"if you connect to node two and {old}"])
        self.assertEqual(ask(mixed, {}), ["if you connect to node two",
                                          f"if you connect to node one and {old}"])
        # Nobody can connect to one that is off.
        self.assertEqual(ask(mixed, {"one": "9.2.4"}, two={"status": "offline"}), [])

    def test_note_about_guests_that_are_not_listed(self):
        for privs, notes in ((["VM.Backup"], 1), (["Datastore.Audit"], 0), (["VM.Audit"], 0)):
            fake = Fake({}, {"/vms": privs})
            report = quenvelt.examine(fake, "bob@pve")
            self.assertEqual((len(report["notes"]), report["guests"]), (notes, []))
            text = quenvelt.show(report)
            self.assertIn("Guests it can take over: 0 of 0", text)
            self.assertNotIn("read files", text)


class Target(unittest.TestCase):
    def test_forms(self):
        for text, want in {
            "pve": ("pve", 8006),
            "10.0.0.1:443": ("10.0.0.1", 443),
            "https://pve.example.com:8006/#v1:0": ("pve.example.com", 8006),
            "2001:db8::1": ("2001:db8::1", 8006),
            "[2001:db8::1]:9000": ("2001:db8::1", 9000),
            "fe80::1%25": ("fe80::1%25", 8006),  # network card number 25
            "https://[fe80::1%en0]:8006/": ("fe80::1%en0", 8006),
            "https://[fe80::1%25en0]:8006/": ("fe80::1%en0", 8006),
            "https://[fe80::1%2525]:8006/": ("fe80::1%25", 8006),
        }.items():
            self.assertEqual(quenvelt.parse_target(text, None), want)
        self.assertEqual(quenvelt.parse_target("pve:1", 2), ("pve", 2))
        self.assertEqual(quenvelt.parse_target("  pve \n", None), ("pve", 8006))
        for text in ("", "http://pve", "pve:port", "https://", "pve:0", "pve:70000", "pve..com",
                     "my pve", "10.0.0.1 10.0.0.2", "pve\t1"):
            with self.assertRaises(ValueError):
                quenvelt.parse_target(text, None)
        for port in (0, 65536, 70000):
            with self.assertRaisesRegex(ValueError, f"not a port: {port}"):
                quenvelt.parse_target("pve", port)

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
    refused = ()

    def answer(self, body=""):
        self.seen.append((self.command, self.path, dict(self.headers), body))
        status, data = self.status, {}
        if self.headers["Authorization"] in self.refused:
            status = 401
        if self.path.endswith("/access/ticket"):
            status = 401 if "wrong" in body else status
            data = {"ticket": "PVE:x:y", "CSRFPreventionToken": "z"}
            if "Bob" in body:
                data["username"] = "bob@corp"
            if "second" in body and "tfa-challenge" not in body:
                kind = "webauthn" if "second-key" in body else "totp"
                data = {"ticket": f'PVE:!tfa!{{"{kind}"%3Atrue}}:65::x', "NeedTFA": 1}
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
        self.assertIn("&password=totp%3A123456", Server.seen[1][3])
        self.assertIn("tfa-challenge=PVE%3A%21tfa%21%7B%22totp%22", Server.seen[1][3])
        self.api.login("second@pve", "x", lambda: " 123 456\n")  # as many apps show it
        self.assertIn("&password=totp%3A123456", Server.seen[-1][3])
        with self.assertRaisesRegex(quenvelt.Failure, "is not supported"):
            self.api.login("second-key@pve", "x", self.fail)

    def test_token(self):
        self.api.login("bob@pve!t", "secret", None)
        self.api.get("/version")
        self.assertEqual(Server.seen[0][2]["Authorization"], "PVEAPIToken=bob@pve!t=secret")
        self.assertEqual(len(Server.seen), 1)
        with self.assertRaisesRegex(quenvelt.Failure, "the secret of the token is empty"):
            self.api.login("bob@pve!t", " ", None)

    def test_token_of_a_name_with_an_umlaut(self):
        """The server has the name in one of two codes and refuses the other one."""
        names = "PVEAPIToken=j%C3%B6rg@pve!t=secret", "PVEAPIToken=j%F6rg@pve!t=secret"
        for wrong, right in (names, names[::-1]):
            with mock.patch.object(Server, "refused", (wrong,)):
                self.api.login("j\u00f6rg@pve!t", "secret", None)
                self.assertEqual(self.api.headers["Authorization"], right)
        with mock.patch.object(Server, "refused", names):
            self.api.login("j\u00f6rg@pve!t", "secret", None)
            with self.assertRaisesRegex(quenvelt.Refused, "401"):
                self.api.get("/version")
        with mock.patch.object(Server, "status", 500):  # says nothing about the name
            self.api.login("j\u00f6rg@pve!t", "secret", None)
            self.assertEqual(self.api.headers["Authorization"], names[0])

    def test_wrong_password(self):
        with self.assertRaisesRegex(quenvelt.Failure, "refused the login of bob@pve"):
            self.api.login("bob@pve", "wrong", None)

    def test_answers_that_are_too_deep(self):
        with mock.patch.object(quenvelt.json, "loads", side_effect=RecursionError):
            with self.assertRaisesRegex(quenvelt.Failure, "like Proxmox VE when asked for /"):
                self.api.get("/version")

    def test_a_name_that_the_output_cannot_show(self):
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="cp1252")
        target = f"127.0.0.1:{self.server.server_port}"
        arguments = ["x", target, "-u", "\u0142ukasz@pve", "-p", "x"]
        with mock.patch("sys.argv", arguments), mock.patch("sys.stdout", out):
            quenvelt._run()
        out.flush()
        self.assertIn(b"\\u0142ukasz@pve on 127.0.0.1", raw.getvalue())

    def test_control_characters_in_an_error(self):
        with mock.patch.object(quenvelt, "main", side_effect=quenvelt.Refused(500, "a\x1b[31m\nb")):
            with self.assertRaises(SystemExit) as end:
                quenvelt._run()
        self.assertEqual(end.exception.code, "quenvelt: 500 a?[31m\nb")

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

    def test_a_reader_that_stops_early(self):
        """The error has another name on Windows. Other errors, such as a full disk, are shown."""
        with mock.patch("os.dup2") as closed:
            for number, count in ((errno.EPIPE, 1), (errno.EINVAL, 2)):
                with mock.patch("quenvelt.main", side_effect=OSError(number, "x")):
                    quenvelt._run()
                self.assertEqual(closed.call_count, count)
            with mock.patch("quenvelt.main", side_effect=OSError(errno.ENOSPC, "x")):
                self.assertRaises(OSError, quenvelt._run)

    def test_program(self):
        self.assertIn("Full control of Proxmox: no", self.run_main("-u", "bob@pve", "-p", "x"))
        report = json.loads(self.run_main("-u", "bob@pve", "-p", "x", "--json"))
        self.assertEqual(report["full_control"], [])

    def test_name_as_the_server_writes_it(self):
        self.assertEqual(self.api.login("Bob@corp", "x", None), "bob@corp")

    def test_secret_that_no_token_has(self):
        for secret in ("caf\u00e9-abcxyz", "two\r\nabcxyz"):
            text = self.run_main("-u", "bob@pve!t", "-p", secret)
            self.assertIn("a letter that no secret of a token has", text)
            self.assertNotIn("abcxyz", text)
        self.assertEqual(Server.seen, [])
        self.api.login("bob@pve!t", " secret\n", None)
        self.assertEqual(self.api.headers["Authorization"], "PVEAPIToken=bob@pve!t=secret")

    def test_names_of_tokens(self):
        for user, token in (
            ("bob@pve!t", "t"), ("bob@pve", ""), ("a!b@pve", ""), ("a!b@pve!t-1", "t-1"),
        ):
            self.assertEqual(quenvelt.token_of(user), token)
        self.assertEqual(self.api.login("j\u00f6rg=x@pve!t", "s", None), "j\u00f6rg=x@pve!t")
        header = self.api.headers["Authorization"]
        self.assertEqual(header, "PVEAPIToken=j%C3%B6rg%3Dx@pve!t=s")

    @unittest.skipIf(sys.platform == "win32", "Windows has another error for this")
    def test_a_reader_that_stops(self):
        """As with "quenvelt ... | head -1"."""
        code = (
            "import sys, quenvelt\n"
            "quenvelt.Api.login = quenvelt.examine = lambda *_: 'bob@pve'\n"
            "quenvelt.show = lambda report: 'x' * 9999999\n"
            "sys.argv = ['x', 'pve', '-u', 'bob@pve', '-p', 'x']\n"
            "quenvelt._run()"
        )
        folder = os.path.dirname(os.path.abspath(quenvelt.__file__))
        with subprocess.Popen(
            [sys.executable, "-B", "-c", code], cwd=folder,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as program:
            program.stdout.read(1)
            program.stdout.close()
            error = program.stderr.read()
        self.assertEqual((error, program.returncode), (b"", 0))

    def test_password_in_any_language(self):
        self.api.login("bob@pve", "p\u00e4ss", None)
        self.assertTrue(Server.seen[0][3].endswith("password=p%C3%A4ss"))
        with self.assertRaisesRegex(quenvelt.Failure, "a character that is not text"):
            self.api.login("bob@pve", "p\udce4ss", None)

    def test_answers_that_make_no_sense(self):
        for text in ("null", "[]", "3", '{"data": null}', "<html>", ""):
            with mock.patch.object(Server, "text", text):
                printed = self.run_main("-u", "a@pve", "-p", "x")
                self.assertIn("did not answer like Proxmox", printed)
        guests = '[{"vmid": 1e999, "type": "qemu", "node": "one"}]'
        for answer in ("[]", f'{{"version": "9.3.1", "/": 1, "x": {guests}}}', guests):
            with mock.patch.object(Server, "text", f'{{"data": {answer}}}'):
                self.assertIn("does not understand", self.run_main("-u", "a@pve", "-p", "x"))

    def test_a_connection_that_the_server_has_closed(self):
        self.api.login("bob@pve", "x", None)
        for error in (http.client.RemoteDisconnected("closed"), ConnectionResetError()):
            old = self.api.connection
            with mock.patch.object(old, "getresponse", side_effect=error):
                self.api.get("/version")
            self.assertIsNot(self.api.connection, old)

    def test_a_server_that_starts_again(self):
        """It waits for it a moment, but not at the start and not a second time."""
        self.api.login("bob@pve", "x", None)
        gone = ConnectionRefusedError("refused")
        real = http.client.HTTPConnection.connect
        for fails, waits in ((0, 0), (1, 1), (2, 2)):
            self.api.connection = None
            left = [gone] * fails

            def connect(connection, left=left):
                if left:
                    raise left.pop()
                real(connection)

            with mock.patch.object(http.client.HTTPConnection, "connect", connect):
                with mock.patch.object(quenvelt.time, "sleep") as sleep:
                    self.assertEqual(self.api.get("/version"), {})
            self.assertEqual(sleep.call_args_list, [mock.call(quenvelt.PAUSE)] * waits)
        self.api.connection = None
        with mock.patch.object(http.client.HTTPConnection, "connect", side_effect=gone):
            with mock.patch.object(quenvelt.time, "sleep") as sleep:
                for _ in range(2):
                    with self.assertRaisesRegex(quenvelt.NoAnswer, "refused"):
                        self.api.get("/version")
        self.assertEqual(sleep.call_count, 2)

    def test_an_empty_answer(self):
        """This only spoils one question, and not the whole report."""
        with mock.patch.object(Server, "text", '{"data": null}'):
            with self.assertRaisesRegex(quenvelt.NoAnswer, "an empty answer for /version"):
                self.api.get("/version")
        # After a server that does not answer at all, it asks this node nothing more.
        for kind, sure in ((quenvelt.NoData, True), (quenvelt.NoAnswer, False)):
            fake = Fake({"/vms": ["VM.Audit", AGENT_RIGHT]}, answers={
                "/cluster/resources": [guest(100), guest(101)],
                "/nodes/one/qemu/100/config": kind("nothing"),
                "/nodes/one/qemu/101/config": {"agent": "1"}})
            first, second = quenvelt.examine(fake, "bob@pve")["guests"]
            self.assertIn("its settings could not be read: nothing", first["unknown"])
            self.assertEqual("could not be read" in str(second), not sure, second)

    def test_a_server_that_does_not_answer(self):
        for error in (TimeoutError, quenvelt.socket.timeout):  # the same since Python 3.10
            old = self.api.connection = mock.Mock()
            old.getresponse.side_effect = error()
            with self.assertRaisesRegex(quenvelt.Failure, "no answer from .*: [Tt]ime"):
                self.api.get("/version")
            self.assertEqual(old.getresponse.call_count, 1)  # it does not wait twice
        self.server.shutdown()
        self.server.server_close()
        # Nor does it wait for one that never gave an answer.
        first = quenvelt.Api("127.0.0.1", self.server.server_port)
        with mock.patch.object(quenvelt.time, "sleep") as sleep:
            with self.assertRaisesRegex(quenvelt.Failure, "no answer from .*refused"):
                first.get("/version")
        sleep.assert_not_called()

    def test_a_question_that_the_server_refuses(self):
        """The message says which one it was."""
        given = ["127.0.0.1", "-P", str(self.server.server_port), "-u", "bob@pve!t", "-p", "x"]
        for status, want in ((403, "did not answer the question /version: 403 Forbidden"),
                             (401, r"refused the login of bob@pve!t")):
            with mock.patch.object(Server, "status", status):
                with self.assertRaisesRegex(quenvelt.Failure, "127.0.0.1 " + want):
                    quenvelt.main(given)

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
        for user, want in (("bob@pve", "Password of bob"),
                           ("bob@pve!t", "Secret of the token bob")):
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

    def test_time_to_answer(self):
        """The node itself waits 30 seconds for others, so it gets more than this."""
        api = quenvelt.Api("127.0.0.1", self.server.server_port, insecure=True)
        connection = quenvelt.Connection(api.host, api.port, timeout=30, context=api.context)
        self.addCleanup(connection.close)
        connection.connect()
        self.assertEqual(connection.sock.gettimeout(), 60)

    def test_a_reader_that_stops_early(self):
        command = [sys.executable, "-B", quenvelt.__file__, "-u", "bob@pve", "-p", "x"]
        target = [f"127.0.0.1:{self.server.server_port}", "--fingerprint", self.fingerprint]
        for closed in (False, True):
            with subprocess.Popen([*command, *target], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as program:
                if closed:
                    program.stdout.close()
                else:
                    self.assertIn(b"Full control of Proxmox: no", program.stdout.read())
                self.assertEqual(program.stderr.read(), b"")
            self.assertEqual(program.returncode, 0)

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
        with self.assertRaisesRegex(quenvelt.Failure, "another fingerprint") as caught:
            api.get("/version")
        self.assertNotIsInstance(caught.exception, quenvelt.NoAnswer)  # so this ends the run
        self.assertEqual(len(Server.seen), 1)

    def test_a_server_that_goes_away_before_its_fingerprint_is_read(self):
        api = quenvelt.Api("127.0.0.1", self.server.server_port, timeout=5)
        with mock.patch.object(quenvelt.socket, "create_connection", side_effect=OSError("gone")):
            with self.assertRaisesRegex(quenvelt.Failure, "no answer from .*gone"):
                api._fingerprint()


class Always(unittest.TestCase):
    """A condition that is true for a whole guest is on each way that needs it, and it hides none
    of those that the way has anyway.
    """

    LOCK = "once it is not locked any more (backup)"
    OFF = "once somebody starts node one again"
    NEW = ["VM.Allocate", "VM.PowerMgmt", "VM.Console", AGENT_RIGHT]
    QEMU = {"ostype": "l26", "scsi0": "disks:vm-100-disk-0"}
    AGENT = {**QEMU, "agent": 1}
    DRIVE = {**QEMU, "ide2": "disks:vm-100-cloudinit,media=cdrom"}
    LXC = {"rootfs": "disks:vm-100-disk-0", "unprivileged": 1,
           "net0": "name=eth0,bridge=vmbr0,ip=dhcp"}
    OLD = "/nodes/one/{}/100/snapshot"
    SAVED_ONE = {"/nodes/one/storage/bk/content?backup": [backup(100, 1)],
                 SAVED: "agent: 1\nscsi0: disks:vm-100-disk-0\n"}
    # the kind, the rights on the guest, its settings, the rights in a pool and more answers
    CASES = [
        ("qemu", [AGENT_RIGHT, "VM.Config.Options", "VM.PowerMgmt"], QEMU, (), {}),
        ("qemu", [AGENT_RIGHT, "VM.PowerMgmt"], AGENT, (), {}),
        ("qemu", ["VM.Config.Cloudinit", "VM.Config.CDROM", "VM.PowerMgmt"], QEMU, (), {}),
        ("qemu", ["VM.Config.CDROM", "VM.Console", "VM.PowerMgmt"], QEMU, (), {}),
        ("qemu", ["VM.Snapshot", "VM.Config.Cloudinit", "VM.Config.CDROM"], DRIVE, (), {}),
        ("qemu", ["VM.Snapshot.Rollback", AGENT_RIGHT, "VM.PowerMgmt"], {**QEMU, "parent": "old"},
         (), {OLD.format("qemu"): [{"name": "old", "snaptime": 5}],
              OLD.format("qemu") + "/old/config": AGENT}),
        ("qemu", ["VM.Backup"], AGENT, (), {}),
        ("qemu", ["VM.Clone"], AGENT, (), {}),
        ("qemu", ["VM.Backup", "VM.Config.Cloudinit"], DRIVE, (), {}),
        ("qemu", ["VM.Migrate", "VM.Config.Disk"], QEMU, (), {}),
        ("qemu", ["VM.Allocate"], AGENT, NEW, {}),
        ("qemu", ["VM.Backup", "VM.PowerMgmt"], AGENT, [AGENT_RIGHT, "VM.PowerMgmt"], SAVED_ONE),
        ("qemu", ["VM.Allocate", "VM.Config.Options", "VM.PowerMgmt", AGENT_RIGHT],
         {**AGENT, "template": 1, "scsi0": "tank:base-100-disk-0"}, (), {}),
        ("lxc", ["VM.Console", "VM.Config.Options", "VM.PowerMgmt"], LXC, (), {}),
        ("lxc", ["VM.Config.Options", "VM.PowerMgmt"], LXC, (), {}),
        ("lxc", ["VM.Backup", "VM.PowerMgmt", "VM.Console"], LXC, (), {}),
        ("lxc", ["VM.Allocate"], LXC, [*NEW, "VM.Config.Options"], {}),
        ("lxc", ["VM.Allocate", "VM.Console", "VM.Config.Options", "VM.PowerMgmt"],
         {**LXC, "template": 1, "rootfs": "tank:basevol-100-disk-0"}, (), {}),
    ]

    def look(self, case, version="9.3.1", status="stopped", lock=None, off=False, unread=False):
        """The conditions of each way into guest 100."""
        kind, mine, config, in_pool, more = case
        about = {"status": "unknown" if off else status, **({"lock": lock} if lock else {})}
        about.update({"template": 1} if "template" in config else {})
        config = {**config, **({"lock": lock} if lock else {})}
        stores = [DISKS, BACKUPS, ISOS, {"storage": "tank", "type": "zfspool",
                                         "content": "images,rootdir"}]
        rights = {"/vms/100": ["VM.Audit", *mine], "/storage/tank": [AUDIT],
                  **{f"/storage/{name}": [AUDIT, *SPACE] for name in ("disks", "bk", "cds")},
                  **{f"/sdn/zones/localnetwork{end}": ["SDN.Use"] for end in ("", "/vmbr0")},
                  **({"/pool/lab": ["Pool.Allocate", "Pool.Audit", *in_pool]} if in_pool else {})}
        answers = {
            "/version": {"version": version}, "/pools": [{"poolid": "lab"}],
            "/nodes": [{"node": "one", "status": "offline" if off else "online"}],
            "/nodes/one/storage": stores, "/nodes/one/storage/bk/content?backup": [],
            "/nodes/one/storage/cds/content?iso": [{"volid": "cds:iso/x.iso"}],
            "/cluster/resources": [guest(100, kind, **about)],
            f"/nodes/one/{kind}/100/config": quenvelt.Refused(500, "x") if unread else config,
            **more}
        fake = Fake(rights, {"/vms": () if in_pool else self.NEW}, answers=answers)
        report = quenvelt.examine(fake, "bob@pve")
        ways = next(entry for entry in report["guests"] if entry["id"] == 100)["ways"]
        found = {}
        for step in ways:
            only = quenvelt.SEVERAL.split(step["only"]) if "only" in step else []
            found.setdefault((step["how"], *step["needs"]), []).append({*only})
        return found

    def test_a_guest_that_is_locked(self):
        for case in self.CASES:
            for status in ("stopped", "running"):
                if "template" in case[2] and status == "running":
                    continue
                free = self.look(case, status=status)
                locked = self.look(case, status=status, lock="backup")
                both = free.keys() & locked.keys()
                self.assertTrue(both, case)
                for way in both:
                    for only in locked[way]:
                        self.assertTrue(any(one <= only for one in free[way]), (way, only))
                        if status == "stopped" and "restore its backup as" not in way[0]:
                            self.assertIn(self.LOCK, only, way)

    def test_a_node_that_is_off(self):
        for case in self.CASES:
            unread, off = self.look(case, unread=True), self.look(case, off=True)
            for way in off:
                for only in off[way]:
                    self.assertIn(self.OFF, only, way)
            for way in unread.keys() & off.keys():
                for only in off[way]:
                    lost = [one - only - {"once somebody starts it"} for one in unread[way]]
                    self.assertIn(set(), lost, way)

    def test_a_version_that_nobody_knows(self):
        """What it says without a condition for the version works on each of them."""
        words = re.compile("if (the server and )?node one runs? |with (qemu-server|pve-container) ")
        for case in self.CASES:
            known = [self.look(case, version) for version in ("9.3.1", "9.0.3", "8.4.21", "8.0.3")]
            for way, found in self.look(case, "x").items():
                for only in found:
                    if not any(map(words.match, only)):
                        for one in known:
                            self.assertIn(way, one)
                            self.assertTrue(any(each <= only for each in one[way]), (way, only))

    def only(self, kind, config, mine, version="9.3.1", stores=(DISKS, BACKUPS), other=(),
             new=(), pool=(), more=(), paths=(), above=(), **about):
        """What each way into guest 100 has as its conditions. It may use all these storages."""
        names = [store["storage"] for store in stores]
        lists = {f"/nodes/one/storage/{store['storage']}/content?{content}": []
                 for store in stores for content in store["content"].split(",")}
        rights = {"/vms/100": ["VM.Audit", *mine],
                  **{f"/storage/{name}": [AUDIT, *SPACE] for name in names},
                  "/sdn/zones/localnetwork/vmbr0": ["SDN.Use"]}
        rights.update({"/pool/lab": ["Pool.Allocate", "Pool.Audit", *pool]} if pool else {})
        rights.update({"/vms/101": ["VM.Audit", *other[1]]} if other else {})
        rights.update(paths)
        answers = {
            "/version": {"version": version}, "/pools": [{"poolid": "lab"}],
            "/nodes/one/storage": [*stores], **lists,
            "/cluster/resources": [guest(100, kind, **about), *([guest(101)] if other else [])],
            f"/nodes/one/{kind}/100/config": config,
            "/nodes/one/qemu/101/config": other[0] if other else {}, **dict(more)}
        fake = Fake(rights, {"/vms": new, **dict(above)}, answers=answers)
        report = quenvelt.examine(fake, "bob@pve")
        first = next(entry for entry in report["guests"] if entry["id"] == 100)
        return {step["how"]: step.get("only") for step in first["ways"]}

    def test_conditions_that_come_together(self):
        """Each of them has to be there, also if another part of the way has one too."""
        far = {**DISKS, "storage": "far", "active": 0}
        works = "once storage far works on node one"
        again = "once storage {} is for disks of {} again"
        machines = again.format("cds", "virtual machines")
        disks, opens = (DISKS, ISOS, far), "run commands or set a password as root or SYSTEM " \
            "with the guest agent"
        agent = "if the agent {} in the guest and allows it"
        runs, there = agent.format("runs"), agent.format("is installed")
        lost = {**self.QEMU, "agent": 0, "scsi1": "far:vm-100-disk-1", "scsi2": "cds:vm-100-disk-2"}
        may = [AGENT_RIGHT, "VM.Config.Options", "VM.PowerMgmt"]
        new = [*self.NEW, "VM.Config.Options", "VM.Config.Disk"]
        both = {**self.AGENT, "scsi1": "far:vm-100-disk-1"}
        old = "/nodes/one/qemu/100/snapshot"
        back = "go back to its snapshot old and start it, which loses everything newer, and "
        menu = "if neither its boot menu nor its disk has a password"
        nothing = "if no entry on /vms takes its rights away"
        cd, net = "far:iso/x.iso,media=cdrom", "/sdn/zones/{}/{}".format
        saved = {old: [{"name": "old", "snaptime": 5}], f"{old}/old/config": self.AGENT}
        cases = [
            (("qemu", {**self.DRIVE, "ostype": "win11"}, ["VM.Config.Cloudinit"]), {},
             "set a new password or SSH key with cloud-init",
             ["if Cloudbase-Init is installed in it", "after its next restart"]),
            (("lxc", self.LXC, ["VM.Config.Options"], "x"), {},
             "give it another start command, which runs as root",
             ["if node one runs Proxmox VE 9", "with pve-container 6.0.15 or later",
              "after its next restart"]),
            (("lxc", self.LXC, ["VM.Migrate", "VM.Config.Disk"]),
             {"stores": [{**DISKS, "content": "images"}]},
             "migrate it to a Proxmox VE that you control, which stops it here, and open it there",
             ["if the node can connect to that one", again.format("disks", "containers")]),
            (("qemu", lost, may), {"stores": disks},
             f"switch on the guest agent, restart it and {opens}", [there, works, machines]),
            (("qemu", {**lost, "ide2": "cds:iso/x.iso,media=cdrom"}, [*may, "VM.Config.CDROM"]),
             {"stores": disks},
             f"take out its CD, switch on the guest agent, restart it and {opens}",
             [there, works, machines]),
            (("qemu", {**self.QEMU, "parent": "old"}, ["VM.Snapshot", AGENT_RIGHT]),
             {"stores": [DISKS, far], "more": {**saved, f"{old}/old/config": both}},
             back + opens, [works, runs]),
            (("qemu", {**self.QEMU, "parent": "old"}, ["VM.Snapshot.Rollback", AGENT_RIGHT],
              "9.1.0"), {"more": saved},
             back + opens, ["with qemu-server before 9.1.10 or from 9.2.16 on", runs]),
            (("qemu", {**self.QEMU, "parent": "old"}, ["VM.Snapshot.Rollback", "VM.Console"],
              "9.1.0"), {"more": saved, "status": "stopped"},
             f"{back}start a root shell from its boot menu",
             ["with qemu-server older than 9.1.10", menu]),
            (("qemu", self.DRIVE, ["VM.Snapshot", "VM.Config.Cloudinit"], "9.1.0"),
             {"stores": [{**DISKS, "type": "lvmthin"}]},
             "set a new password or SSH key with cloud-init and restart it with a snapshot",
             ["with qemu-server before 9.1.10 or from 9.2.16 on", CLOUD]),
            (("lxc", {**self.LXC, "mp0": "far:subvol-100-disk-1,mp=/d"}, ["VM.Backup"]),
             {"stores": [DISKS, BACKUPS, far], "new": new},
             "back it up, restore it without mp0 as a new guest and open that", [works]),
            (("qemu", both, ["VM.Backup"]),
             {"stores": [DISKS, BACKUPS, far], "status": "stopped",
              "other": (self.QEMU, ["VM.Backup", *new])},
             "back it up, restore it with allow-identity-mismatch=1 over guest 101, which is then "
             "lost, and open that", [works, runs]),
            (("qemu", self.AGENT, ["VM.Allocate", "VM.PowerMgmt"]),
             {"new": new, "pool": ["VM.Config.Disk"]},
             "move it into the pool lab and stop it, start its disk as a new guest and open that",
             ["if it is in no other pool", there]),
            (("qemu", {**self.QEMU, "parent": "old"}, ["VM.Snapshot", AGENT_RIGHT]),
             {"stores": [DISKS, far],
              "more": {**saved, f"{old}/old/config": {**self.AGENT, "ide2": cd}}},
             back + opens, [works, runs]),
            (("qemu", {**self.QEMU, "parent": "old"}, ["VM.Snapshot.Rollback", AGENT_RIGHT],
              "9.1.0"),
             {"stores": [DISKS, far], "more": {**saved, f"{old}/old/config": both}},
             back + opens, [works, "with qemu-server before 9.1.10 or from 9.2.16 on", runs]),
            (("qemu", {**self.QEMU, "parent": "old"}, ["VM.Snapshot.Rollback", AGENT_RIGHT],
              "9.1.0"),
             {"stores": [DISKS, far], "status": "stopped", "more": {
                 **saved, f"{old}/old/config": {**both, "vmstate": "disks:vm-100-state-old"}}},
             f"go back to its snapshot old, which loses everything newer, and {opens}",
             [works, "with qemu-server older than 9.2.16", runs]),
            (("qemu", both, ["VM.Clone"]), {"stores": [DISKS, far], "new": new},
             "clone it as a new guest and open that", [works, runs]),
            (("qemu", {**both, "scsi1": "far:vm-100-disk-1,backup=0"}, ["VM.Backup"]),
             {"stores": [DISKS, BACKUPS, far], "status": "stopped", "new": new},
             "back it up, restore it without scsi1 as a new guest and open that", [works, runs]),
            (("qemu", {**self.AGENT, "lock": "backup"}, ["VM.PowerMgmt", "VM.Config.Disk"]),
             {"lock": "backup", "new": new},
             "stop it, start its disk as a new guest and open that", [self.LOCK, there]),
            (("qemu", self.AGENT, ["VM.Config.Disk"]), {"status": "stopped", "pool": new},
             "start its disk as a new guest in the pool lab and open that", [nothing, there]),
            (("lxc", self.LXC, ["VM.Config.Disk"]),
             {"status": "stopped", "pool": [*new, "VM.Config.CDROM"],
              "stores": [{**DISKS, "type": "lvmthin"}, ISOS],
              "more": {"/nodes/one/storage/cds/content?iso": [{"volid": "cds:iso/a.iso"}]}},
             "attach its disk to a new guest in the pool lab and open it there",
             ["for more than its files once somebody starts it", nothing,
              "if one of the CD images starts Linux"]),
            (("qemu", {**self.QEMU, "parent": "old", "lock": "backup"}, ["VM.Clone"]),
             {"lock": "backup", "stores": [{**DISKS, "type": "lvmthin"}], "more": saved,
              "new": ["VM.Allocate", "VM.PowerMgmt", AGENT_RIGHT]},
             "clone its snapshot old as a new guest and open that", [self.LOCK, runs]),
            (("lxc", self.LXC, ["VM.Backup"], "9.0.3"),
             {"new": [*new, "VM.Config.Network"],
              "paths": {net("localnetwork", "vmbr0"): [], net("green", "web/5"): ["SDN.Use"]},
              "more": {"/cluster/sdn/vnets": [{"vnet": "web", "zone": "green"}],
                       "/nodes/one/network": [{"iface": "vmbr0", "type": "bridge"}, {
                           "iface": "web", "type": "vnet", "zone": "green"}]}},
             "back it up, restore it as a new guest and open that",
             ["with pve-container 6.0.14 or later"]),
            (("qemu", self.AGENT, ()),
             {"paths": {"/vms/100": ["VM.Backup", "VM.PowerMgmt", AGENT_RIGHT]},
              "more": {**self.SAVED_ONE, "/cluster/resources": []}},
             "restore its backup over itself, which deletes everything newer than the backup, "
             "and open that", ["if it is still a virtual machine and not protected", runs]),
            (("lxc", self.LXC, ["VM.Backup"], "9.1.0"), {"new": ["VM.Allocate", "VM.PowerMgmt"]},
             "back it up, restore it as a new guest and open that",
             ["with pve-container 6.1.16 or later", "if you can reach it with SSH"]),
        ]
        for given, more, way, conditions in cases:
            found = self.only(*given, **more)
            self.assertIn(way, found, given)
            self.assertEqual(quenvelt.SEVERAL.split(found[way] or ""), conditions, way)

    def test_what_the_next_start_reads(self):
        """All ways into a guest that has something it cannot start with, now or waiting."""
        thin, lost = {**DISKS, "type": "lvmthin"}, "cds:vm-100-disk-1"
        stores = [thin, ISOS, {**thin, "storage": "far", "active": 0}]
        seat = ["VM.Console", "VM.PowerMgmt"]
        agent = [AGENT_RIGHT, "VM.Config.Options", "VM.PowerMgmt"]
        no_disks = "once storage cds is for disks of virtual machines again"
        works, device = "once storage far works on node one", "once node one has the device x again"
        menu = "if neither its boot menu nor its disk has a password"
        keys = "press Ctrl+Alt+Del on its console and start a root shell from its boot menu"
        by_keys = "if Ctrl+Alt+Del restarts it"
        shell = "restart it and start a root shell from its boot menu"
        by_snapshot = shell.replace("restart it", "restart it with a snapshot")
        runs = "run commands or set a password as root or SYSTEM with the guest agent"
        turn = f"switch on the guest agent, restart it and {runs}"
        there = "if the agent is installed in the guest and allows it"
        drive, later = "set a new password or SSH key with cloud-init", "after its next restart"
        disk, wrong = {"scsi1": "far:vm-100-disk-1"}, {"scsi1": lost}
        net = {"net0": "virtio=AA:BB:CC:00:00:01,bridge=gone0"}
        part, no_parts = {"usb0": "mapping=x"}, {"/cluster/mapping/usb": []}
        resumes = {"lock": "suspended", "vmstate": "disks:vm-100-state-suspend"}
        networks = {"/sdn/zones": ["SDN.Audit"]}
        cases = [  # the rights, more settings, changes that wait, its state, more, the ways
            (["VM.Console"], wrong, {}, "running", {}, {keys: [by_keys, menu]}),
            (["VM.Console"], wrong, {}, "stopped", {},
             {keys: [by_keys, menu, "once somebody starts it", no_disks]}),
            (["VM.Config.Cloudinit"], {**self.DRIVE, **wrong}, {}, "running", {},
             {drive: [CLOUD, later, no_disks]}),
            # A reset does not need what waits, and not what only a start checks.
            # A reset goes on without the storage of another disk.
            (seat, disk, {}, "running", {},
             {shell.replace("restart", "reset"): [menu], keys: [by_keys, menu]}),
            (seat, {"scsi0": "far:vm-100-disk-0"}, {}, "running", {},
             {shell: [menu, works], keys: [by_keys, menu]}),
            (seat, wrong, {}, "running", {}, {shell.replace("restart", "reset"): [menu]}),
            (seat, {}, wrong, "running", {}, {shell.replace("restart", "reset"): [menu]}),
            (seat, {}, wrong, "stopped", {}, {shell: [menu, no_disks]}),
            (seat, resumes, wrong, "stopped", {"lock": "suspended"}, {shell: [menu]}),
            # A snapshot has the settings of now.
            (["VM.Snapshot", "VM.Config.Cloudinit"], self.DRIVE, part, "running",
             {"paths": {"/mapping/usb/x": ["Mapping.Audit"]}, "more": no_parts},
             {drive: [CLOUD, later, device], f"{drive} and restart it with a snapshot": [CLOUD]}),
            (["VM.Snapshot", *seat], {}, {}, "running", {}, {shell: [menu]}),
            (["VM.Snapshot", "VM.Console"], {}, {}, "running", {},
             {keys: [by_keys, menu], by_snapshot: [menu]}),
            (["VM.Snapshot", *agent], {}, {}, "stopped", {}, {turn: [there]}),
            (["VM.Snapshot", *agent], {}, wrong, "stopped", {},
             {turn: [there, no_disks], f"start it with a snapshot and {turn}": [there]}),
            (["VM.Snapshot", "VM.Console", AGENT_RIGHT], {"agent": 1}, {}, "running", {},
             {runs: ["if the agent runs in the guest and allows it"], keys: [by_keys, menu],
              by_snapshot: [menu]}),
            (["VM.Snapshot", "VM.Console"], {"hostpci0": "mapping=x"}, {}, "running",
             {"paths": {"/mapping/pci/x": ["Mapping.Audit"]},
              "more": {"/cluster/mapping/pci": [{"id": "x", "map": ["node=one,path=0000:01:00"]}]}},
             {keys: [by_keys, menu], by_snapshot: [menu]}),
            # Without the right to take out a CD, or without a CD.
            (agent, {"ide2": "cds:iso/x.iso,media=cdrom"}, {}, "stopped", {},
             {turn: [there, "if node one has cds:iso/x.iso"]}),
            ([*agent, "VM.Config.CDROM"], wrong, {}, "stopped", {}, {turn: [there, no_disks]}),
            # Is something gone, or does the account just not see it?
            (seat, net, {}, "running", {"above": networks}, {shell: [menu]}),
            (seat, net, {}, "stopped", {"above": networks},
             {shell: [menu, "if node one has gone0"]}),
            (seat, net, {}, "stopped", {"paths": {"/sdn/zones/localnetwork/gone0": ["SDN.Use"]}},
             {shell: [menu]}),
            (seat, part, {}, "stopped", {"more": no_parts}, {shell: [menu]}),
            (seat, part, {}, "stopped",
             {"paths": {"/mapping/usb/x": ["Mapping.Audit"]}, "more": no_parts},
             {shell: [menu, device]}),
        ]
        for mine, config, waits, status, more, want in cases:
            changes = [{"key": name, "pending": value} for name, value in waits.items()]
            more = {"stores": stores, **more, "status": status, "more": {
                **more.get("more", {}), "/nodes/one/qemu/100/pending": changes}}
            found = self.only("qemu", {**self.QEMU, **config}, mine, **more)
            found = {way: quenvelt.SEVERAL.split(only or "") for way, only in found.items()}
            self.assertEqual(found, want, (mine, config, waits, status))

    def test_a_device_that_another_node_may_not_have(self):
        """Nobody checks the devices that a guest names by their path before it starts."""
        dead = {"/nodes": [{"node": "one", "status": "offline"}, {"node": "two"}]}
        shared = [{**store, "shared": 1} for store in (DISKS, BACKUPS)]
        found = {"/nodes/one/storage": shared, "/nodes/two/storage": shared,
                 "/nodes/two/network": [{"iface": "vmbr0", "type": "bridge"}]}
        named = "bk:backup/vzdump-{}-100-2026_01_01-01_00_00.{}"
        lxc = "rootfs: disks:vm-100-disk-0\nunprivileged: 1\n"
        for kind, end, saved, line, path in (
            ("lxc", "tar", lxc, "dev0: /dev/dri/renderD128,gid=104", "/dev/dri/renderD128"),
            ("lxc", "tar", lxc, "dev1: path=/dev/fuse", "/dev/fuse"),
            ("qemu", "vma", "agent: 1\n", "serial0: /dev/ttyUSB0", "/dev/ttyUSB0"),
            ("qemu", "vma", "agent: 1\n", "parallel1: /dev/parport0", "/dev/parport0"),
            ("qemu", "vma", "agent: 1\n", "serial0: socket", None),
        ):
            backups = [{"volid": named.format(kind, end), "vmid": 100, "ctime": 1}]
            answers = {**found, **{f"/nodes/{node}/storage/bk/content?backup": backups
                                   for node in ("one", "two")},
                       **{f"/nodes/{node}/vzdump/extractconfig": saved + line
                          for node in ("one", "two")}}
            for nodes, away in ((dead, True), ({}, False)):
                ways = self.only(kind, {}, ["VM.Backup"], new=[*self.NEW, "VM.Config.Options"],
                                 stores=shared, status="stopped", more={**answers, **nodes})
                copies = {way: only or "" for way, only in ways.items() if "new guest" in way}
                self.assertEqual(len(copies), 1, (kind, line, away))
                (way, only), = copies.items()
                self.assertEqual("on node two" in way, away)
                self.assertEqual("/dev/" in only, bool(away and path), (line, only))
                self.assertIn(f"if node two has {path}" if away and path else "", only)

    def test_a_quota_and_a_container_without_privileges(self):
        """Such a container does not start, so nobody can make one from it with fewer."""
        base = {"rootfs": "disks:vm-100-disk-0", "net0": self.LXC["net0"]}
        flag, sure = "with unprivileged=1 ", "back it up, restore it {}as a new guest and open that"
        for config, version, words in (
            ({}, "9.3.1", flag), ({"mp0": "disks:vm-100-disk-1,mp=/d,backup=1"}, "9.3.1", flag),
            ({"mp0": "disks:vm-100-disk-1,mp=/d,backup=1,quota=1"}, "9.3.1", None),
            ({"mp0": "disks:vm-100-disk-1,mp=/d,backup=1,quota=1"}, "8.4.21", ""),
            ({"rootfs": "disks:vm-100-disk-0,quota=1"}, "9.3.1", None),
            # This one is not in the backup.
            ({"mp0": "disks:vm-100-disk-1,mp=/d,quota=1"}, "9.3.1", "without mp0 and " + flag),
        ):
            ways = self.only("lxc", {**base, **config}, ["VM.Backup"], version, status="stopped",
                             new=[*self.NEW, "VM.Config.Options"])
            self.assertEqual([*ways], [] if words is None else [sure.format(words)], config)

    def test_a_new_cd_does_not_bring_a_network(self):
        """It takes the place of one that is gone, but the machine can lack more than that."""
        cd = "start it from another CD and open its disk"
        shell = "restart it and start a root shell from its boot menu"
        lost = {"ide2": "cds:iso/gone.iso,media=cdrom"}
        net = {"net0": "virtio=AA:BB:CC:00:00:01,bridge=gone0"}
        there = {"/nodes/one/storage/cds/content?iso": [{"volid": "cds:iso/x.iso"}]}
        opens = "if its disk is not encrypted and one of the CD images starts a system"
        menu = "if neither its boot menu nor its disk has a password"
        first, waits = "take out its CD, ", ["if node one has gone0"]
        for config, takes, more in (
            ({}, "", []), (lost, first, []), (net, "", waits), ({**lost, **net}, first, waits),
        ):
            found = self.only(
                "qemu", {**self.QEMU, **config}, ["VM.Console", "VM.PowerMgmt", "VM.Config.CDROM"],
                stores=[DISKS, ISOS], more=there, status="stopped",
                above={"/sdn/zones": ["SDN.Audit"]})
            self.assertEqual({way: quenvelt.SEVERAL.split(only) for way, only in found.items()},
                             {cd: [opens, *more], takes + shell: [menu, *more]}, config)

    def test_a_setting_that_it_deletes(self):
        """The machine does not need the files that this one names any more."""
        config = {**self.DRIVE, "cicustom": "user=far:snippets/u.yaml"}
        far = {"storage": "far", "type": "dir", "content": "snippets", "active": 0}
        self.assertEqual(
            self.only("qemu", config, ["VM.Config.Cloudinit", "VM.Console", "VM.PowerMgmt"],
                      stores=[DISKS, far], status="stopped"), {
                "delete its setting cicustom, set a new password or SSH key with cloud-init and "
                "restart it": CLOUD,
                "restart it and start a root shell from its boot menu": "if neither its boot menu "
                "nor its disk has a password and once storage far works on node one"})

    def test_more_rights_on_the_guest_that_helps(self):
        """They bring no condition. It can start that one from a CD of its own as before."""
        few = ["VM.Config.Disk", "VM.Config.CDROM", "VM.PowerMgmt", "VM.Console"]
        disk = {"scsi0": "disks:vm-101-disk-0", "ostype": "l26"}
        rights = {"/storage/cds": ["Datastore.AllocateTemplate", AUDIT],
                  "/storage/disks": WHOLE_STORAGE}
        way = "attach its disk to guest 101 and open it there"
        for mine in (few, [*few, AGENT_RIGHT, "VM.Config.Options"]):
            found = self.only("qemu", self.QEMU, (), other=(disk, mine), status="stopped",
                              stores=[DISKS, ISOS], paths=rights)
            self.assertIn(way, found)
            self.assertNotIn("if it gets into", found[way], mine)

    def test_a_copy_of_a_guest_that_lost_its_network(self):
        """Its node may not have it any more if the guest is off, and another node can."""
        nets = {"/nodes": [{"node": "one"}, {"node": "two"}],
                "/nodes/one/network": [{"iface": "vmbr0", "type": "bridge"}],
                "/nodes/two/network": [{"iface": "vmbr0", "type": "bridge"},
                                       {"iface": "vmbr5", "type": "bridge"}]}
        uses, shared = {"/sdn/zones/localnetwork/vmbr5": ["SDN.Use"]}, {**DISKS, "shared": 1}
        waits, runs = "if node one has vmbr5", "if the agent runs in the guest and allows it"
        lxc = {**self.LXC, "net0": "name=eth0,bridge=vmbr5,ip=dhcp"}
        qemu = {**self.AGENT, "net0": "virtio=AA:BB:CC:00:00:01,bridge=vmbr5"}
        copy, saved = "clone it{} as a new guest and open that", "back it up, restore it as a new "
        for kind, config, mine, status, store, want in (
            ("lxc", lxc, "VM.Clone", "stopped", DISKS, {copy.format(""): waits}),
            ("lxc", lxc, "VM.Backup", "stopped", DISKS, {f"{saved}guest and open that": waits}),
            ("lxc", lxc, "VM.Backup", "running", DISKS, {f"{saved}guest and open that": None}),
            ("qemu", qemu, "VM.Clone", "stopped", DISKS, {copy.format(""): f"{waits} and {runs}"}),
            ("qemu", qemu, "VM.Clone", "running", DISKS, {copy.format(""): runs}),
            ("qemu", qemu, "VM.Clone", "stopped", shared, {copy.format(" to node two"): runs}),
            ("qemu", qemu, "VM.Clone", "running", shared, {copy.format(""): runs}),
            # The account does not see all zones, but another node lists it as a bridge.
            ("qemu", qemu, AGENT_RIGHT, "stopped", DISKS, {}),
        ):
            more = {**nets, "/nodes/two/storage": [store] if "shared" in store else []}
            mine = [mine] if mine != AGENT_RIGHT else [mine, "VM.PowerMgmt"]
            found = self.only(kind, config, mine, stores=(store, BACKUPS), paths=uses, more=more,
                              new=[*self.NEW, "VM.Config.Options"], status=status)
            want = want or {"run commands or set a password as root or SYSTEM with the guest "
                            "agent": f"{runs} and {waits}"}
            self.assertEqual(found, want, (kind, mine, status))

    def test_a_clone_of_a_snapshot_reads_its_own_disks(self):
        """Those that the guest has now do not matter for it."""
        thin, works = {**DISKS, "type": "lvmthin"}, "once storage {} works on node one".format
        far, off = ({**thin, "storage": name, "active": 0} for name in ("far", "off"))
        new, runs = [*self.NEW, "VM.Config.Options"], "if the agent runs in the guest and allows it"
        for kind, base, first, second, needs in (
            ("lxc", self.LXC, {"mp0": "far:vm-100-disk-1,mp=/d"},
             {"mp1": "off:vm-100-disk-2,mp=/e"}, []),
            ("qemu", self.AGENT, {"scsi1": "far:vm-100-disk-1"}, {"scsi2": "off:vm-100-disk-2"},
             [runs]),
        ):
            old = self.OLD.format(kind)
            for now, then, want in ((first, {}, needs), (first, first, [works("far"), *needs]),
                                    ({**first, **second}, second, [works("off"), *needs])):
                found = self.only(
                    kind, {**base, **now}, ["VM.Clone"], stores=[thin, far, off], new=new,
                    status="stopped", more={old: [{"name": "old", "snaptime": 5}],
                                            f"{old}/old/config": {**base, **then}})
                how = "clone it" if now == then else "clone its snapshot old"
                self.assertEqual(found, {f"{how} as a new guest and open that":
                                         " and ".join(want) or None}, (kind, now, then))

    def test_a_clone_and_a_storage_that_somebody_removed(self):
        """The server refuses it for a CD as well, so nobody can take this one out of a copy."""
        runs, takes = "if the agent runs in the guest and allows it", "take out its CD"
        works, off = "once storage gone works on node one", {**ISOS, "active": 0, "enabled": 0}
        new, paths = [*self.NEW, "VM.Config.CDROM"], {"/storage/gone": [AUDIT]}
        for drive, out, want in (
            ("gone:iso/x.iso,media=cdrom", False, f"{works} and {runs}"),
            ("gone:vm-100-cloudinit,media=cdrom", False, f"{works} and {runs}"),
            ("cds:iso/x.iso,media=cdrom", True, runs),  # it is only disabled
            ("none,media=cdrom", False, runs),
        ):
            for version in ("9.3.1", "8.4.21"):
                (how, only), = self.only(
                    "qemu", {**self.AGENT, "ide2": drive}, ["VM.Clone"], version, (DISKS, off),
                    new=new, paths=paths, status="running").items()
                self.assertEqual((takes in how, only), (out, want), drive)

    def test_a_restore_over_a_guest_that_takes_out_a_cd(self):
        """The words around it have one comma each."""
        saved = {**self.SAVED_ONE, SAVED: "agent: 1\nscsi0: disks:vm-100-disk-0\n"
                 "ide2: cds:iso/gone.iso,media=cdrom\n"}
        found = self.only(
            "qemu", {**self.QEMU, "ide2": "cds:iso/gone.iso,media=cdrom"},
            ["VM.Backup", "VM.PowerMgmt", AGENT_RIGHT, "VM.Config.CDROM"],
            stores=(DISKS, BACKUPS, ISOS), more=saved, status="stopped")
        self.assertIn("restore its backup over itself, which deletes everything newer than the "
                      "backup, take out its CD and open that", found)


if __name__ == "__main__":
    unittest.main()
