#!/usr/bin/env python3
# Copyright (C) 2026 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""Show how far one Proxmox VE account or API token can reach.

It logs in with the account you give it, reads the permissions and answers three
questions: can this account get full control of Proxmox, which guests can it take
over, and which backups can it delete. It only reads and changes nothing.
"""

import argparse
import collections
import errno
import getpass
import hashlib
import http.client
import json
import os
import random
import re
import socket
import ssl
import sys
import time
import urllib.parse

AGENT = "VM.GuestAgent."
# From these releases on, Proxmox VE needs packages that are new enough for the rule.
RESTORE_SETS_PASSWORD = (9, 2, 31)  # pve-container 6.1.16
FOREIGN_TOKENS_REFUSED = (9, 2, 31)  # libpve-access-control 9.2.1
CLOUD_INIT_HAS_ITS_OWN_RIGHT = (9, 2, 29)  # qemu-server 9.2.11
MIGRATION_NEEDS_MORE = {"qemu": (9, 2, 29), "lxc": (9, 2, 31)}  # see migrate_ways
START_COMMAND = (9, 1, 12)  # pve-container 6.0.15
# qemu-server 9.0.25 and pve-container 6.0.14
CARD_WITHOUT_BRIDGE = {"qemu": (9, 0, 12), "lxc": (9, 1, 12)}
# Settings that not even a token of root@pam may change.
ONLY_ROOT_SETS = {
    "qemu": r"affinity|amd-sev|arch|args|hookscript|(keep)?hugepages|intel-tdx|ivshmem"
    r"|parallel\d+|spice_enhancements",
    "lxc": r"hookscript|dev\d+",
}
# What opens a copy. Who holds Permissions.Modify on it can give itself all of this.
GUEST_RIGHTS = {
    AGENT + "Unrestricted",
    "Pool.Allocate",
    "VM.Allocate",
    "VM.Clone",
    "VM.Config.CDROM",
    "VM.Config.Cloudinit",
    "VM.Config.Disk",
    "VM.Config.HWType",
    "VM.Config.Network",
    "VM.Config.Options",
    "VM.Console",
    "VM.PowerMgmt",
}
COPIES = {"VM.Allocate", "VM.Backup", "VM.Clone", "VM.Migrate"}
LATER = "after its next restart"
RESTORE = "restore its backup"
DRIVES = "VM.Config.CDROM"  # to put in a CD or add a cloud-init drive
COPIES_SNAPSHOTS = "if its storage can copy a snapshot"
KNOWS_BACKUP = "if it knows the name of a backup"
KNOWS_POOL = "if it knows the name of a pool"
OVER_SSH = "if you can reach it with SSH"
UNREAD = "if its settings, which could not be read, need no other right"
SAME = "if the backup, which could not be read, has the same settings"
# Where a copy comes from. The settings of a backup may be others than those of the guest.
Source = collections.namedtuple("Source", "how needs only nodes restored storage", defaults=[None])
# A file among the backups without the name of a guest. Only a right on the storage counts.
RENAMED = re.compile(r":backup/(?!vzdump-(openvz|lxc|qemu)-\d+-.)")


class Failure(Exception):
    """An error the user can do something about."""


class NoAnswer(Failure):
    """The server cannot be reached, or stopped in the middle."""


class Refused(Exception):
    """The server answered one request with an error."""

    def __init__(self, status, reason, body=""):
        super().__init__(f"{status} {reason}")
        self.status = status
        self.body = body  # may say more about the reason


def token_of(user):
    """The last part of an API token such as bob@pve!backup, or an empty text."""
    return user.rpartition("@")[2].partition("!")[2]


def fingerprint(tls):
    """The SHA-256 fingerprint of the server's certificate, as Proxmox shows it."""
    digest = hashlib.sha256(tls.getpeercert(True)).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


class Connection(http.client.HTTPSConnection):
    """Looks at the certificate every time it connects, before anything is sent.

    http.client connects again by itself when the server has closed the connection.
    """

    pin = None

    def connect(self):
        super().connect()
        # The node waits 30 seconds for a slow storage or another node, and then says so.
        self.sock.settimeout(self.timeout * 2)
        if self.pin:
            found = fingerprint(self.sock)
            if found != self.pin:
                self.close()
                raise Failure(f"the certificate of {self.host} has another fingerprint: {found}")


class Api:
    """The few parts of the Proxmox VE API that are needed. Everything but the login is a GET."""

    def __init__(self, host, port, insecure=False, pin=None, timeout=30):
        self.host, self.port, self.timeout = host, port, timeout
        self.pin = pin
        self.context = ssl.create_default_context()
        if insecure or pin:
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE
        self.headers = {}
        self.connection = None

    def _no_answer(self, error):
        reason = str(error) or type(error).__name__
        return NoAnswer(f"no answer from {self.host} port {self.port}: {reason}")

    def _fingerprint(self):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((self.host, self.port), self.timeout) as raw:
                with context.wrap_socket(raw, server_hostname=self.host) as tls:
                    return fingerprint(tls)
        except OSError as error:
            raise self._no_answer(error) from None

    def _request(self, method, path, params=None):
        query = urllib.parse.urlencode(params or {})
        url, body, headers = "/api2/json" + path, None, dict(self.headers)
        if method == "GET":
            url += "?" + query if query else ""
        else:
            body = query
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        for attempt in (1, 2):
            fresh = self.connection is None
            try:
                if fresh:
                    self.connection = Connection(
                        self.host, self.port, timeout=self.timeout, context=self.context
                    )
                    self.connection.pin = self.pin
                self.connection.request(method, url, body, headers)
                answer = self.connection.getresponse()
                text = answer.read()
                break
            except ssl.SSLCertVerificationError as error:
                found = self._fingerprint()
                raise Failure(
                    f"the certificate of {self.host} is not trusted ({error.verify_message}).\n"
                    "Proxmox makes its own certificate, so this is common. The node shows the\n"
                    "right fingerprint under System, Certificates. If it is this one, add\n"
                    f"--fingerprint {found}\n"
                    "With -k, any certificate is accepted, also that of somebody in between."
                ) from None
            except (http.client.HTTPException, OSError) as error:
                self.connection.close()
                self.connection = None
                # The server closes idle connections, so an old one gets a second try.
                # Before Python 3.10, a timeout of the socket is not a TimeoutError.
                if fresh or attempt == 2 or isinstance(error, (TimeoutError, socket.timeout)):
                    raise self._no_answer(error) from None
        if answer.status != 200:
            raise Refused(answer.status, answer.reason, text.decode("utf-8", "replace"))
        try:
            data = json.loads(text)["data"]
        except (ValueError, KeyError, TypeError, RecursionError):
            data = None
        if data is None:
            raise Failure(f"{self.host} port {self.port} did not answer like Proxmox VE")
        return data

    def get(self, where, **params):
        return self._request("GET", where, params)

    def accepts_login(self):
        try:
            self.get("/version")
        except Refused as error:
            return error.status != 401
        return True

    def login(self, user, secret, ask_code):
        """Log in and return the name of the account as the server writes it."""
        if token_of(user):
            secret = secret.strip()
            if not re.fullmatch("[!-~]+", secret):
                raise Failure("the secret has a letter that no secret of a token has")
            for code in ("utf-8", "latin-1"):
                name = urllib.parse.quote(user, safe="@!", encoding=code, errors="replace")
                self.headers["Authorization"] = f"PVEAPIToken={name}={secret}"
                # The server compares bytes, and a name with an umlaut can be saved in either code.
                if user.isascii() or self.accepts_login():
                    break
            return user
        try:
            data = self._request("POST", "/access/ticket", {"username": user, "password": secret})
            if data.get("NeedTFA"):
                kinds = urllib.parse.unquote(data["ticket"])
                if "!tfa!" in kinds and '"totp"' not in kinds:
                    raise Failure(
                        f"the second factor of {user} is not supported. "
                        "Only codes from an authenticator app are"
                    )
                data = self._request(
                    "POST",
                    "/access/ticket",
                    {
                        "username": user,
                        "tfa-challenge": data["ticket"],
                        "password": "totp:" + ask_code(),
                    },
                )
        except Refused as error:
            if error.status == 401:
                raise Failure(f"{self.host} refused the login of {user}") from None
            raise
        self.headers["Cookie"] = "PVEAuthCookie=" + urllib.parse.quote(data["ticket"], safe="")
        return data.get("username") or user


class Rights:
    """What the account may do on a path, as the server itself works it out."""

    def __init__(self, api):
        self.api = api
        own = api.get("/access/permissions")  # the value of a right says if it is propagated
        self.stays = {}  # what it has on a path, but not below
        for path, privs in own.items():
            names = ["Permissions.Modify"] + ["Sys.Modify"] * (path == "/access")
            self.stays[path] = {name for name in names if str(privs.get(name, 1)) == "0"}
        self.known = {path: set(privs) for path, privs in own.items()}
        self.entries = dict(self.known)  # known gets more with every question
        self.inherited = {}

    def ask(self, path):
        if path not in self.known:
            answer = self.api.get("/access/permissions", path=path)
            self.known[path] = set(answer.get(path) or {})
            # Whoever may change the entries above can make one that is propagated down to here.
            # With Sys.Modify on /access, it can give itself this right first.
            above = path.rpartition("/")[0]
            while above and above not in self.entries:
                above = above.rpartition("/")[0]
            self.known[path] |= self.stays.get(above, set())
        return self.known[path]

    def on(self, kind, name):
        """The rights on something that the server has listed, such as ("/vms", 100).

        The first answer of the server has every path with an entry of its own, unless the
        account has no rights there, and then it is not listed either. All others under the
        same parent have the same rights, so one question covers them.
        """
        path = f"{kind}/{name}"
        if path in self.entries:
            return self.entries[path]
        return self.below(kind)

    def below(self, kind):
        """The rights on everything under this path that has no entry of its own.

        It asks for a name that nobody uses. This is another one every time, because any fixed
        name could have an entry, and the server does not say so if that takes all rights away.
        """
        if kind not in self.inherited:
            unused = f"unused-{random.randrange(10**12)}"
            if kind == "/vms":
                unused = random.randrange(9 * 10**8, 10**9)
            elif kind.startswith("/sdn/"):
                unused = random.randrange(4095, 10**4)  # too high for a VLAN
            self.inherited[kind] = self.ask(f"{kind}/{unused}")
        return self.inherited[kind]

    def of_guest(self, number, listed):
        return self.on("/vms", number) if listed else self.ask(f"/vms/{number}")


def way(how, *needs, only=None, **more):
    step = {"how": how, "needs": list(dict.fromkeys(needs)), **more}
    if only:
        step["only"] = only
    return step


def also(*conditions):
    return " and ".join(condition for condition in conditions if condition)


def trouble(step):
    """How much is missing: 3 if it only reads, 2 if somebody else has to do something first,
    1 if the account has to know a name that the server does not list."""
    only = step.get("only", "")
    if step.get("reads"):
        return 3
    if LATER in only or "once somebody" in only:
        return 2
    return int(KNOWS_BACKUP in only or KNOWS_POOL in only)


def best(ways):
    """The way with the easiest conditions, in a list of its own."""
    return sorted(ways, key=lambda step: (trouble(step), "only" in step))[:1]


def held(rights, privilege, path=None):
    """By which privilege it has this one: itself, or the one that lets it hand out all."""
    for name in (privilege, "Permissions.Modify"):
        if name in rights:
            return f"{name} on {path}" if path else name
    return None


def quote(text):
    return urllib.parse.quote(str(text), safe="")


# ----------------------------------------------------------------- full control


def full_control(api, user, rights, version):
    """Ways to get every right on every object.

    Also returns what may lead there: groups that it can put a user into and users that it
    can log in as, without seeing what they are allowed to do ("*" if it does not even see
    their names), and users that it can make a token for if the packages are old.
    """
    maybe = {"groups": [], "users": [], "tokens": []}
    if user == "root@pam":
        return [way("this is root@pam, the built-in administrator")], maybe
    if "Permissions.Modify" in rights.ask("/"):
        return [way("give itself every right", "Permissions.Modify on /")], maybe

    token = token_of(user)
    me = user[: -len(token) - 1] if token else user
    sees = "Sys.Audit" in rights.ask("/access")
    acl = api.get("/access/acl") if sees else []
    entries_on = collections.defaultdict(list)
    for entry in acl:
        entries_on[entry["path"]].append(entry)
    # Whoever may change roles can put every right into all but the built-in ones.
    editor = held(rights.ask("/access"), "Sys.Modify", "/access")
    roles = {role["roleid"]: role for role in api.get("/access/roles")} if editor or sees else {}

    def privs_of(name):
        return set((roles.get(name, {}).get("privs") or "").split(",")) - {""}

    def is_special(name):
        return name not in roles or is_on(roles[name].get("special"))

    def roles_on(path, kind, account, names=()):
        """The roles of an account in these groups, worked out the way that Proxmox does it."""
        found, parts = set(), path.split("/")[1:]
        for place in ["/"] + ["/" + "/".join(parts[:end]) for end in range(1, len(parts) + 1)]:
            here = [
                entry
                for entry in entries_on[place]
                if place == path or is_on(entry.get("propagate"))
            ]
            # An entry of its own beats those of its groups, and a deeper one those above it.
            for who, owners in ((kind, {account}), ("group", names)):
                new = {
                    entry["roleid"]
                    for entry in here
                    if entry["type"] == who and entry["ugid"] in owners
                }
                if new:
                    found = new
                    break
        return set() if "NoAccess" in found else found

    def privs_on(*where):
        return set().union(*map(privs_of, roles_on(*where)))

    limited = False  # a limited token does not get the new rights of its user
    if token:
        try:
            info = api.get(f"/access/users/{quote(me)}/token/{quote(token)}")
            limited = is_on(info.get("privsep", 1))
        except Refused:
            # It may not even look at itself. A limited one has no right that is not in its own
            # entries. Another one may have entries as well, but they do not count.
            limited = not sees or all(
                rights.ask(path) <= privs_on(path, "token", user) for path in ("/", "/access")
            )

    def can_grow(mine, limited=False):
        """True if some of these rights come from a role that is not a built-in one."""
        if limited:  # it has what two roles have in common, and only this is in no built-in one
            return "Sys.Modify" in mine
        special = [privs_of(name) for name in roles if is_special(name)]
        return bool(mine.difference(*(privs for privs in special if privs <= mine)))

    itself = way("put every right into its own role on /, which is not built in", editor)
    if editor and can_grow(rights.ask("/"), limited):
        return [itself], maybe

    def gain(account, names, path="/"):
        """The roles that such an account has to change to get every right on a path, or None."""
        # The account root@pam has every right without any entry.
        sides = [("user", account, names)] if account != "root@pam" else []
        if limited and account == me:  # it can do what both the token and its user can do
            sides.append(("token", user, ()))
        both = [privs_on("/access", *side) for side in sides]
        both = set.intersection(*both) if both else set()
        changes, fill = editor or held(both, "Sys.Modify"), []
        for side in sides:
            found = roles_on(path, *side)
            if any("Permissions.Modify" in privs_of(role) for role in found):
                continue
            own = sorted(role for role in found if not is_special(role))
            if not own or not changes:
                return None
            fill.append(own[0])
        return sorted(set(fill))

    def can(path, privilege):
        """The privilege that lets it use this one on a path."""
        there = rights.ask(path)
        grows = can_grow(there, limited) or gain(me, mine, path)
        return held(there, privilege, path) or (editor if grows else None)

    top = "/access/groups"
    groups = {
        group["groupid"]: (group.get("users") or "").split(",") for group in api.get(top)
    }
    # The list leaves out groups that it may not look at. Their members are not known.
    hidden = {entry["ugid"] for entry in acl if entry["type"] == "group"}
    hidden |= {path[len(top) + 1 :] for path in rights.entries if path.startswith(top + "/")}
    hidden -= set(groups)
    groups.update((name, []) for name in hidden)
    accounts = {account["userid"]: account for account in api.get("/access/users", full=1)}
    if me in accounts:  # an account sees its own groups, but a token does not
        for name in filter(None, (accounts[me].get("groups") or "").split(",")):
            groups.setdefault(name, []).append(me)
    mine = {name for name in groups if me in groups[name]}
    if gain(me, mine):  # this one may have the same privileges as a role that is built in
        return [itself], maybe
    everyone = can(top, "User.Modify")
    editable = {}
    for name in sorted(groups):
        right = everyone or can(f"{top}/{name}", "User.Modify")
        if right:
            editable[name] = right
    if not everyone and not editable:
        return [], maybe

    def rights_of(account, path):
        return set(api.get("/access/permissions", userid=account, path=path).get(path) or {})

    def over(account):
        """The privilege that lets it change this user."""
        return everyone or next(
            (right for name, right in editable.items() if account in groups[name]), None
        )

    def switched_off(name):
        """What to do first if the account is disabled or expired."""
        account = accounts.get(name, {})
        expired = 0 < int(account.get("expire") or 0) < time.time()
        if expired or not int(account.get("enable", 1)):
            return "the account is switched off, but it can switch it on"
        return None

    if over("root@pam"):
        if version < (9,):
            only = switched_off("root@pam")
            return [way("make an API token for root@pam", over("root@pam"), only=only)], maybe
        if version < FOREIGN_TOKENS_REFUSED:
            maybe["tokens"].append("root@pam")

    realms = {}  # the realms with passwords of their own in which it may change users
    for realm in api.get("/access/domains"):
        path = f"/access/realm/{realm['realm']}"
        right = can(path, "Realm.AllocateUser")
        if realm.get("type") == "pve" and right:
            realms[realm["realm"]] = right

    ways = []
    # A token may belong to a member of a group whose members it does not see.
    may_join = token and hidden & set(editable)
    for name, right in editable.items():
        if not sees:
            # If it is in the group already, only a new user can get more from that. An entry of
            # its own on / can beat the group, and it then has some right there.
            if name in mine:
                more = realms and (limited or rights.ask("/"))
            else:
                more = realms or over(me) or may_join
            if more:
                maybe["groups"].append(name)
            continue
        tries = []
        if over(me):
            tries.append((f"add {me} to", me, mine | {name}, over(me)))
            tries.append((f"move {me} from its groups to", me, {name}, over(me)))
        if realms:
            tries.append(("create a new user in", "", {name}, next(iter(realms.values()))))
        for how, account, names, other in tries:
            fill = gain(account, names)
            if fill is None:
                continue
            how += f' the group "{name}"'
            put = f"put every right into the role {' and the role '.join(fill)}"
            if not fill:
                how += ", which can do everything"
            else:  # it may lose this right with its old groups, so it uses that first
                how = f"{put} and {how}" if editor else f"{how} and {put}"
            ways.append(way(how, right, other, *([editor] if fill and editor else [])))
            break
        else:
            if may_join and gain(me, {name}) is not None:
                maybe["groups"].append(name)
    listing = {"User.Modify", "Sys.Audit"}
    if everyone and not sees:
        if not (listing | {"Group.Allocate"}) & rights.below(top):
            maybe["groups"].append("*")

    for name in accounts:
        realm, right = name.rpartition("@")[2], over(name)
        if not right or name == "root@pam" or (name == me and not limited):
            continue
        if version < (9,):
            step = way(f"make an API token for {name}", right, only=switched_off(name))
        elif not token and realm in realms:
            step = way(
                f"set a new password for {name}", right, realms[realm], only=switched_off(name)
            )
        elif version < FOREIGN_TOKENS_REFUSED:
            step = None
        else:
            continue
        there = rights_of(name, "/") if sees else set()
        grows = "Permissions.Modify" not in there
        if sees and grows:
            changes = editor or held(rights_of(name, "/access"), "Sys.Modify")
            if not (can_grow(there) and changes):
                if not gain(name, {group for group in groups if name in groups[group]}):
                    continue
        if step is None:
            maybe["tokens"].append(name)
        elif not sees:
            maybe["users"].append(name)
        elif grows:
            step["how"] += " and put every right into the role of this user on /"
            step["needs"] = list(dict.fromkeys([*step["needs"], *([editor] if editor else [])]))
            ways.append(step)
        else:
            step["how"] += ", who can do everything"
            ways.append(step)
    # Users that it may change, but does not see: all, or those who are in a hidden group
    if not listing & rights.ask(top) if everyone else hidden & set(editable):
        if version < (9,) or (realms and not token):
            maybe["users"].append("*")
        elif version < FOREIGN_TOKENS_REFUSED:
            maybe["tokens"].append("*")
    return ways, maybe


# ------------------------------------------------------------ nodes and storages


class Nodes:
    """Asks the nodes of the cluster, but none that does not answer a second time."""

    def __init__(self, api):
        self.api = api
        self.names, self.silent = [], {}
        for node in sorted(api.get("/nodes"), key=lambda node: node["node"]):
            self.names.append(node["node"])
            if node.get("status") == "offline":
                self.silent[node["node"]] = NoAnswer(f"node {node['node']} is offline")

    def get(self, node, path, **params):
        if node in self.silent:
            raise self.silent[node]
        try:
            return self.api.get(f"/nodes/{quote(node)}{path}", **params)
        except (Refused, NoAnswer) as error:
            # A storage may be slow on a node that is fine. 595 means that the node which was
            # asked could not connect to this one.
            slow = path.startswith(("/storage", "/vzdump")) and getattr(error, "status", 0) != 595
            if too_late(error) and not slow:
                self.silent[node] = error
            raise


def too_late(error):
    """True if nothing came back, or a node had to give up waiting for another one."""
    return isinstance(error, NoAnswer) or error.status >= 595


def read_storages(nodes, rights, notes):
    """All storages the account can see, with the backups and CDs it may read."""
    storages, unread = {}, {}
    for node in nodes.names:
        try:
            entries = nodes.get(node, "/storage")
        except (Refused, NoAnswer) as error:
            notes.append(f"the storages of node {node} are missing here: {error}")
            continue
        for entry in entries:
            name = entry["storage"]
            storage = storages.setdefault(
                name,
                {
                    "type": entry.get("type"),
                    "content": set((entry.get("content") or "").split(",")),
                    "rights": rights.on("/storage", name),
                    "nodes": set(),
                    "shared": bool(int(entry.get("shared") or 0)),
                    "backups": [],
                    "cds": set(),
                    "read": set(),
                },
            )
            if not int(entry.get("enabled", 1)):
                continue
            if not int(entry.get("active", 1)):
                notes.append(f"storage {name} does not work on {node}, so it was not read there")
                continue
            storage["nodes"].add(node)
            shared = storage["shared"]
            for content in ("backup", "iso"):
                if content not in storage["content"] or (shared and content in storage["read"]):
                    continue
                try:
                    items = nodes.get(node, f"/storage/{quote(name)}/content", content=content)
                except (Refused, NoAnswer) as error:
                    again = (name, None if shared else node, content)
                    if again in unread and too_late(error):
                        storage["read"].add(content)  # two nodes had to wait, that is enough
                    unread[again] = f"on {node}: {error}"
                    continue
                storage["read"].add(content)
                unread.pop((name, None, content), None)
                if content == "backup":
                    for item in items:
                        # The server lists a number for a renamed file, but goes by the name.
                        if RENAMED.search(str(item.get("volid"))) and storage["type"] != "pbs":
                            item = {**item, "vmid": None}
                        storage["backups"].append({**item, "node": node})
                # The CD with Windows drivers does not start.
                elif any("virtio-win" not in str(item.get("volid")) for item in items):
                    storage["cds"].add(None if shared else node)
    for (name, _, content), error in unread.items():
        what = "backups" if content == "backup" else "CD images"
        notes.append(f"the {what} in storage {name} are missing here. It was not read {error}")
    return storages


def hidden_storages(rights, storages, notes):
    """Say which storages it has power over although the server does not list them."""
    paths = {path for path in rights.entries if re.fullmatch("/storage/.+", path)}
    paths = {path for path in paths if path[len("/storage/") :] not in storages}
    paths = {path: rights.entries[path] for path in paths}
    paths["/storage"] = rights.below("/storage")
    for path, mine in sorted(paths.items()):
        right = held(mine, "Datastore.Allocate", path)
        if right and not mine & {"Datastore.Audit", "Datastore.AllocateSpace"}:
            notes.append(
                f"the account has {right}, but may not list what is there. Backups that it can "
                "delete, guests that it can open from them, and CD images are missing here"
            )


def storages_for(storages, node, *content):
    """The storages of the node where it may put something of this kind, and the right to."""
    for name, storage in sorted(storages.items()):
        if node in storage["nodes"] and storage["content"] & set(content):
            right = held(storage["rights"], "Datastore.AllocateSpace", f"/storage/{name}")
            if right:
                yield storage, right


def storage_for(storages, node, *content):
    return next((right for _, right in storages_for(storages, node, *content)), None)


def cd_for(storages, node):
    """What it takes to use a CD image on the node, and if it can bring its own.

    None if there is no CD image. Without a node, it looks at all of them.
    """
    found = None
    for name, storage in sorted(storages.items()):
        mine, path = storage["rights"], f"/storage/{name}"
        if "iso" not in storage["content"] or not (node is None or node in storage["nodes"]):
            continue
        read = ("Datastore.Audit", "Datastore.AllocateSpace", "Datastore.Allocate")
        use = next((held(mine, right, path) for right in read if right in mine), None)
        own = held(mine, "Datastore.AllocateTemplate", path)
        if own and (use or own.startswith("Permissions.Modify")):
            return [own, use or own], True
        if use and (storage["cds"] & {None, node} or (node is None and storage["cds"])):
            found = found or ([use], False)
    return found


# ----------------------------------------------------------------------- guests


def is_on(setting):
    """Read a Proxmox setting such as "1", "enabled=1,type=virtio" or "0"."""
    for part in str(setting or "0").split(","):
        name, _, value = part.rpartition("=")
        if name in ("", "enabled"):
            return value.lower() in ("1", "on", "yes", "true")
    return False


def is_cd(value):
    """Is this drive a CD drive? The one for cloud-init does not count."""
    return "media=cdrom" in str(value) and "cloudinit" not in str(value)


def starts_from_cd(config):
    """True if a virtual machine tries its CD drive before its disks."""
    boot = str(config.get("boot", ""))
    first = re.search(r"order=([a-z]+\d+)", boot)
    if first:
        return is_cd(config.get(first[1]))
    return bool(re.match("(legacy=)?d", boot))


def restart(rights, backup):
    """What it takes to restart a guest and what to call it. A backup can do that as well."""
    if "VM.PowerMgmt" in rights:
        return ["VM.PowerMgmt"], "restart it"
    return (["VM.Backup", backup], "restart it with a backup") if backup else ([], None)


def vm_ways(rights, config, cd, version, backup=None):
    """Ways into a virtual machine. config is None if the account may not read it.

    backup is the right that lets the account make a backup that restarts the guest.
    """
    ways, switch, only = [], [], "if the agent runs in the guest and allows it"
    power, again = restart(rights, backup)
    later = None if power else LATER
    if config is not None and not is_on(config.get("agent")):
        switch = ["VM.Config.Options", *power]
        only = also("if the agent is installed in the guest and allows it", later)
    if not switch or "VM.Config.Options" in rights:
        first = f"switch on the guest agent{f', {again}' if again else ''} and " if switch else ""
        # Proxmox VE 8 has one privilege, VM.Monitor, for all of this.
        full = {"VM.Monitor", AGENT + "Unrestricted"} & rights
        if full:
            how = first + "run commands or set a password as root or SYSTEM with the guest agent"
            ways.append(way(how, *full, *switch, only=only))
        else:
            if AGENT + "FileWrite" in rights:
                how = first + "write any file as root or SYSTEM with the guest agent"
                ways.append(way(how, AGENT + "FileWrite", *switch, only=only))
            if AGENT + "FileRead" in rights:
                how = first + "read any file with the guest agent"
                ways.append(way(how, AGENT + "FileRead", *switch, only=only, reads=True))
    system = str((config or {}).get("ostype", "other"))
    drives = [str(value) for value in (config or {}).values()]
    has_drive = any("cloudinit" in drive and "media=cdrom" in drive for drive in drives)
    how = "set a new password or SSH key with cloud-init" + (f" and {again}" if again else "")
    adds_drive = None
    if {"VM.Config.Cloudinit", "VM.Config.CDROM"} <= rights and re.match("l|other", system):
        needs = ["VM.Config.Cloudinit", "VM.Config.CDROM", *power]
        only = also("if cloud-init is installed in it", later)
        adds_drive = way(f"add a cloud-init drive, {how}", *needs, only=only)
    if has_drive or (config is None and not adds_drive):
        drive = None if has_drive else "if it has a cloud-init drive"
        if "VM.Config.Cloudinit" in rights:
            ways.append(way(how, "VM.Config.Cloudinit", *power, only=also(drive, later)))
        elif "VM.Config.Network" in rights and version < CLOUD_INIT_HAS_ITS_OWN_RIGHT:
            only = "with qemu-server older than 9.2.11" if version >= (9,) else None
            ways.append(way(how, "VM.Config.Network", *power, only=also(drive, only, later)))
    if cd and "VM.Config.CDROM" in rights:
        (images, own), needs = cd, ["VM.Config.CDROM", *power]
        only = "if its disk is not encrypted"
        order = [] if starts_from_cd(config or {}) else ["VM.Config.Disk"]
        if {"VM.PowerMgmt", "VM.Console"} <= rights:  # it can choose the CD in the boot menu
            if not own:
                only += " and one of the CD images starts a system"
            how = "start it from another CD and open its disk"
            ways.append(way(how, *needs, "VM.Console", *images, only=only))
        elif own and rights.issuperset(order):
            how = "upload a CD image that opens the disk by itself and start it from that"
            if backup and "VM.PowerMgmt" not in rights:
                how += " with a backup, which restarts it"
            ways.append(way(how, *needs, *order, *images, only=also(only, later)))
    if "VM.Console" in rights and re.match("l|other", system):
        only = "if neither its boot menu nor its disk has a password"
        if system == "other":
            only = "if it runs Linux, and neither its boot menu nor its disk has a password"
        shell = "start a root shell from its boot menu"
        if "VM.PowerMgmt" in rights:
            found = way(f"restart it and {shell}", "VM.Console", *power, only=only)
        else:
            only = also("if Ctrl+Alt+Del restarts it", only)
            found = way(f"press Ctrl+Alt+Del on its console and {shell}", "VM.Console", only=only)
        ways.append(found)
    if adds_drive and not has_drive:
        ways.append(adds_drive)
    return ways


def container_ways(rights, config, version, backup=None):
    """Ways to become root in a container."""
    if "VM.Console" in rights and (config or {}).get("cmode") == "shell":
        return [way("open its console, which is a root shell", "VM.Console")]
    if "VM.Config.Options" not in rights:
        return []
    needs, only = ["VM.Config.Options"], None
    if "VM.Console" in rights:
        how, needs = "switch its console to a root shell", ["VM.Console", *needs]
    elif version >= (9,):
        how = "give it another start command, which runs as root,"
        if version < START_COMMAND:
            only = "with pve-container 6.0.15 or later"
    else:
        return []
    power, again = restart(rights, backup)
    if power:
        return [way(f"{how} and {again}", *needs, *power, only=only)]
    return [way(how.rstrip(","), *needs, only=also(only, LATER))]


def networks(config):
    """The name of every bridge or network that the guest uses, with its VLANs."""
    for name, value in sorted(config.items()):
        if re.fullmatch(r"net\d+", name):
            parts = dict(part.partition("=")[::2] for part in str(value).split(","))
            yield parts.get("bridge"), parts.get("tag"), parts.get("trunks")


def vlans(text):
    """All VLANs in a list such as "5;20-30"."""
    for part in text.split(";"):
        first, _, last = part.partition("-")
        yield from range(int(first), max(int(first), int(last or 0)) + 1)


def has_folder(config):
    """True if a container uses a folder of the node, which only root may restore."""
    return any(
        re.match(r"mp\d", name) and re.match(r"(volume=)?/", str(value))
        for name, value in config.items()
    )


def left_out(config):
    """The disks and folders of a guest that are not in its backups."""
    for name, value in sorted(config.items()):
        parts = dict(part.rpartition("=")[::2] for part in str(value).split(","))
        if re.fullmatch(r"mp\d+", name) and not is_on(parts.get("backup")):
            yield name
        if re.fullmatch(r"(scsi|sata|ide|virtio)\d+", name) and parts.get("media") != "cdrom":
            if not is_on(parts.get("backup", "1")):
                yield name


def takes_password(config):
    """True if a restore can set the root password, and the console then asks for it."""
    init = str(config.get("entrypoint", "/sbin/init")).split()[:1]
    return config.get("ostype") != "unmanaged" and init == ["/sbin/init"]


def on_network(config):
    """True if a guest is on a network, so that somebody may reach it with SSH."""
    return any(name for name, *_ in networks(config))


def backup_kind(item):
    """Is this the backup of a container ("lxc") or of a virtual machine ("qemu")?"""
    if item.get("subtype") in ("lxc", "qemu"):
        return item["subtype"]
    return "lxc" if re.search(r"vzdump-lxc-|backup/ct/", str(item.get("volid"))) else "qemu"


def settings_of(text):
    """The settings of a guest, from the text that its backup has."""
    config = {}
    for line in str(text).splitlines():
        if line.startswith("["):  # a snapshot
            break
        found = re.match(r"([a-z]\w*):\s*(.*)", line)
        if found:
            config[found[1]] = found[2]
    return config


class Guests:
    """Finds the ways into every guest that the account can see."""

    def __init__(self, api, nodes, rights, storages, version, notes):
        self.api, self.nodes, self.rights, self.storages = api, nodes, rights, storages
        self.version, self.notes = version, notes
        self.targets = {}
        self.slow = set()  # storages that did not answer when it asked for a backup
        self.read = {}  # the settings in the backups that it looked at
        self.here = {}  # the bridges and networks of every node that listed them
        self.zones = self.find_zones()
        try:
            self.replicated = {str(job["guest"]) for job in api.get("/cluster/replication")}
        except Refused:
            self.replicated = set()
        # A new guest gets the rights of /vms, and those of the pool that it is made in.
        others = rights.below("/vms")
        self.places = [("a new guest", others, ["VM.Allocate"], None)]
        pools = {path for path in rights.entries if path.startswith("/pool/")}
        try:
            listed = {f"/pool/{pool['poolid']}" for pool in api.get("/pools")}
            # The list has every pool that it may see, so an entry for another one is a mistake.
            pools = listed | {path for path in pools if "Pool.Audit" not in rights.entries[path]}
        except Refused:
            pass
        self.pools = {path[len("/pool/") :]: rights.ask(path) for path in sorted(pools)}
        for name, mine in self.pools.items():
            place = f"a new guest in the pool {name}"
            self.places.append((place, mine | others, ["VM.Allocate"], None))
        # What it may do in a pool that it makes, or that the server does not list for it
        unseen = rights.below("/pool")
        self.sees_pools = all("Pool.Audit" in mine for mine in [unseen, *self.pools.values()])
        self.new_pool = unseen if held(unseen, "Pool.Allocate") else None
        self.other_pool = None if "Pool.Audit" in unseen else unseen
        if self.new_pool:
            needs = ["Pool.Allocate", "VM.Allocate"]
            self.places.append(("a new guest in a new pool", unseen | others, needs, None))
        elif self.other_pool is not None:
            place = ("a new guest in a pool", unseen | others, ["VM.Allocate"], KNOWS_POOL)
            self.places.append(place)

    def find_zones(self):
        """The zone of every bridge and network that the account can use."""
        try:
            zones = {net["vnet"]: net["zone"] for net in self.api.get("/cluster/sdn/vnets")}
        except Refused:
            zones = {}
        known = sorted(path.split("/") for path in self.rights.entries if "/sdn/zones/" in path)
        for parts in known:
            if len(parts) > 4:
                zones.setdefault(parts[4], parts[3])
        for node in self.nodes.names:
            try:
                nets = self.nodes.get(node, "/network", type="any_bridge")
            except (Refused, NoAnswer) as error:
                if node not in self.nodes.silent:
                    self.notes.append(f"the networks of node {node} are missing here: {error}")
                continue
            self.here[node] = {net["iface"] for net in nets}
            for net in nets:
                name = net["iface"]
                if name in zones:
                    continue
                if net.get("type") != "vnet":
                    zones[name] = "localnetwork"
                    continue
                # It may use this network, but not look up its zone.
                others = [parts[3] for parts in known if len(parts) == 4]
                for zone in [zone for zone in others if zone != "localnetwork"] + ["not-listed"]:
                    if held(self.rights.ask(f"/sdn/zones/{zone}/{name}"), "SDN.Use"):
                        zones[name] = zone
                        break
        return zones

    def connected(self, config, kind):
        """The rights to use every network of the guest, or None if one is missing."""
        if config is None:
            return None
        needs = []
        for name, tag, trunks in networks(config):
            if not name:  # older versions allow this only for root
                if self.version < CARD_WITHOUT_BRIDGE[kind]:
                    return None
                continue
            path = f"/sdn/zones/{self.zones.get(name, 'localnetwork')}/{name}"
            if trunks:
                # Without a tag, version 9 takes VLAN 1.
                untagged = tag or ("1" if self.version >= (9,) else "")
                trunks = ";".join(filter(None, (untagged, trunks)))
                each = [self.rights.on(path, vlan) for vlan in vlans(trunks)]
                right = held(set.intersection(*each), "SDN.Use", f"{path}/{trunks}")
            else:
                path = f"{path}/{tag}" if tag else path
                right = held(self.rights.ask(path), "SDN.Use", path)
            if not right:
                return None
            needs.append(right)
        return needs

    def unlisted(self, config, node=None):
        """The condition if a network is in no list of the server.

        It is a network of a zone that the account may not use, or a bridge that Proxmox did
        not make itself, for example from /etc/network/interfaces.d. If a node is given, the
        guest does not run there yet, and this node may not have the networks of the others.
        """
        used = {name for name, *_ in networks(config or {}) if name}
        names = used - set(self.zones)
        if not names:
            others = set().union(*self.here.values())
            names = used & others - self.here.get(node, others)
            return f"if node {node} has {' and '.join(sorted(names))} too" if names else None
        what = "is a bridge" if len(names) == 1 else "are bridges"
        return f"if {' and '.join(sorted(names))} {what} of the node and not a network of a zone"

    def other_network(self, kind):
        """What it takes to put a copy on another network than the original."""
        if self.version >= CARD_WITHOUT_BRIDGE[kind]:
            return []  # it may have none at all
        paths = {path for path in self.rights.entries if re.match(r"/sdn/zones/[^/]+/.", path)}
        paths |= {f"/sdn/zones/{zone}/{name}" for name, zone in self.zones.items()}
        rights = (held(self.rights.ask(path), "SDN.Use", path) for path in sorted(paths))
        return next(([right] for right in rights if right), None)

    def reach(self, config, rights, restored, kind, node=None):
        """How a copy with these rights gets its network, or None.

        The rights on networks, the privileges on the copy, and a condition.
        """
        if config is None:
            return [], [], None  # UNREAD says that something may be missing
        needs, unsure = self.connected(config, kind), self.unlisted(config, node)
        if needs is None or (unsure and restored):  # better another network, or none
            other = self.other_network(kind)
            if other is not None and "VM.Config.Network" in rights:
                return other, ["VM.Config.Network"], None
        return None if needs is None else (needs, [], unsure)

    def devices(self, config):
        """What it takes to copy the devices of the node that a guest uses, or None.

        The rights on them, and the settings that replace the others in a restore.
        """
        needs, settings = [], []
        for name, value in sorted(config.items()):
            kind = re.fullmatch(r"(usb|hostpci|virtiofs|rng)\d+", name)
            if not kind:
                continue
            parts = dict(part.rpartition("=")[::2] for part in str(value).split(","))
            first = parts.get("")  # the one value that may stand without its name
            path = other = None
            if kind[1] == "usb":
                other = "spice"
                if parts.get("host", first or "").lower() == other:
                    continue
            if kind[1] == "rng":
                other = "/dev/urandom"
                if parts.get("source", first) != "/dev/hwrng":
                    continue
                path = "/mapping/hwrng"
            elif kind[1] == "virtiofs":
                path = f"/mapping/dir/{parts.get('dirid', first)}"
            elif "mapping" in parts:
                path = f"/mapping/{'usb' if kind[1] == 'usb' else 'pci'}/{parts['mapping']}"
            right = path and held(self.rights.ask(path), "Mapping.Use", path)
            if right:
                needs.append(right)
            elif other:
                settings.append(f"{name}={other}")
            else:
                return None
        return needs, settings

    def sources(self, guest, config, mine):
        """Where it can get a copy from."""
        node, template, status = guest.get("node"), guest.get("template"), guest.get("status")
        if status != "deleted" and "VM.Backup" in mine:
            for storage, right in storages_for(self.storages, node, "backup"):
                nodes = storage["nodes"] if storage["shared"] else {node}
                yield Source("back it up, restore it", ["VM.Backup", right], None, nodes, True)
        for name, storage in sorted(self.storages.items()):
            # It gets to see only the backups that it may also restore.
            nodes = {item["node"] for item in self.backups_of(guest, storage)}
            if nodes:
                right = held(storage["rights"], "Datastore.Allocate", f"/storage/{name}")
                space = held(storage["rights"], "Datastore.AllocateSpace", f"/storage/{name}")
                needs = [right] if right else ["VM.Backup", space]
                nodes = storage["nodes"] if storage["shared"] else nodes
                if right or (space and "VM.Backup" in mine):
                    yield Source(RESTORE, needs, None, nodes, True, name)
        if not guest["visible"]:
            return  # the settings are those of a backup, or none
        if "VM.Clone" in mine and self.connected(config, guest["type"]) is not None:
            if any(
                re.match(r"(mp|rootfs|scsi|sata|ide|virtio)\d*$", name)
                and re.match(r"(volume=|file=)?/", str(value))
                for name, value in config.items()
            ):
                return
            clone = ["VM.Clone"]
            model = re.match(r"(?:cputype=)?custom-([^,]+)", str(config.get("cpu")))
            if model and self.version >= (9,):
                path = f"/mapping/cpu/{model[1]}"
                clone.append(held(self.rights.ask(path), "Mapping.Use", path))
            state = config.get("vmstatestorage")
            if state:
                space = self.rights.ask(f"/storage/{state}")
                clone.append(held(space, "Datastore.AllocateSpace", f"/storage/{state}"))
            if any(re.match(r"(file=)?cdrom(,|$)", str(value)) for value in config.values()):
                clone.append(held(self.rights.ask("/"), "Sys.Console", "/"))  # the real drive
            if None in clone:
                return
            blocks = guest["type"] == "lxc" or "tpmstate0" in config
            # The node mounts the snapshot of a container, which also works on ZFS.
            copies = COPIES_SNAPSHOTS + ("" if guest["type"] == "lxc" else ", which ZFS cannot")
            if status != "running" or template or not blocks:
                yield Source("clone it", clone, None, {node}, False)
            elif "VM.PowerMgmt" in mine:
                yield Source("stop it, clone it", [*clone, "VM.PowerMgmt"], None, {node}, False)
            elif "VM.Snapshot" in mine:
                needs = [*clone, "VM.Snapshot"]
                yield Source("clone a snapshot of it", needs, copies, {node}, False)
            elif config.get("parent"):
                how = f"clone its snapshot {config['parent']}"
                yield Source(how, clone, copies, {node}, False)
            else:
                yield Source("clone it", clone, "once somebody stops it", {node}, False)

    def new_guests(self, node):
        """Where a copy can go: words, the place, the rights there, and what it takes."""
        return [(f"as {place}", place, *more, False) for place, *more in self.places]

    def copy_ways(self, guest, config, sources, places, replace=False, before=frozenset()):
        """Copy the guest to one of these places, where the account then opens the copy.

        With replace, this is not a new guest but one that is there already, maybe the guest
        "itself". On that one, the rights that it has before count for the restore as well.
        """
        home, kind, current, copies = guest.get("node"), guest["type"], config, []
        if guest.get("template") or any(left_out(config or {})):
            # To clone a template is easier, and a clone has all disks.
            sources = sorted(sources, key=lambda source: source.restored)
        for how, needs, only, nodes, restored, storage in sources:
            disks = ("rootdir", "ct-vol") if kind == "lxc" else ("images", "vm-vol")
            targets = {node: storage_for(self.storages, node, *disks) for node in nodes}
            if not any(
                target and ("Permissions.Modify" in rights or rights.issuperset(right))
                for node, target in targets.items()
                for _, _, rights, right, *_ in places(node)
            ):
                continue  # so it does not have to read the backup
            config, template = current, guest.get("template")
            saved = self.settings_in_backup(guest, storage) if storage else None
            if saved is not None:
                config, template = saved, is_on(saved.get("template"))
            elif storage and current is not None:
                only = also(only, SAME)
            found = self.devices(config or {})
            if found is None:
                continue
            devices, others = found
            missing = list(left_out(config or {}))
            if others and not restored:
                continue
            if restored and missing and not (replace == "itself" and kind == "lxc"):
                how += f" without {' and '.join(missing)}"
            extra, last, settings = ["VM.Config.HWType"] if others else [], "open that", others
            turned = template and restored and kind == "qemu"
            if turned:  # the backup of a template becomes a template again, which never runs
                settings = [*others, "template=0"]
                extra.append("VM.Allocate" if self.version >= (9,) else "VM.Config.Options")
            elif template and restored:
                if replace:
                    continue
                extra, last = ["VM.Clone"], "open a clone of that"
            if settings:
                how += f" with {' and '.join(settings)}"
            # The node where it is has its networks. The others may not have them.
            new = {node: None if guest["visible"] and node == home else node for node in nodes}

            def order(node):
                return bool(self.unlisted(config, new[node])), node != home, node

            for node in sorted(filter(targets.get, nodes), key=order):
                target = targets[node]
                for words, place, rights, right, known, stop in places(node):
                    first = [*right, *extra, *(["VM.PowerMgmt"] if stop else [])]
                    found = self.open_copy(
                        rights, first, config, node, kind, restored, new[node], before
                    )
                    if found:
                        inside, more, condition = found
                        if turned and self.version >= (9,) and not {
                            "VM.Config.Options",
                            "Permissions.Modify",
                        } & rights:
                            known = also(known, "with qemu-server 9.2.25 or later")
                        condition = also(known, condition, UNREAD if config is None else None)
                        inside = f"{', '.join(inside)} on {place}"
                        copies.append(
                            way(
                                f"{how} {words} and {last}",
                                *[*needs, target, *devices, *more, inside],
                                only=also(only, condition),
                            )
                        )
                        if "only" not in copies[-1]:
                            return copies[-1:]
        return best(copies)

    def open_copy(self, rights, first, config, node, kind, restored, new=None, before=frozenset()):
        """The privileges on the copy that make and open it, other rights, and a condition.

        new is the node again, if the guest was not there before.
        """
        every = "Permissions.Modify" in rights
        if every:
            rights = rights | GUEST_RIGHTS
        # On version 8, a restore may start the copy without this right, but not a clone of it.
        starts = restored and self.version < (9,) and not {"VM.PowerMgmt", "VM.Clone"} & set(first)
        restarts = "VM.PowerMgmt" in rights
        if starts:
            rights = rights | {"VM.PowerMgmt"}
        network = self.reach(config, rights | before, restored, kind, new)
        if network is None:
            return None
        more, change, unsure = network
        settings = [*first, *change]  # what it needs while it makes the copy
        if kind == "lxc":
            if has_folder(config or {}):
                settings.append("VM.Config.Disk")  # to leave out the folders of the node
            found = container_ways(rights, config, self.version)
            if not found and restored and self.version >= (9,) and takes_password(config or {}):
                if "VM.Console" in rights:
                    found = [way("log in", "VM.Console", only=self.new_password())]
                elif not change and (config is None or on_network(config)):
                    found = [way("log in", only=also(self.new_password(), OVER_SSH))]
        else:
            found = vm_ways(rights, config, cd_for(self.storages, node), self.version)
            found = [step for step in found if not step.get("reads")]
            if not restarts:  # a restore takes no new drive, only settings
                found = [step for step in found if DRIVES not in step["needs"]]
        if not found:
            return None
        step = min(found, key=lambda step: "only" in step)  # best without a condition
        opens = ["VM.PowerMgmt", *(need for need in step["needs"] if " on " not in need)]
        if starts and DRIVES not in step["needs"]:
            opens = [need for need in opens if need != "VM.PowerMgmt"]
        more = more + [need for need in step["needs"] if " on " in need]
        if not rights.issuperset(opens) or not (rights | before).issuperset(settings):
            return None
        inside = dict.fromkeys([*first, "VM.PowerMgmt", *settings, *opens])
        inside = [need for need in inside if need in rights & {*settings, *opens}]
        more += [need for need in settings if need not in rights]
        only = also(unsure, step.get("only"))
        return ["Permissions.Modify"] if every else inside, more, only

    def new_password(self):
        """The condition for a restore that sets a new root password in a container.

        Older versions ignore the password silently.
        """
        if self.version >= RESTORE_SETS_PASSWORD:
            return None
        return "with pve-container 6.1.16 or later"

    def overwrite_ways(self, guest, config, mine):
        """Restore a container over itself, which sets a new root password or SSH key."""
        right = next((name for name in ("VM.Backup", "VM.Allocate") if name in mine), None)
        if self.version < (9,) or config is None or not right or is_on(config.get("protection")):
            return []
        node, saved = guest.get("node"), config
        needs, only = [right, "VM.PowerMgmt"], self.new_password()
        disk = storage_for(self.storages, node, "rootdir", "ct-vol")
        if disk is None or not mine.issuperset(needs):
            return []
        backup = storage_for(self.storages, node, "backup") if right == "VM.Backup" else None
        how, more, lost = "back it up and restore it", [backup], list(left_out(config))
        if not backup:
            how = RESTORE
            lost.insert(0, "everything newer than the backup")
            seen = [s for s in self.sources(guest, config, mine) if s.storage and node in s.nodes]
            if seen:
                more = seen[0].needs
                saved = self.settings_in_backup(guest, seen[0].storage)
                if saved is None:
                    saved, only = config, also(SAME, only)
            else:  # nobody asks for a right on the backup of the same guest
                more, only = [], also(KNOWS_BACKUP, only)
        console = "VM.Console" in mine
        if console:
            needs.append("VM.Console")
        if has_folder(saved):
            needs.append("VM.Config.Disk")  # to leave out the folders of the node
        network = self.reach(saved, mine, False, "lxc")
        if network is None or not takes_password(saved) or not mine.issuperset(needs):
            return []
        nets, change, unsure = network
        if not console and (change or not on_network(saved)):
            return []  # nobody can log in over a network that it is not on
        if change:
            lost.append("its network")
        if "parent" in config:
            lost.append("its snapshots")
        how += f" over itself with a new {'root password' if console else 'SSH key for root'}"
        if lost:
            how += f", which deletes {' and '.join(lost)}"
        only = also(unsure, only, None if console else OVER_SSH)
        return [way(how, *needs, *change, *more, disk, *nets, only=only)]

    def pool_ways(self, guest, config, sources, mine):
        """Restore a backup over the same guest, which puts it into a pool of the account.

        The server asks for a right on the guest, but not on the pool. Version 8 also takes the
        right to make a guest in this pool. If the guest is in another pool, it is then in both,
        and the first one in the alphabet counts.
        """
        home, node, settings = guest.get("pool"), guest.get("node"), config or {}
        if guest.get("template") or guest.get("status") == "deleted":
            return []
        right = next((name for name in ("VM.Backup", "VM.Allocate") if name in mine), None)
        if is_on(settings.get("protection")) or (self.version >= (9,) and not right):
            return []
        before, inside = ([right], []) if right else ([], ["VM.Allocate"])
        known = None if home or self.sees_pools else "if it is in no other pool"
        if guest.get("status") != "stopped":
            if "VM.PowerMgmt" in mine:
                before.append("VM.PowerMgmt")
            else:
                known = also(known, "once somebody stops it")
        old = mine
        if home:  # it loses the rights of the pool where it is now
            mine = mine & self.rights.below("/vms")
        pools = [
            (f"the pool {name}", f"it in the pool {name}", mine | there, inside, None, False)
            for name, there in self.pools.items()
            if not home or name < home
        ]
        first = f" with a name before {home}" if home else ""
        # On version 9, the name of a new pool starts with a letter.
        if self.new_pool and (not home or home > "A" or self.version < (9,)):
            needs = [held(self.new_pool, "Pool.Allocate"), *inside]
            rights = mine | self.new_pool
            pools.append((f"a new pool{first}", "it in the new pool", rights, needs, None, False))
        if self.other_pool:
            rights = mine | self.other_pool
            pools.append((f"a pool{first}", "it in that pool", rights, inside, KNOWS_POOL, False))
        # Nobody asks for a right on the backup of the same guest.
        found = []
        for source in [*sources, Source(RESTORE, [], KNOWS_BACKUP, {node}, True)]:
            how, needs, only, nodes, *_ = source
            lost = [] if how != RESTORE else ["everything newer than the backup"]
            if guest["type"] == "lxc":
                lost += left_out(settings)
            if "parent" in settings:
                lost.append("its snapshots")
            end = f", which deletes {' and '.join(lost)}," if lost else ""
            places = [(f"over itself in {name}{end}", *more) for name, *more in pools]
            source = source._replace(
                needs=[*before, *needs], only=also(only, known), nodes=nodes & {node}
            )
            found += self.copy_ways(guest, config, [source], lambda node: places, "itself", old)
        return best(found)

    def migrate_ways(self, guest, config, mine):
        """Send the guest to another cluster, where the account may do everything."""
        kind, number = guest["type"], str(guest["vmid"])
        if "VM.Migrate" not in mine or config is None or "parent" in config:
            return []
        if guest.get("template") or guest.get("hastate") or number in self.replicated:
            return []
        needs, more, only = ["VM.Migrate"], [], None
        for name, value in config.items():
            value = str(value)
            if re.fullmatch(r"(usb|hostpci|virtiofs|serial)\d+", name):
                if not re.match("socket|(host=)?spice", value):
                    return []
            # The other side only takes what a token may set there.
            if re.fullmatch(ONLY_ROOT_SETS[kind], name):
                return []
            if name == "features" and (
                not is_on(config.get("unprivileged")) or re.search(r"(^|,)(?!nesting=)", value)
            ):
                return []
            if re.fullmatch(r"(mp|unused|scsi|sata|ide|virtio)\d+|rootfs", name):
                # A clone that shares its disk with a template has the name of both.
                if re.match(r"(volume=|file=)?(/|cdrom(,|$))|.*base(vol)?-\d+-[^/,]+/", value):
                    return []
                if is_cd(value) and not value.startswith("none"):
                    needs.append("VM.Config.CDROM")  # to take out the CD first
        if self.version >= (9,):
            more = ["VM.Audit", "VM.Config.Disk"]
            if {"cicustom", "cipassword"} & set(config):
                more.append("VM.Config.Cloudinit")
            if self.version < MIGRATION_NEEDS_MORE[kind] and not mine.issuperset(more):
                old = "pve-container older than 6.1.15"
                only = f"with {old if kind == 'lxc' else 'qemu-server older than 9.2.13'}"
                more = []
        if not mine.issuperset([*needs, *more]):
            return []
        how = "migrate it to a Proxmox VE that you control"
        if guest.get("status") == "running":
            how += ", which stops it here,"
        only = also("if the node can connect to that one", only)
        return [way(how + " and open it there", *needs, *more, only=only)]

    def move_ways(self, guest, config, mine):
        """Move the guest into a pool where the account may do more."""
        right, home = held(mine, "VM.Allocate"), guest.get("pool")
        if not right or guest.get("status") == "deleted":
            return []
        needs, only = [right], None
        if home:  # it loses the rights of the pool where it is now
            needs.append(held(self.rights.ask(f"/pool/{home}"), "Pool.Allocate", f"/pool/{home}"))
            # An entry of the guest itself may give less than the one of all guests.
            mine = mine & self.rights.below("/vms")
        elif not self.sees_pools:
            only = "if it is in no other pool"
        pools = [(f"/pool/{name}", name, there) for name, there in self.pools.items()]
        if self.new_pool:
            pools.append(("/pool", None, self.new_pool))
        moves = []
        for path, name, there in pools:
            needed = [*needs, held(there, "Pool.Allocate", path)]
            if (name and name == home) or None in needed:
                continue
            found = self.ways(guest, config, mine | there, moved=True)
            found = [step for step in found if not step.get("reads")]
            if found:
                step = best(found)[0]
                for need in step["needs"]:
                    needed.append(f"{need} on {path}" if need in there - mine else need)
                pool = f"the pool {name}" if name else "a new pool"
                how = f"move it into {pool} and {step['how']}"
                moves.append(way(how, *needed, only=also(only, step.get("only"))))
                if "only" not in moves[-1]:
                    break
        return best(moves)

    def ways(self, guest, config, mine, moved=False):
        ways = []
        if "Permissions.Modify" in mine and guest.get("status") != "deleted":
            ways.append(way("give itself every right on it", "Permissions.Modify"))
        kind, template = guest.get("type"), guest.get("template")
        if kind is None:
            cd = cd_for(self.storages, None)
            for name, found in (
                ("virtual machine", vm_ways(mine, None, cd, self.version)),
                ("container", container_ways(mine, None, self.version)),
            ):
                for step in found:
                    later = "VM.PowerMgmt" in step["needs"] or LATER in step.get("only", "")
                    what = f"a {name} and no template" if later else f"a {name} that runs"
                    step["only"] = also(f"if it is {what}", step.get("only"))
                    ways.append(step)
            return ways
        # A template never runs, but it can be cloned. Of a deleted guest, only backups are left.
        if not template and guest.get("status") != "deleted":
            # A backup in the mode "stop" restarts a guest that runs.
            runs = guest.get("status") == "running" and not guest.get("hastate")
            backup = None
            if runs and "VM.Backup" in mine:
                backup = storage_for(self.storages, guest.get("node"), "backup")
            if kind == "lxc":
                found = container_ways(mine, config, self.version, backup)
                found = found or self.overwrite_ways(guest, config, mine)
            else:
                cd = cd_for(self.storages, guest.get("node"))
                found = vm_ways(mine, config, cd, self.version, backup)
            for step in found if guest.get("status") == "stopped" else ():
                if "VM.PowerMgmt" not in mine:
                    only = step.get("only", "").removesuffix(LATER).removesuffix(" and ")
                    step["only"] = also(only, "once somebody starts it")
                elif "VM.PowerMgmt" not in step["needs"]:
                    step["needs"].append("VM.PowerMgmt")
            ways += found
        # What the backup says, if it cannot see the guest
        saved = config if guest["visible"] else guest.get("saved")
        sources = list(self.sources(guest, saved, mine))
        copies = self.copy_ways(guest, saved, sources, self.new_guests)
        ways += best(copies + self.migrate_ways(guest, config, mine))

        def others(node):
            """Guests that it controls, which a backup can replace."""
            return [
                (f"over {place}, which is then lost,", place, *more)
                for place, *more in self.targets.get((kind, node), [])
                if place != f"guest {guest['vmid']}"
            ]

        restores = [source for source in sources if source.restored]
        for more in (
            lambda: self.move_ways(guest, config, mine),
            lambda: self.pool_ways(guest, saved, restores, mine),
            lambda: self.copy_ways(guest, saved, restores, others, True),
        ):
            least = min(map(trouble, ways), default=4)
            if moved or not least:
                break
            ways += [step for step in more() if trouble(step) < least]
        return ways

    def find(self):
        """Every guest that it can see, or has rights on, or has a backup of."""
        listed = {
            str(guest["vmid"]): {**guest, "visible": True}
            for guest in self.api.get("/cluster/resources", type="vm")
        }
        for storage in self.storages.values():
            for item in storage["backups"]:
                if item.get("vmid"):
                    about = {"vmid": item["vmid"], "type": backup_kind(item), "node": item["node"]}
                    listed.setdefault(str(item["vmid"]), {**about, "visible": False})
        # A right on one guest does not include seeing its name.
        for path in self.rights.entries:
            found = re.fullmatch(r"/vms/(\d+)", path)
            if found:
                listed.setdefault(found[1], {"vmid": int(found[1]), "visible": False})
        return listed

    def is_free(self, number):
        """Every account may ask if a number can be used for a new guest."""
        try:
            self.api.get("/cluster/nextid", vmid=number)
        except Refused as error:
            # The settings of the cluster may forbid numbers that are free.
            return bool(re.search("was used before|boundary", error.body))
        return True

    def backups_of(self, guest, storage):
        """The backups of this guest, and not of another kind that had its number before."""
        return [
            item
            for item in storage["backups"]
            if str(item.get("vmid")) == str(guest["vmid"]) and backup_kind(item) == guest["type"]
        ]

    def settings_in_backup(self, guest, *names):
        """The settings in the newest backup that can be read, or None."""
        for name in names or sorted(self.storages):
            items = self.backups_of(guest, self.storages[name])
            if not items:
                continue
            item = max(items, key=lambda item: int(item.get("ctime") or 0))
            key = item["node"], item["volid"]
            if key not in self.read and name not in self.slow:
                self.read[key] = None
                try:
                    text = self.nodes.get(key[0], "/vzdump/extractconfig", volume=key[1])
                    self.read[key] = settings_of(text)
                except (Refused, NoAnswer) as error:
                    if too_late(error):
                        self.slow.add(name)
            if self.read.get(key) is not None:
                return self.read[key]
        return None

    def unseen_backups(self):
        """Say that a backup can be restored without a right on it, if this gets it anywhere."""
        for name, storage in self.storages.items():
            if "backup" in storage["content"]:
                whole = held(storage["rights"], "Datastore.Allocate")
                space = held(storage["rights"], "Datastore.AllocateSpace")
                if whole or (space and "VM.Backup" in self.places[0][1]):
                    return  # it sees them all
        for place, rights, right, known in self.places:
            for node in self.nodes.names:
                for kind, *disks in (("qemu", "images", "vm-vol"), ("lxc", "rootdir", "ct-vol")):
                    if known or not storage_for(self.storages, node, *disks):
                        continue
                    if self.open_copy(rights, right, None, node, kind, True):
                        which = "were deleted"
                        if self.version < (9,) and place != self.places[0][0]:
                            which += (
                                ", or are off, not protected, and in no pool or in one that "
                                "comes later in the alphabet"
                            )
                        self.notes.append(
                            "the server asks for no right on a backup that goes back to its old "
                            "number. If the account knows the name of the backup, it can restore "
                            f"it as {place} and open it. This works for guests that {which}"
                        )
                        return

    def open_disks(self, guests, taken):
        """Say which disks it can attach to another virtual machine, except of those it takes."""
        guests = [g for g in guests if g[0]["type"] == "qemu" and not g[0].get("template")]
        ready = [(g["vmid"], g["node"]) for g, _, mine in guests if "VM.Config.Disk" in mine]
        found = {}
        for guest, config, mine in guests:
            for name, value in sorted(config.items() if guest["vmid"] not in taken else ()):
                disk = re.match(r"(?:file=)?([^:/,]+):(?!.*media=cdrom)", str(value))
                if not re.fullmatch(r"(scsi|sata|ide|virtio)\d+", name) or not disk:
                    continue
                storage = self.storages.get(disk[1])
                if storage is None:
                    continue
                path = f"/storage/{disk[1]}"
                needs = held(storage["rights"], "Datastore.Allocate", path)
                if "Datastore.Audit" in storage["rights"] and "VM.Config.Disk" in mine:
                    needs = needs or f"Datastore.Audit on {path}"
                nodes = storage["nodes"] if storage["shared"] else {guest["node"]}
                others = tuple(number for number, node in ready if node in nodes)
                if needs and set(others) - {guest["vmid"]}:
                    found.setdefault((needs, others), {})[guest["vmid"]] = True
        for (needs, others), numbers in found.items():
            others, numbers = (", ".join(map(str, which)) for which in (others, numbers))
            self.notes.append(
                f"if you control the system of one of these virtual machines: {others}, you can "
                f"open the disks of others in it: {numbers}. The account can attach them there "
                f"with VM.Config.Disk and {needs}"
            )

    def all(self):
        """Every guest with the ways into it."""
        guests, unread, seen, blind = [], {}, {}, []
        for number, guest in sorted(self.find().items(), key=lambda entry: int(entry[0])):
            mine, config = self.rights.of_guest(number, guest["visible"]), None
            if guest["visible"]:
                try:
                    path = f"/{guest['type']}/{number}/config"
                    config = self.nodes.get(guest["node"], path, current=1)
                except (Refused, NoAnswer) as error:
                    unread.setdefault(str(error), []).append(number)
            elif "VM.Audit" in mine or self.is_free(number):  # then it no longer exists
                if "type" not in guest:
                    continue
                guest["status"] = "deleted"
            if "type" not in guest and mine & COPIES:
                blind.append(number)
            guests.append((guest, config, mine))
            right = next((r for r in ("VM.Allocate", "VM.Backup") if held(mine, r)), None)
            if config is not None and right and not guest.get("template"):
                # Two guests with the same rights are enough, one for the other. They have to be
                # off. Version 9 always asks for the right to start it, which is the one to stop
                # it as well.
                runs = guest.get("status") == "running" and self.version < (9,)
                stop = runs and "VM.PowerMgmt" in mine
                known = f"once somebody stops {number}" if runs and not stop else None
                same = (guest["type"], guest["node"], frozenset(mine), known is None)
                if not is_on(config.get("protection")) and seen.get(same, 0) < 2:
                    seen[same] = seen.get(same, 0) + 1
                    target = (f"guest {number}", mine, [right], known, stop)
                    self.targets.setdefault(same[:2], []).append(target)
        for targets in self.targets.values():
            targets.sort(key=lambda target: target[3] is not None)
        for error, numbers in unread.items():
            self.notes.append(
                f"the settings of {', '.join(numbers)} were not read, "
                f"so ways may be missing: {error}"
            )
        if blind:
            self.notes.append(
                f"the account may copy or move {', '.join(blind)}, but not read the settings, "
                "so ways may be missing"
            )
        self.unseen_backups()
        found = []
        for guest, config, mine in guests:
            if not guest["visible"] and "type" in guest and any(self.sources(guest, None, mine)):
                saved = self.settings_in_backup(guest)
                if saved is not None:
                    guest.update(saved=saved, template=is_on(saved.get("template")))
            found.append((guest, self.ways(guest, config, mine)))
        taken = {g["vmid"] for g, ways in found if any(not step.get("reads") for step in ways)}
        self.open_disks([entry for entry in guests if entry[1] is not None], taken)
        return [
            {
                "id": int(guest["vmid"]),
                "name": guest.get("name"),
                "visible": guest["visible"],
                "type": guest.get("type"),
                "status": guest.get("status"),
                "template": bool(guest.get("template")),
                "ways": ways,
            }
            for guest, ways in found
        ]


# ---------------------------------------------------------------------- backups


# Only backups with the usual name are pruned.
REGULAR = re.compile(r"vzdump-(lxc|qemu)-\d+-\d{4}_\d\d_\d\d-\d\d_\d\d_\d\d\.")


def backup_reach(rights, storages, seen=()):
    """What the account can delete. seen has the numbers of the guests that it can list."""
    result = []
    for name, storage in sorted(storages.items()):
        if "backup" not in storage["content"]:
            continue
        mine, path = storage["rights"], f"/storage/{name}"
        whole = held(mine, "Datastore.Allocate", path)
        space = held(mine, "Datastore.AllocateSpace", path)
        single, pruned, orphans, kinds, stays = [], [], [], set(), {}

        def group_of(item):
            """Pruning keeps one backup of each of these groups, the newest."""
            if storage["type"] == "pbs" or REGULAR.search(str(item.get("volid"))):
                return item.get("node"), item.get("vmid"), backup_kind(item)
            return None

        for item in storage["backups"]:
            other = stays.setdefault(group_of(item), item)
            if int(item.get("ctime") or 0) > int(other.get("ctime") or 0):
                stays[group_of(item)] = item
        for item in storage["backups"]:
            owner, own = item.get("vmid"), None
            if owner and space:
                own = held(rights.of_guest(owner, int(owner) in seen), "VM.Backup")
            if own:
                kinds.add(own)
                single.append(item)
            elif whole and not owner:
                orphans.append(item)
            elif whole and group_of(item) and item is not stays[group_of(item)]:
                pruned.append(item)
        ways = []
        if single:
            ways.append(way("delete them", *sorted(kinds, reverse=True), space))
        if orphans:
            ways.append(way("delete those without a guest", whole))
        if pruned:
            ways.append(way("prune, which leaves the newest backup of every guest", whole))
        deletable = single + orphans + pruned
        result.append(
            {
                "storage": name,
                "type": storage["type"],
                "seen": len(storage["backups"]),
                "deletable": len(deletable),
                "protected": sum(1 for item in deletable if item.get("protected")),
                "guests": sorted({int(item["vmid"]) for item in deletable if item.get("vmid")}),
                "ways": ways,
            }
        )
    return result


# ----------------------------------------------------------------------- report


def examine(api, user):
    notes = []
    release = str(api.get("/version").get("version"))
    version = tuple(int(number) for number in re.findall(r"\d+", release)[:3]) or (9,)
    rights = Rights(api)
    ways, maybe = full_control(api, user, rights, version)
    nodes = Nodes(api)
    storages = read_storages(nodes, rights, notes)
    hidden_storages(rights, storages, notes)
    guests = Guests(api, nodes, rights, storages, version, notes).all()
    seen = {guest["id"] for guest in guests if guest["visible"]}
    others = rights.below("/vms")
    if "VM.Audit" not in others:
        may = "can give itself every right" if "Permissions.Modify" in others else "has rights"
        if any(name.startswith(("VM.", "Permissions.")) for name in others):
            notes.append(f"the account {may} on all guests, but may not list them")
    return {
        "host": api.host,
        "user": user,
        "version": release,
        "full_control": ways,
        "maybe": maybe,
        "guests": guests,
        "backups": backup_reach(rights, storages, seen),
        "notes": notes,
    }


def clean(text):
    """Names come from the server, so keep control characters off the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def name_of(guest):
    if guest["name"]:
        return guest["name"]
    return "(deleted)" if guest["status"] == "deleted" else "(name not visible)"


def show(report):
    lines = [f"{report['user']} on {report['host']} (Proxmox VE {report['version']})", ""]

    def add(ways, indent="  "):
        for step in ways:
            only = f" ({step['only']})" if step.get("only") else ""
            lines.append(f"{indent}- {step['how']}{only}")
            if step["needs"]:
                lines.append(f"{indent}    with {', '.join(step['needs'])}")

    def names(which):
        return ", ".join(which).replace("*", "some that it may not list")

    control, maybe = report["full_control"], report["maybe"]
    answer = "YES" if control else "MAYBE" if any(maybe.values()) else "no"
    lines.append(f"Full control of Proxmox: {answer}")
    add(control)
    if maybe["groups"]:
        lines.append(f"  - can put a user into these groups: {names(maybe['groups'])}")
    if maybe["users"]:
        lines.append(f"  - can log in as these users: {names(maybe['users'])}")
    if maybe["groups"] or maybe["users"]:
        lines.append("      but may not see what they are allowed to do")
    if maybe["tokens"]:
        lines.append(f"  - can make an API token for these users: {names(maybe['tokens'])}")
        lines.append("      but only with libpve-access-control older than 9.2.1")
    lines.append("")

    guests = report["guests"]
    if control:
        lines.append("Guests and backups: all of them, because of the full control above")
        lines.append("Without it:")
    taken = [g for g in guests if any(not step.get("reads") for step in g["ways"])]
    readable = [g for g in guests if g["ways"] and g not in taken]
    for title, found in (("take over", taken), ("only read files from", readable)):
        if title == "take over" or found:
            lines.append(f"Guests it can {title}: {len(found)} of {len(guests)}")
        same = {}
        for guest in found:
            same.setdefault(json.dumps(guest["ways"]), []).append(guest)
        for ways, members in same.items():
            lines.append("  " + ", ".join(f"{g['id']} {name_of(g)}" for g in members))
            add(json.loads(ways), "    ")
    lines.append("")

    backups = report["backups"]
    lines.append(
        f"Backups it can delete: {sum(b['deletable'] for b in backups)}"
        f" of {sum(b['seen'] for b in backups)}"
    )
    for entry in backups:
        if entry["deletable"]:
            line = f"  {entry['storage']}: {entry['deletable']}"
            if entry["guests"]:
                line += ", of guests " + ", ".join(map(str, entry["guests"]))
            lines.append(line)
            add(entry["ways"], "    ")
            if entry["protected"]:
                lines.append(
                    f"    {entry['protected']} protected, but it can remove the protection"
                )
            if entry["type"] == "pbs":
                lines.append("    the Proxmox Backup Server has its own rules and may refuse")
        if entry["type"] == "pbs" and entry["seen"]:
            count = f"{entry['seen']} backup{'s' if entry['seen'] > 1 else ''}"
            lines.append(f"  {entry['storage']}: can read the files inside {count}")
    for note in report["notes"]:
        lines += ["", "Note: " + note]
    return "\n".join(clean(line) for line in lines)


# ----------------------------------------------------------------- command line


def parse_target(text, port):
    """Accept a name, an address, name:port or a link copied from the browser."""
    if "://" not in text:
        if text.count(":") > 1 and not text.startswith("["):
            text = f"[{text}]"  # a bare IPv6 address
        text = "https://" + text
    try:
        parts = urllib.parse.urlsplit(text)
        host = parts.hostname
        (host or "").encode("idna")  # this is how a name is looked up
        port = next(number for number in (port, parts.port, 8006) if number is not None)
    except ValueError:
        host = None
    if not host or parts.scheme != "https" or not 0 < port < 65536:
        raise ValueError(f"this is not a host name or address: {text}")
    return host, port


def parse_fingerprint(text):
    digits = re.sub(r"[:\s]", "", text).upper()
    if not re.fullmatch(r"[0-9A-F]{64}", digits):
        raise argparse.ArgumentTypeError("a SHA-256 fingerprint has 64 hexadecimal digits")
    return ":".join(digits[i : i + 2] for i in range(0, 64, 2))


def ask(prompt):
    try:
        return getpass.getpass(prompt)
    except EOFError:
        raise Failure("nothing was typed in") from None


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="quenvelt",
        description="Show how far one Proxmox VE account or API token can reach. "
        "Only reads, changes nothing. Use it only on systems you are allowed to test.",
    )
    parser.add_argument("target", help="name or address of a Proxmox VE node")
    parser.add_argument(
        "-u",
        "--user",
        required=True,
        help="account such as bob@pve or bob@pam, or an API token such as 'bob@pve!backup'",
    )
    parser.add_argument(
        "-p", "--password", help="password or token secret, asked for if you leave it out"
    )
    parser.add_argument("-P", "--port", type=int, help="port of the API (default: 8006)")
    trust = parser.add_mutually_exclusive_group()
    trust.add_argument(
        "--fingerprint",
        type=parse_fingerprint,
        metavar="SHA256",
        help="accept only the certificate with this fingerprint",
    )
    trust.add_argument("-k", "--insecure", action="store_true", help="accept any certificate")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)

    if "@" not in args.user:
        parser.error(f"add the realm to the user, for example {args.user}@pve or {args.user}@pam")
    try:
        host, port = parse_target(args.target, args.port)
    except ValueError as error:
        parser.error(str(error))
    secret = args.password
    if secret is None:
        what = "Secret of the token" if token_of(args.user) else "Password of"
        secret = ask(f"{what} {args.user}: ")
    api = Api(host, port, args.insecure, args.fingerprint)
    try:
        user = api.login(args.user, secret, lambda: ask("Code from the authenticator app: "))
        report = examine(api, user)
    except Refused as error:
        if error.status == 401:
            raise Failure(f"{host} refused the login of {args.user}") from None
        raise
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise Failure(
            f"{host} gave an answer that this program does not understand "
            f"({type(error).__name__}: {error})"
        ) from None
    print(json.dumps(report, indent=2) if args.json else show(report), flush=True)


def _run():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # a name may not fit the encoding of a file
            stream.reconfigure(errors="backslashreplace")
    try:
        main()
    except (Failure, Refused) as error:
        sys.exit("quenvelt: " + "\n".join(map(clean, str(error).split("\n"))))
    except KeyboardInterrupt:
        sys.exit(130)
    except OSError as error:
        # A program such as head has read enough. Windows calls this an invalid argument.
        if error.errno not in (errno.EPIPE, errno.EINVAL):
            raise
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


if __name__ == "__main__":
    _run()
