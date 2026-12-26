#!/usr/bin/env python3
# Copyright (C) 2026 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
"""Show how far one Proxmox VE account or API token can reach.

It logs in with the account you give it, reads the permissions and answers three
questions: can this account get full control of Proxmox, which guests can it take
over, and which backups can it delete. It only reads and changes nothing.
"""

import argparse
import getpass
import hashlib
import http.client
import json
import re
import socket
import ssl
import sys
import time
import urllib.parse

# No guest can have this ID by chance, so its rights are the ones every guest
# without an entry of its own inherits.
UNUSED_ID = "999999999"
AGENT = "VM.GuestAgent."
# Who holds Permissions.Modify on a guest can give itself these as well.
GUEST_RIGHTS = {
    "VM.Allocate",
    "VM.Audit",
    "VM.Backup",
    "VM.Clone",
    "VM.Config.CDROM",
    "VM.Config.Cloudinit",
    "VM.Config.Network",
    "VM.Config.Options",
    "VM.Console",
    "VM.PowerMgmt",
}


class Failure(Exception):
    """An error the user can do something about."""


class Refused(Exception):
    """The server answered one request with an error."""

    def __init__(self, status, reason):
        super().__init__(f"{status} {reason}")
        self.status = status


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

    def _fingerprint(self):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((self.host, self.port), self.timeout) as raw:
            with context.wrap_socket(raw, server_hostname=self.host) as tls:
                return fingerprint(tls)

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
                if fresh or attempt == 2 or isinstance(error, TimeoutError):
                    raise Failure(
                        f"no answer from {self.host} port {self.port}: "
                        f"{str(error) or type(error).__name__}"
                    ) from None
        if answer.status != 200:
            raise Refused(answer.status, answer.reason)
        try:
            data = json.loads(text)["data"]
        except (ValueError, KeyError, TypeError):
            data = None
        if not isinstance(data, (dict, list)):
            raise Failure(f"{self.host} port {self.port} did not answer like Proxmox VE")
        return data

    def get(self, where, **params):
        return self._request("GET", where, params)

    def login(self, user, secret, ask_code):
        """Log in and return the name of the account as the server writes it."""
        if "!" in user:
            secret = secret.strip()
            if not all("!" <= letter <= "~" for letter in user + secret):
                raise Failure("this token or its secret has a letter that no token has")
            self.headers["Authorization"] = f"PVEAPIToken={user}={secret}"
            return user
        try:
            data = self._request("POST", "/access/ticket", {"username": user, "password": secret})
            if data.get("NeedTFA"):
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
        self.known = {path: set(privs) for path, privs in api.get("/access/permissions").items()}
        self.inherited = {}

    def ask(self, path):
        if path not in self.known:
            answer = self.api.get("/access/permissions", path=path)
            self.known[path] = set(answer.get(path) or {})
        return self.known[path]

    def on(self, kind, name):
        """The rights on something that the server has listed, such as ("/vms", 100).

        The first answer of the server has every path with an entry of its own, unless the
        account has no rights there, and then it is not listed either. All others under the
        same parent have the same rights, so one question covers them.
        """
        path = f"{kind}/{name}"
        if path in self.known:
            return self.known[path]
        if kind not in self.inherited:
            unused = UNUSED_ID if kind == "/vms" else "not-in-use"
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


def held(rights, privilege, path=None):
    """By which privilege it has this one: itself, or the one that lets it hand out all."""
    for name in (privilege, "Permissions.Modify"):
        if name in rights:
            return f"{name} on {path}" if path else name
    return None


def quote(text):
    return urllib.parse.quote(str(text), safe="")


# ----------------------------------------------------------------- full control


def full_control(api, user, rights, major=9):
    """Ways to get every right on every object.

    Also returns the groups and the users that it can take over without seeing
    whether they have these rights.
    """
    if user == "root@pam":
        return [way("this is root@pam, the built-in administrator")], [], []
    if "Permissions.Modify" in rights.ask("/"):
        return [way("give itself every right", "Permissions.Modify on /")], [], []

    me, _, token = user.partition("!")
    top = "/access/groups"
    groups = {
        group["groupid"]: (group.get("users") or "").split(",") for group in api.get(top)
    }
    everyone = "User.Modify" in rights.ask(top)
    editable = [
        name for name in sorted(groups) if "User.Modify" in rights.ask(f"{top}/{name}")
    ]

    def over(account):
        """The privilege that lets it change this user."""
        if everyone:
            return f"User.Modify on {top}"
        for name in editable:
            if account in groups[name]:
                return f"User.Modify on {top}/{name}"
        return None

    if not everyone and not editable:
        return [], [], []
    # Version 9 lets only root@pam make a token for root@pam.
    if major < 9 and over("root@pam"):
        return [way("make an API token for root@pam", over("root@pam"))], [], []

    limited = False  # a limited token does not get the new rights of its user
    if token:
        try:
            info = api.get(f"/access/users/{quote(me)}/token/{quote(token)}")
        except Refused:  # it may not even look at itself
            info = {}
        limited = bool(int(info.get("privsep", 1)))
    own_realms = [
        realm["realm"]
        for realm in api.get("/access/domains")
        if realm.get("type") == "pve"
        and "Realm.AllocateUser" in rights.ask(f"/access/realm/{realm['realm']}")
    ]

    sees = "Sys.Audit" in rights.ask("/access")
    strong, held_back = set(), False
    if sees:
        roles = {r["roleid"]: (r.get("privs") or "").split(",") for r in api.get("/access/roles")}
        for entry in api.get("/access/acl"):
            if entry["path"] != "/":
                continue
            if entry["type"] == "group" and "Permissions.Modify" in roles.get(entry["roleid"], []):
                strong.add(entry["ugid"])
            # An entry of its own on a path beats those of its groups.
            if entry["type"] == "user" and entry["ugid"] == me:
                held_back = True

    ways, some_groups, some_users = [], [], []
    for name in editable:
        right = f"User.Modify on {top if everyone else top + '/' + name}"
        if over(me) and not limited and not held_back:
            step = way(f'add {me} to the group "{name}"', right, over(me))
        elif own_realms:
            step = way(
                f'create a new user in the group "{name}"',
                right,
                f"Realm.AllocateUser on /access/realm/{own_realms[0]}",
            )
        else:
            continue
        if name in strong:
            step["how"] += ", which can do everything"
            ways.append(step)
        elif not sees:
            some_groups.append(name)

    for account in api.get("/access/users"):
        name = account["userid"]
        realm = name.rpartition("@")[2]
        right = over(name)
        if not right or name == "root@pam" or (name == me and not limited):
            continue
        if major < 9:
            step = way(f"make an API token for {name}", right)
        elif not token and realm in own_realms:
            allowed = f"Realm.AllocateUser on /access/realm/{realm}"
            step = way(f"set a new password for {name}", right, allowed)
        else:
            continue
        if not sees:
            some_users.append(name)
        elif "Permissions.Modify" in (
            api.get("/access/permissions", userid=name, path="/").get("/") or {}
        ):
            step["how"] += ", who can do everything"
            expired = 0 < int(account.get("expire") or 0) < time.time()
            if expired or not int(account.get("enable", 1)):
                step["only"] = "the account is switched off, but it can switch it on"
            ways.append(step)
    return ways, some_groups, some_users


# --------------------------------------------------------------------- storages


def read_storages(api, rights, notes):
    """All storages the account can see, with the backups and CDs it may read."""
    storages = {}
    for node in sorted(api.get("/nodes"), key=lambda node: node["node"]):
        node, status = node["node"], node.get("status")
        if status == "offline":
            notes.append(f"node {node} is offline, so what is only there is missing here")
            continue
        try:
            entries = api.get(f"/nodes/{quote(node)}/storage")
        except (Refused, Failure) as error:
            notes.append(f"node {node} did not list its storages: {error}")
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
            shared = bool(int(entry.get("shared") or 0))
            for content in ("backup", "iso"):
                if content not in storage["content"] or (shared and content in storage["read"]):
                    continue
                try:
                    items = api.get(
                        f"/nodes/{quote(node)}/storage/{quote(name)}/content", content=content
                    )
                except (Refused, Failure) as error:
                    notes.append(f"storage {name} on {node} was not read: {error}")
                    continue
                storage["read"].add(content)
                if content == "backup":
                    storage["backups"] += [{**item, "node": node} for item in items]
                # The CD with Windows drivers does not start.
                elif any("virtio-win" not in str(item.get("volid")) for item in items):
                    storage["cds"].add(None if shared else node)
    return storages


def storage_for(storages, node, *content):
    """The right to put something of this kind on a storage of the node."""
    for name, storage in sorted(storages.items()):
        if node is None or node in storage["nodes"]:
            if storage["content"] & set(content):
                right = held(storage["rights"], "Datastore.AllocateSpace", f"/storage/{name}")
                if right:
                    return right
    return None


def cd_for(storages, node):
    """What it takes to have a CD image on the node that starts, or None if there is none."""
    for name, storage in sorted(storages.items()):
        if "iso" in storage["content"] and (node is None or node in storage["nodes"]):
            right = held(storage["rights"], "Datastore.AllocateTemplate", f"/storage/{name}")
            if right:
                return [right]
    for storage in storages.values():
        if storage["cds"] & {None, node} or (node is None and storage["cds"]):
            return []
    return None


# ----------------------------------------------------------------------- guests


def is_on(setting):
    """Read a Proxmox setting such as "1", "enabled=1,type=virtio" or "0"."""
    for part in str(setting or "0").split(","):
        name, _, value = part.rpartition("=")
        if name in ("", "enabled"):
            return value.lower() in ("1", "on", "yes", "true")
    return False


def vm_ways(rights, config, cd, major=9):
    """Ways into a virtual machine. config is None if the account may not read it."""
    ways, switch, only = [], [], "if the agent runs in the guest and allows it"
    if config is not None and not is_on(config.get("agent")):
        switch = ["VM.Config.Options", "VM.PowerMgmt"]
        only = "if the agent is installed in the guest and allows it"
    if rights.issuperset(switch):
        first = "switch on the guest agent, restart it and " if switch else ""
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
    drives = [str(value) for value in (config or {}).values()]
    if any("cloudinit" in drive and "media=cdrom" in drive for drive in drives):
        # Either of the two is enough before qemu-server 9.2.11.
        for privilege, only in (
            ("VM.Config.Cloudinit", None),
            ("VM.Config.Network", "with qemu-server older than 9.2.11" if major >= 9 else None),
        ):
            if rights.issuperset((privilege, "VM.PowerMgmt")):
                how = "set a new password or SSH key with cloud-init and restart it"
                ways.append(way(how, privilege, "VM.PowerMgmt", only=only))
                break
    needs = ("VM.Config.CDROM", "VM.PowerMgmt", "VM.Console")
    if cd is not None and rights.issuperset(needs):
        only = "if its disk is not encrypted"
        if not cd:
            only += " and one of the CD images starts a system"
        ways.append(way("start it from another CD and open its disk", *needs, *cd, only=only))
    return ways


def container_ways(rights, config):
    """Ways to a root shell on the console of a container."""
    config = config or {}
    if "VM.Console" not in rights:
        return []
    if config.get("cmode") == "shell":
        found = way("open its console, which is a root shell", "VM.Console")
    elif "VM.Config.Options" in rights:
        how, needs = "switch its console to a root shell", ["VM.Console", "VM.Config.Options"]
        if "VM.PowerMgmt" in rights:
            found = way(how + " and restart it", *needs, "VM.PowerMgmt")
        else:
            found = way(how, *needs, only="after its next restart")
    else:
        return []
    return [found]


def networks(config, zones):
    """The permission path of every bridge, network and VLAN the guest uses."""
    paths = set()
    for name, value in config.items():
        if re.fullmatch(r"net\d+", name):
            parts = dict(part.partition("=")[::2] for part in str(value).split(","))
            bridge = parts.get("bridge")
            if bridge:
                path = f"/sdn/zones/{zones.get(bridge, 'localnetwork')}/{bridge}"
                tag = parts.get("tag") if not parts.get("trunks") else None
                paths.add(f"{path}/{tag}" if tag else path)
    return paths


def has_folder(config):
    """True if a container uses a folder of the node, which only root may restore."""
    return any(
        re.match(r"mp\d", name) and re.match(r"(volume=)?/", str(value))
        for name, value in config.items()
    )


def backup_kind(item):
    """Is this the backup of a container ("lxc") or of a virtual machine ("qemu")?"""
    if item.get("subtype") in ("lxc", "qemu"):
        return item["subtype"]
    return "lxc" if re.search(r"vzdump-lxc-|backup/ct/", str(item.get("volid"))) else "qemu"


class Guests:
    """Finds the ways into every guest that the account can see."""

    def __init__(self, api, rights, storages, major, notes):
        self.api, self.rights, self.storages = api, rights, storages
        self.major, self.notes = major, notes
        try:
            self.zones = {net["vnet"]: net["zone"] for net in api.get("/cluster/sdn/vnets")}
        except Refused:
            self.zones = {}
        # A new guest gets the rights of /vms, and those of the pool that it is made in.
        self.places = [("a new guest", rights.ask(f"/vms/{UNUSED_ID}"))]
        try:
            pools = {f"/pool/{pool['poolid']}" for pool in api.get("/pools")}
        except Refused:
            pools = set()
        pools |= {path for path in rights.known if path.startswith("/pool/")}
        for path in sorted(pools):
            both = rights.ask(path) | self.places[0][1]
            self.places.append((f"a new guest in the pool {path[len('/pool/'):]}", both))

    def connected(self, config):
        """The rights to use every network of the guest, or None if one is missing."""
        if config is None:
            return None
        paths = sorted(networks(config, self.zones))
        rights = [held(self.rights.ask(path), "SDN.Use", path) for path in paths]
        return None if None in rights else rights

    def other_network(self):
        """What it takes to put a copy on another network than the original."""
        if self.major >= 9:
            return []  # it may have none at all
        for path, privileges in sorted(self.rights.known.items()):
            if re.match(r"/sdn/zones/[^/]+/.", path) and held(privileges, "SDN.Use"):
                return [held(privileges, "SDN.Use", path)]
        return None

    def privileged(self, config):
        """What it takes to restore this container, or None if it may not."""
        if config is None or config.get("unprivileged"):
            return []
        right = held(self.rights.ask("/"), "Sys.Modify", "/")
        return [right] if right else None

    def sources(self, guest, config, mine):
        """How it can get a copy of the guest: words, privileges, is it a restore."""
        number, template = str(guest["vmid"]), guest.get("template")
        if not template:
            store = storage_for(self.storages, guest.get("node"), "backup")
            if "VM.Backup" in mine and store:
                yield "back it up, restore it as", ["VM.Backup", store], True
            for name, storage in sorted(self.storages.items()):
                right = held(storage["rights"], "Datastore.Allocate", f"/storage/{name}")
                if right and any(str(item.get("vmid")) == number for item in storage["backups"]):
                    yield "restore its backup as", [right], True
        if "VM.Clone" in mine and self.connected(config) is not None:
            if not any(
                re.match(r"(mp|rootfs|scsi|sata|ide|virtio)\d*$", name)
                and re.match(r"(volume=|file=)?/", str(value))
                for name, value in config.items()
            ):
                yield "clone it to", ["VM.Clone"], False

    def copy_ways(self, guest, config, mine):
        """Copy the guest into a new one, which the account then owns, and open the copy."""
        node, container = guest.get("node"), guest["type"] == "lxc"
        settings = config or {}
        disks = ("rootdir", "ct-vol") if container else ("images", "vm-vol")
        target = storage_for(self.storages, node, *disks)
        if not target or any(re.match(r"(hostpci|usb|virtiofs)\d", name) for name in settings):
            return []  # devices of the node need rights of their own
        for how, needs, restored in self.sources(guest, config, mine):
            only = []
            if container and restored:
                root = self.privileged(config)
                if root is None or has_folder(settings):
                    continue
                needs = needs + root
                if config is None and not held(self.rights.ask("/"), "Sys.Modify"):
                    only.append("if it is unprivileged")
            elif container and guest.get("status") == "running" and not guest.get("template"):
                if not {"VM.PowerMgmt", "VM.Snapshot"} & mine:
                    only.append("once somebody stops it")
            for place, rights in self.places:
                found = self.open_copy(rights, config, node, container, restored)
                if found:
                    inside, more, condition = found
                    if condition:
                        only.append(condition)
                    needs = [*needs, target, *more, f"{', '.join(inside)} on {place}"]
                    how = f"{how} {place} and open that"
                    return [way(how, *needs, only=also(*only))]
        return []

    def open_copy(self, rights, config, node, container, restored):
        """The privileges on the copy that open it, other rights, and a condition."""
        every = "Permissions.Modify" in rights
        if every:
            rights = rights | GUEST_RIGHTS | {AGENT + "Unrestricted"}
        inside, more, only = ["VM.Allocate", "VM.PowerMgmt"], self.connected(config), None
        if more is None:  # then the copy needs another network, or none
            more = self.other_network()
            if more is None:
                return None
            inside.append("VM.Config.Network")
        if container:
            inside.append("VM.Console")
            if (config or {}).get("cmode") != "shell":
                if "VM.Config.Options" in rights:
                    inside.append("VM.Config.Options")
                elif restored and self.major >= 9:
                    # A restore sets a new root password. Older versions ignore it silently.
                    only = "with pve-container 6.1.16 or later"
                else:
                    return None
        else:
            steps = vm_ways(rights, config, cd_for(self.storages, node), self.major)
            for step in steps:
                if not step.get("reads"):
                    inside += [need for need in step["needs"] if " on " not in need]
                    more = more + [need for need in step["needs"] if " on " in need]
                    only = step.get("only")
                    break
            else:
                return None
        if not rights.issuperset(inside):
            return None
        return ["Permissions.Modify"] if every else list(dict.fromkeys(inside)), more, only

    def overwrite_ways(self, guest, config, mine):
        """Restore a container over itself, which sets a new root password."""
        needs = ["VM.Backup", "VM.PowerMgmt", "VM.Console"]
        if self.major < 9 or config is None or not mine.issuperset(needs):
            return []
        needed = (
            storage_for(self.storages, guest.get("node"), "backup"),
            storage_for(self.storages, guest.get("node"), "rootdir", "ct-vol"),
            self.connected(config),
            self.privileged(config),
        )
        if None in needed or is_on(config.get("protection")) or has_folder(config):
            return []
        backup, disk, nets, root = needed
        how = "back it up and restore it over itself with a new root password"
        only = "with pve-container 6.1.16 or later"
        return [way(how, *needs, backup, disk, *nets, *root, only=only)]

    def ways(self, guest, config, mine):
        ways = []
        if "Permissions.Modify" in mine:
            ways.append(way("give itself every right on it", "Permissions.Modify"))
        kind, template = guest.get("type"), guest.get("template")
        if kind is None:
            for name, found in (
                ("virtual machine", vm_ways(mine, None, cd_for(self.storages, None), self.major)),
                ("container", container_ways(mine, None)),
            ):
                for step in found:
                    step["only"] = also(f"if it is a {name}", step.get("only"))
                    ways.append(step)
            return ways
        if not template:  # a template never runs, but it can be cloned
            if kind == "lxc":
                found = container_ways(mine, config) or self.overwrite_ways(guest, config, mine)
            else:
                cd = cd_for(self.storages, guest.get("node"))
                found = vm_ways(mine, config, cd, self.major)
            if guest.get("status") == "stopped" and "VM.PowerMgmt" not in mine:
                for step in found:
                    step["only"] = also(step.get("only"), "once somebody starts it")
            ways += found
        return ways + self.copy_ways(guest, config, mine)

    def all(self):
        """Every guest the account can see, with the ways into it."""
        listed = {
            str(guest["vmid"]): guest for guest in self.api.get("/cluster/resources", type="vm")
        }
        seen = set(listed)
        for storage in self.storages.values():
            if {"Datastore.Allocate", "Permissions.Modify"} & storage["rights"]:
                for item in storage["backups"]:
                    owner = {"vmid": item.get("vmid"), "type": backup_kind(item)}
                    if owner["vmid"]:
                        listed.setdefault(str(owner["vmid"]), {**owner, "node": item["node"]})
        # A right on one guest does not include seeing its name.
        for path in list(self.rights.known):
            number = path[len("/vms/"):]
            if path.startswith("/vms/") and number.isdigit() and number != UNUSED_ID:
                if self.rights.known[path]:
                    listed.setdefault(number, {"vmid": int(number)})

        # Who may see every guest can tell that these no longer exist.
        gone = set(listed) - seen if "VM.Audit" in self.places[0][1] else set()
        guests, unread = [], {}
        for number in sorted(listed, key=int):
            guest = listed[number]
            mine, config = self.rights.of_guest(number, number in seen), None
            if number in seen:
                try:
                    node, kind = quote(guest["node"]), guest["type"]
                    config = self.api.get(f"/nodes/{node}/{kind}/{number}/config", current=1)
                except (Refused, Failure) as error:
                    unread.setdefault(str(error), []).append(number)
            guests.append(
                {
                    "id": int(number),
                    "name": guest.get("name"),
                    "visible": number in seen,
                    "type": guest.get("type"),
                    "status": "deleted" if number in gone else guest.get("status"),
                    "template": bool(guest.get("template")),
                    "ways": self.ways(guest, config, mine),
                }
            )
        for error, numbers in unread.items():
            self.notes.append(
                f"the settings of {', '.join(numbers)} were not read, "
                f"so ways may be missing: {error}"
            )
        return guests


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
        single, pruned, orphans, kinds, newest = [], [], [], set(), {}

        def group_of(item):
            """Pruning keeps the newest backup of each of these groups."""
            if storage["type"] == "pbs" or REGULAR.search(str(item.get("volid"))):
                return item.get("node"), item.get("vmid"), backup_kind(item)
            return None

        for item in storage["backups"]:
            group = group_of(item)
            newest[group] = max(newest.get(group, 0), int(item.get("ctime") or 0))
        for item in storage["backups"]:
            owner, own = item.get("vmid"), None
            if owner and space:
                own = held(rights.of_guest(owner, int(owner) in seen), "VM.Backup")
            if own:
                kinds.add(own)
                single.append(item)
            elif whole and not owner:
                orphans.append(item)
            elif whole and group_of(item) and int(item.get("ctime") or 0) < newest[group_of(item)]:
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
    version = str(api.get("/version").get("version"))
    number = version.partition(".")[0]
    major = int(number) if number.isdigit() else 9
    rights = Rights(api)
    ways, groups, users = full_control(api, user, rights, major)
    if not ways and major == 9 and "User.Modify" in rights.ask("/access/groups"):
        notes.append(
            "with libpve-access-control older than 9.2.4 it could also make an API token "
            "for root@pam. The version of this package is not visible here"
        )
    storages = read_storages(api, rights, notes)
    guests = Guests(api, rights, storages, major, notes).all()
    seen = {guest["id"] for guest in guests if guest["visible"]}
    others = rights.ask(f"/vms/{UNUSED_ID}")
    if "VM.Audit" not in others and any(name.startswith("VM.") for name in others):
        notes.append("the account has rights on all guests, but may not list them")
    return {
        "host": api.host,
        "user": user,
        "version": version,
        "full_control": ways,
        "groups_with_unknown_rights": groups,
        "users_with_unknown_rights": users,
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

    control = report["full_control"]
    groups, users = report["groups_with_unknown_rights"], report["users_with_unknown_rights"]
    maybe = groups or users
    lines.append(f"Full control of Proxmox: {'YES' if control else 'MAYBE' if maybe else 'no'}")
    add(control)
    if groups:
        lines.append(f"  - can put a user into these groups: {', '.join(groups)}")
    if users:
        lines.append(f"  - can log in as these users: {', '.join(users)}")
    if maybe:
        lines.append("      but may not see what they are allowed to do")
    lines.append("")

    guests = report["guests"]
    if control:
        lines.append("Guests and backups: all of them, because of the full control above")
        lines.append("Without it:")
    taken = [g for g in guests if any(not step.get("reads") for step in g["ways"])]
    lines.append(f"Guests it can take over: {len(taken)} of {len(guests)}")
    same = {}
    for guest in guests:
        if guest["ways"]:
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
            lines.append(f"  {entry['storage']}: can read the files inside {entry['seen']} backups")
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
        what = "Secret of the token" if "!" in args.user else "Password"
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
    print(json.dumps(report, indent=2) if args.json else show(report))


def _run():
    try:
        main()
    except (Failure, Refused) as error:
        sys.exit("quenvelt: " + "\n".join(map(clean, str(error).split("\n"))))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    _run()
