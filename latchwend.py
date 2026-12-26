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
import socket
import ssl
import sys
import urllib.parse

# No guest can have this ID by chance, so its rights are the ones every guest
# without an entry of its own inherits.
UNUSED_ID = "999999999"
AGENT = "VM.GuestAgent."


class Failure(Exception):
    """An error the user can do something about."""


class Refused(Exception):
    """The server answered one request with an error."""

    def __init__(self, status, reason):
        super().__init__(f"{status} {reason}")
        self.status = status


class Api:
    """The few parts of the Proxmox VE API that are needed. Everything but the login is a GET."""

    def __init__(self, host, port, insecure=False, timeout=30):
        self.host, self.port, self.timeout = host, port, timeout
        self.context = ssl.create_default_context()
        if insecure:
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE
        self.headers = {}
        self.connection = None

    def _fingerprint(self):
        """The SHA-256 fingerprint of the server's certificate, as Proxmox shows it."""
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((self.host, self.port), self.timeout) as raw:
            with context.wrap_socket(raw, server_hostname=self.host) as tls:
                digest = hashlib.sha256(tls.getpeercert(True)).hexdigest().upper()
        return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))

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
            if fresh:
                self.connection = http.client.HTTPSConnection(
                    self.host, self.port, timeout=self.timeout, context=self.context
                )
            try:
                self.connection.request(method, url, body, headers)
                answer = self.connection.getresponse()
                text = answer.read()
                break
            except ssl.SSLCertVerificationError as error:
                raise Failure(
                    f"the certificate of {self.host} is not trusted ({error.verify_message}).\n"
                    f"SHA-256 fingerprint: {self._fingerprint()}\n"
                    "Proxmox makes its own certificate, so this is common. If the fingerprint "
                    "is the right one, or you accept the risk, add -k."
                ) from None
            except (http.client.HTTPException, OSError) as error:
                self.connection.close()
                self.connection = None
                # The server closes idle connections, so an old one gets a second try.
                if fresh or attempt == 2 or isinstance(error, TimeoutError):
                    raise Failure(
                        f"no answer from {self.host} port {self.port}: "
                        f"{error or type(error).__name__}"
                    ) from None
        if answer.status != 200:
            raise Refused(answer.status, answer.reason)
        try:
            return json.loads(text)["data"]
        except (ValueError, KeyError, TypeError):
            raise Failure(f"{self.host} port {self.port} is not a Proxmox VE API") from None

    def get(self, where, **params):
        return self._request("GET", where, params)

    def login(self, user, secret, ask_code):
        if "!" in user:
            self.headers["Authorization"] = f"PVEAPIToken={user}={secret}"
            return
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
        """The rights on, for example, one guest ("/vms", 100).

        The first answer of the server lists every path that has an entry of its own. All
        others under the same parent have the same rights, so one question covers them.
        """
        path = f"{kind}/{name}"
        if path in self.known:
            return self.known[path]
        if kind not in self.inherited:
            unused = UNUSED_ID if kind == "/vms" else "latchwend-unused"
            self.inherited[kind] = self.ask(f"{kind}/{unused}")
        return self.inherited[kind]


def way(how, *needs, **extra):
    return {"how": how, "needs": list(needs), **extra}


def may(rights, *privileges):
    """True if all privileges are there, or can be added with Permissions.Modify."""
    return "Permissions.Modify" in rights or set(privileges) <= rights


# ----------------------------------------------------------------- full control


def full_control(api, user, rights):
    """Ways to get every right on every object. Also returns the groups with unknown rights."""
    if user == "root@pam":
        return [way("this is root@pam, the built-in administrator")], []
    if "Permissions.Modify" in rights.ask("/"):
        return [way("give itself every right", "Permissions.Modify on /")], []

    me, _, token = user.partition("!")
    groups = {group["groupid"]: group for group in api.get("/access/groups")}
    editable = sorted(
        name for name in groups if "User.Modify" in rights.on("/access/groups", name)
    )
    if not editable:
        return [], []

    realms = {realm["realm"]: realm.get("type") for realm in api.get("/access/domains")}
    own_realms = [
        name
        for name, kind in realms.items()
        if kind == "pve" and "Realm.AllocateUser" in rights.ask(f"/access/realm/{name}")
    ]

    # Without a limit to certain groups it may edit every user. With one, it may only
    # edit members of those groups.
    everyone = "User.Modify" in rights.ask("/access/groups")
    member = any(me in (groups[name].get("users") or "").split(",") for name in editable)
    joins = everyone or member
    if token and joins:
        info = api.get(f"/access/users/{quote(me)}/token/{quote(token)}")
        joins = not info.get("privsep", 1)  # a limited token does not get the new rights

    sees_acl = "Sys.Audit" in rights.ask("/access")
    strong = set()
    if sees_acl:
        roles = {r["roleid"]: (r.get("privs") or "").split(",") for r in api.get("/access/roles")}
        for entry in api.get("/access/acl"):
            if (
                entry["type"] == "group"
                and entry["path"] == "/"
                and "Permissions.Modify" in roles.get(entry["roleid"], [])
            ):
                strong.add(entry["ugid"])

    found, unknown = [], []
    for name in editable:
        if joins:
            step = way(f'add {me} to the group "{name}"', "User.Modify on /access/groups")
        elif own_realms:
            step = way(
                f'create a new user in the group "{name}"',
                "User.Modify on /access/groups",
                f"Realm.AllocateUser on /access/realm/{own_realms[0]}",
            )
        else:
            continue
        if name in strong:
            step["how"] += ", which can do everything"
            found.append(step)
        elif not sees_acl:
            unknown.append(name)

    if not token and sees_acl:
        for account in api.get("/access/users"):
            name = account["userid"]
            realm = name.rpartition("@")[2]
            if name in (me, "root@pam") or realm not in own_realms or not account.get("enable", 1):
                continue
            theirs = {g for g in groups if name in (groups[g].get("users") or "").split(",")}
            if not everyone and not theirs & set(editable):
                continue
            answer = api.get("/access/permissions", userid=name, path="/")
            if "Permissions.Modify" in (answer.get("/") or {}):
                found.append(
                    way(
                        f"set a new password for {name}, who can do everything",
                        "User.Modify on /access/groups",
                        f"Realm.AllocateUser on /access/realm/{realm}",
                    )
                )
    return found, unknown


def quote(text):
    return urllib.parse.quote(str(text), safe="")


# ----------------------------------------------------------------------- guests


def is_on(setting):
    """Read a Proxmox setting such as "1", "enabled=1,type=virtio" or "0"."""
    for part in str(setting or "0").split(","):
        name, _, value = part.rpartition("=")
        if name in ("", "enabled"):
            return value.lower() in ("1", "on", "yes", "true")
    return False


def vm_ways(rights, config, has_cd):
    """Ways into a virtual machine. config is None if the account may not read it."""
    ways = []
    if config is None or is_on(config.get("agent")):
        # Proxmox VE 8 has one privilege, VM.Monitor, for all of this.
        full = {"VM.Monitor", AGENT + "Unrestricted"} & rights
        only = "if the agent runs in the guest"
        if full:
            how = "run commands as root or SYSTEM with the guest agent"
            ways.append(way(how, *full, only=only))
        else:
            if AGENT + "FileWrite" in rights:
                how = "write any file as root or SYSTEM with the guest agent"
                ways.append(way(how, AGENT + "FileWrite", only=only))
            if AGENT + "FileRead" in rights:
                how = "read any file with the guest agent"
                ways.append(way(how, AGENT + "FileRead", only=only, reads=True))
    drives = [str(value) for value in (config or {}).values()]
    if any("cloudinit" in drive and "media=cdrom" in drive for drive in drives):
        needs = ("VM.Config.Cloudinit", "VM.PowerMgmt")
        if rights.issuperset(needs):
            ways.append(way("set a new password or SSH key with cloud-init and restart it", *needs))
    needs = ("VM.Config.CDROM", "VM.PowerMgmt", "VM.Console")
    if has_cd and rights.issuperset(needs):
        how = "start it from another CD and open its disk"
        ways.append(way(how, *needs, only="if it is not encrypted"))
    return ways


def container_ways(rights, config):
    config = config or {}
    if config.get("cmode") == "shell" and "VM.Console" in rights:
        found = way("open its console, which is a root shell", "VM.Console")
    elif rights.issuperset(("VM.Console", "VM.Config.Options")):
        found = way("switch its console to a root shell", "VM.Console", "VM.Config.Options")
    else:
        return []
    if config and not config.get("unprivileged"):
        found["only"] = "and the container is privileged, so the node is at risk too"
    return [found]


def bridges(config):
    """The permission path of every bridge and VLAN the guest uses."""
    paths = set()
    for name, value in config.items():
        if name[:3] == "net" and name[3:].isdigit():
            parts = dict(part.partition("=")[::2] for part in str(value).split(","))
            if parts.get("bridge"):
                path = "/sdn/zones/localnetwork/" + parts["bridge"]
                paths.add(path + "/" + parts["tag"] if parts.get("tag") else path)
    return paths


def copy_way(rights, mine, kind, config, storages, has_cd):
    """Copy the guest into a new one, which the account then owns, and open the copy."""
    new = rights.on("/vms", UNUSED_ID)
    if "Permissions.Modify" in new:
        return []  # then it can give itself every right on the guest as well
    target = "rootdir" if kind == "lxc" else "images"

    def storage_for(content):
        return any(
            content in storage["content"]
            and may(rights.on("/storage", name), "Datastore.AllocateSpace")
            for name, storage in storages.items()
        )

    if not new.issuperset(("VM.Allocate", "VM.PowerMgmt", "VM.Console")) or not storage_for(target):
        return []
    if kind == "lxc" and not config.get("unprivileged"):
        if not may(rights.ask("/"), "Sys.Modify"):
            return []
    if any(name.rstrip("0123456789") in ("hostpci", "usb", "virtiofs") for name in config):
        return []  # devices of the node need rights of their own
    # A restore of a container takes a new root password, so its console is enough.
    if kind != "lxc" and not [s for s in vm_ways(new, config, has_cd) if not s.get("reads")]:
        return []
    connected = all(may(rights.ask(path), "SDN.Use") for path in bridges(config))
    common = ("VM.Allocate on a new ID", "Datastore.AllocateSpace")
    if "VM.Backup" in mine and storage_for("backup"):
        if connected or "VM.Config.Network" in new:
            how = "back it up, restore it as a new guest and open that"
            return [way(how, "VM.Backup", *common)]
    if kind != "lxc" and "VM.Clone" in mine and connected:
        return [way("clone it and open the clone", "VM.Clone", "SDN.Use", *common)]
    return []


def guest_ways(api, rights, storages):
    """Every guest the account can see, with the ways into it."""
    listed = {str(guest["vmid"]): guest for guest in api.get("/cluster/resources", type="vm")}
    # A right on one guest does not include seeing its name.
    for path in list(rights.known):
        kind, _, number = path.rpartition("/")
        if kind == "/vms" and number.isdigit() and number != UNUSED_ID and rights.known[path]:
            listed.setdefault(number, {"vmid": int(number)})

    has_cd = any(
        "iso" in storage["content"]
        and (storage["cds"] or may(rights.on("/storage", name), "Datastore.AllocateTemplate"))
        for name, storage in storages.items()
    )
    guests = []
    for number in sorted(listed, key=int):
        guest = listed[number]
        mine = rights.on("/vms", number)
        kind = guest.get("type")
        config = None
        if kind:
            try:
                config = api.get(f"/nodes/{quote(guest['node'])}/{kind}/{number}/config")
            except (Refused, Failure):
                pass
        ways = []
        if "Permissions.Modify" in mine:
            ways.append(way("give itself every right on it", "Permissions.Modify"))
        if kind == "lxc":
            ways += container_ways(mine, config)
        elif not guest.get("template"):  # a template never runs, but it can be cloned
            ways += vm_ways(mine, config, has_cd)
        if config is not None:
            ways += copy_way(rights, mine, kind, config, storages, has_cd)
        guests.append(
            {
                "id": int(number),
                "name": guest.get("name"),
                "type": kind,
                "status": guest.get("status"),
                "template": bool(guest.get("template")),
                "ways": ways,
            }
        )
    return guests


# ---------------------------------------------------------------------- storage


def read_storages(api, notes):
    """All storages the account can see, with the backups and CDs it may read."""
    storages = {}
    for node in sorted(node["node"] for node in api.get("/nodes")):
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
                    "content": (entry.get("content") or "").split(","),
                    "backups": [],
                    "cds": 0,
                    "read": False,
                },
            )
            if (storage["read"] and entry.get("shared")) or not entry.get("active", 1):
                continue
            base = f"/nodes/{quote(node)}/storage/{quote(name)}/content"
            try:
                if "backup" in storage["content"]:
                    for item in api.get(base, content="backup"):
                        storage["backups"].append({**item, "node": node})
                if "iso" in storage["content"]:
                    storage["cds"] += len(api.get(base, content="iso"))
                storage["read"] = True
            except (Refused, Failure) as error:
                notes.append(f"storage {name} on {node} was not read: {error}")
    return storages


def backup_reach(rights, storages):
    result = []
    for name, storage in sorted(storages.items()):
        if "backup" not in storage["content"]:
            continue
        mine = rights.on("/storage", name)
        deletable = []
        for item in storage["backups"]:
            owner = item.get("vmid")
            if owner:
                ok = may(mine, "Datastore.AllocateSpace") and may(
                    rights.on("/vms", owner), "VM.Backup"
                )
            else:
                ok = may(mine, "Datastore.Allocate")
            if ok:
                deletable.append(item)
        result.append(
            {
                "storage": name,
                "type": storage["type"],
                "seen": len(storage["backups"]),
                "deletable": len(deletable),
                "protected": sum(1 for item in deletable if item.get("protected")),
                "guests": sorted({int(item["vmid"]) for item in deletable if item.get("vmid")}),
            }
        )
    return result


# ----------------------------------------------------------------------- report


def examine(api, user):
    notes = []
    version = api.get("/version")
    rights = Rights(api)
    control, unknown = full_control(api, user, rights)
    storages = read_storages(api, notes)
    guests = guest_ways(api, rights, storages)
    if not any(guest["name"] for guest in guests) and rights.on("/vms", UNUSED_ID):
        if "VM.Audit" not in rights.on("/vms", UNUSED_ID):
            notes.append("the account has rights on all guests, but may not list them")
    return {
        "host": api.host,
        "user": user,
        "version": version.get("version"),
        "full_control": control,
        "groups_with_unknown_rights": unknown,
        "guests": guests,
        "backups": backup_reach(rights, storages),
        "notes": notes,
    }


def clean(text):
    """Names come from the server, so keep control characters off the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def show(report):
    lines = [f"{report['user']} on {report['host']} (Proxmox VE {report['version']})", ""]

    def add(ways):
        for step in ways:
            only = f" ({step['only']})" if step.get("only") else ""
            lines.append(f"  - {step['how']}{only}")
            if step["needs"]:
                lines.append(f"      with {', '.join(step['needs'])}")

    control = report["full_control"]
    unknown = report["groups_with_unknown_rights"]
    lines.append(f"Full control of Proxmox: {'YES' if control else 'MAYBE' if unknown else 'no'}")
    add(control)
    if unknown:
        lines.append(f"  - can put a user into these groups: {', '.join(unknown)}")
        lines.append("      this account may not see what they are allowed to do")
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
        lines.append(
            "  " + ", ".join(f"{g['id']} {g['name'] or '(name not visible)'}" for g in members)
        )
        add(json.loads(ways))
    lines.append("")

    backups = report["backups"]
    lines.append(
        f"Backups it can delete: {sum(b['deletable'] for b in backups)}"
        f" of {sum(b['seen'] for b in backups)}"
    )
    for entry in backups:
        if entry["deletable"]:
            lines.append(
                f"  {entry['storage']}: {entry['deletable']}, of guests "
                + ", ".join(map(str, entry["guests"]))
            )
            if entry["protected"]:
                lines.append(
                    f"      {entry['protected']} protected, but it can remove the protection"
                )
            if entry["type"] == "pbs":
                lines.append("      the Proxmox Backup Server has its own rules and may refuse")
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
        host, own_port = parts.hostname, parts.port
    except ValueError:
        host, own_port = None, None
    if not host or parts.scheme != "https":
        raise Failure(f"this is not a host name or address: {text}")
    return host, port or own_port or 8006


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="latchwend",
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
    parser.add_argument(
        "-k", "--insecure", action="store_true", help="accept a certificate that is not trusted"
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)

    if "@" not in args.user:
        parser.error(f"add the realm to the user, for example {args.user}@pve or {args.user}@pam")
    host, port = parse_target(args.target, args.port)
    secret = args.password
    if secret is None:
        what = "Secret of the token" if "!" in args.user else "Password"
        secret = getpass.getpass(f"{what} {args.user}: ")
    api = Api(host, port, args.insecure)
    api.login(args.user, secret, lambda: getpass.getpass("Code from the authenticator app: "))
    try:
        report = examine(api, args.user)
    except Refused as error:
        if error.status == 401:
            raise Failure(f"{host} refused the login of {args.user}") from None
        raise
    print(json.dumps(report, indent=2) if args.json else show(report))


def _run():
    try:
        main()
    except (Failure, Refused) as error:
        sys.exit(f"latchwend: {error}")
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    _run()
