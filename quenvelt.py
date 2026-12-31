#!/usr/bin/env python3
# Copyright (C) 2026 Hungyu Lin
# SPDX-License-Identifier: GPL-3.0-or-later
# Project: https://github.com/Denny-Lin/quenvelt
"""Show how far one Proxmox VE account or API token can reach.

It logs in with the account you give it, reads the permissions and answers three
questions: can this account get full control of Proxmox, which guests can it take
over, and which backups can it delete. It only reads and changes nothing.
"""

# This version has known gaps, marked with "Known gap" below. They are left out on purpose for now,
# so if it finds nothing, that is no proof that there is nothing. See docs/ways.md.

import argparse
import collections
import contextlib
import copy
import datetime
import errno
import functools
import getpass
import hashlib
import http.client
import itertools
import json
import os
import random
import re
import socket
import ssl
import sys
import threading
import time
import urllib.parse

__version__ = "0.2.0"

AGENT = "VM.GuestAgent."
# What the guest agent can do, and which of its commands that takes. The first one is both of
# the next two.
AGENT_DOES = (
    ("run commands or set a password as root or SYSTEM", {"exec", "set-user-password"}),
    ("run commands as root or SYSTEM", {"exec"}),
    ("set a password for root or an administrator", {"set-user-password"}),
    ("write any file as root or SYSTEM", {"file-open", "file-write", "file-close"}),
    ("read any file", {"file-open", "file-read"}),
)
PATIENCE = 60  # seconds that it waits in total for guest agents
PAUSE = 3  # seconds until it asks again if the server goes away after an answer
# The package that brought a rule, and the first release of Proxmox VE that needs this version.
Rule = collections.namedtuple("Rule", "package version release")
OPENID_GROUPS = Rule("libpve-access-control", "8.2.1", (8, 4, 19))
RESTORE_SETS_PASSWORD = Rule("pve-container", "6.1.16", (9, 2, 31))
FOREIGN_TOKENS_REFUSED = Rule("libpve-access-control", "9.2.1", (9, 2, 31))
OLD_PACKAGE = "libpve-access-control older than 9.2.1"
NETWORK_ENTRIES = Rule("libpve-access-control", "9.2.3", (9, 2, 34))  # see DELEGATES
NO_LINUX_PASSWORDS = Rule("libpve-access-control", "9.2.4", (10,))
CLOUD_INIT_HAS_ITS_OWN_RIGHT = Rule("qemu-server", "9.2.11", (9, 2, 29))
# From then on, a migration to another cluster needs more, and a restore over a guest needs a right
# on this guest, not only on a pool.
STRICTER = {
    "qemu": Rule("qemu-server", "9.2.13", (9, 2, 29)),
    "lxc": Rule("pve-container", "6.1.15", (9, 2, 31)),
}
# To create or restore a guest and start it in one step takes VM.PowerMgmt from then on.
STARTS_WITH_A_RIGHT = {
    "qemu": Rule("qemu-server", "9.1.10", (9, 1, 13)),
    "lxc": Rule("pve-container", "6.1.12", (9, 2, 31)),
}
STARTS_AGAIN = {  # but going back to a snapshot does not, if the guest runs before and after it
    "qemu": Rule("qemu-server", "9.2.16", (9, 2, 29)),
    "lxc": Rule("pve-container", "6.1.21", (9, 2, 31)),
}
# What a way into a virtual machine changes with one of these alone counts at once, while it runs:
# the settings for cloud-init and the medium in a drive.
CHANGE_AT_ONCE = {"VM.Config.Cloudinit"}, {"VM.Config.Network"}, {"VM.Config.CDROM"}
KNOWS_GUESTS = {  # no restore over another guest without allow-identity-mismatch
    "qemu": Rule("qemu-server", "9.2.21", (9, 2, 33)),
    "lxc": Rule("pve-container", "6.1.25", (9, 2, 33)),
}
KEEPS_IDENTITY = (9, 2, 33)  # the server only sends such a guest to a node of this version
NEW_ONES_UNPRIVILEGED = Rule("pve-container", "6.0.6", (9, 1, 12))
CPU_HAS_A_RIGHT = Rule("qemu-server", "9.1.15", (9, 2, 29))  # also when somebody clones the guest
# A trunk without a tag has VLAN 1 as well, and a network that is about to change counts twice.
NETWORKS_NEED_MORE = Rule("libpve-guest-common-perl", "6.0.16", (10,))
KEEPS_OWNERS = Rule("pve-container", "6.1.6", (9, 1, 12))  # a disk with owners of its own
START_COMMAND = Rule("pve-container", "6.0.15", (9, 1, 12))
# Before that, a restore over a container fails if the server cannot delete its old disks.
SKIPS_OLD_DISKS = Rule("pve-container", "6.1.11", (9, 2, 31))
CARD_WITHOUT_BRIDGE = {
    "qemu": Rule("qemu-server", "9.0.25", (9, 0, 12)),
    "lxc": Rule("pve-container", "6.0.14", (9, 1, 12)),
}
NO_TEMPLATE_AGAIN = Rule("qemu-server", "9.2.25", (10,))
NO_TAR_FILES = Rule("qemu-server", "9.2.25", (10,))  # old backups of virtual machines
PROTECTED_DISKS_STAY = {
    "qemu": Rule("qemu-server", "9.2.14", (9, 2, 29)),
    "lxc": Rule("pve-container", "6.1.16", (9, 2, 31)),
}
NO_NEW_DISKS = {"iscsi", "iscsidirect", "nvmeof"}  # storages that only have those of their server
# Storages where the disk of a template can still be written to. For containers, Proxmox mounts it
# read-only everywhere, except the folders of ZFS.
TEMPLATES_STAY_WRITABLE = {"qemu": {"zfspool", "zfs", "rbd"}, "lxc": {"zfspool"}}
FOLDERS_OF_A_SERVER = {"nfs", "cifs", "cephfs", "glusterfs"}  # these may ignore that it is fixed
FOLDERS = {"dir", "btrfs", *FOLDERS_OF_A_SERVER}
# Storages with snapshots of every disk. Folders only have them of a disk in the format qcow2.
SNAPSHOTS = {"zfspool", "zfs", "rbd", "lvmthin", "btrfs"}
SNAPSHOTS_OF_FILES = {"lvm", *FOLDERS} - SNAPSHOTS
NO_SNAPSHOTS = {*NO_NEW_DISKS, "esxi"}
ONLY_THE_NEWEST = {"zfspool", "zfs", "lvm"}  # a guest cannot go back to an older one there
SHARED_FOLDERS = (8, 4)  # the first version that lets a virtual machine open a folder of its node
# It takes the first of these for a folder, and the others if some settings are in the way.
# Before, such a machine only starts if its settings have a plain number as the size of its memory
# and not "current=2048", or with NUMA.
SHARES_WITHOUT_SIZE = Rule("qemu-server", "9.2.16", (9, 2, 29))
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
    "VM.Config.CPU",
    "VM.Config.Cloudinit",
    "VM.Config.Disk",
    "VM.Config.HWType",
    "VM.Config.Memory",
    "VM.Config.Network",
    "VM.Config.Options",
    "VM.Console",
    "VM.PowerMgmt",
}
COPIES = {"VM.Allocate", "VM.Backup", "VM.Clone", "VM.Migrate"}
LATER = "after its next restart"
TAKE_OUT = "take out its CD"
NO_CUSTOM = "delete its setting cicustom"
WORKS = "once storage {} works on node {}"
FOR_DISKS = "once storage {} is for disks of virtual machines again"
FOR_CONTAINERS = "once storage {} is for disks of containers again"
GIVES_ITSELF = "give itself every right on it"
SEVERAL = re.compile(" and (?=(?:if|once|after|with) )")  # between two conditions
RESTORE = "restore its backup"
TOO_MANY = "there are more changes of roles, groups and users than it tried"
BOOT_SHELL = "start a root shell from its boot menu"
ATTACHED_CD = "start it from an attached CD and open its disk"
DRIVES = {"VM.Config.CDROM", "VM.Config.Disk"}  # to put in a CD or image, or add a drive
DRIVE = r"(scsi|sata|ide|virtio)\d+"  # the settings of a virtual machine for its disks and CDs
# All settings with a volume of the guest. In others, such as the notes, it is only text.
VOLUME = rf"{DRIVE}|(efidisk|tpmstate|mp|unused)\d+|rootfs|vmstate"
COPIES_SNAPSHOTS = "if its storage can copy a snapshot"
TAKES_SNAPSHOTS = "if its storage can take snapshots"
NOTHING_IN_THE_WAY = "if no newer snapshot of its disks is in the way"
# A node logs in to a Proxmox Backup Server with a user or token of that server, which may not do
# everything there. That it lists a backup does not mean that it can read it.
SERVER_KEEPS = "if the backup server lets the node make backups"
SERVER_READS = "if the backup server lets the node read it"
KNOWS_BACKUP = "if it knows the name of a backup"
KNOWS_OTHER = "if it knows the name of another backup"
KNOWS_POOL = "if it knows the name of a pool"
# Who has this right on such a path may give others what it has there itself, or take it away.
DELEGATES = {
    "/pool/": "Pool.Allocate",
    "/sdn/": "SDN.Allocate",
    "/storage/": "Datastore.Allocate",
    "/vms/": "VM.Allocate",
}
REALM = re.compile(r"[A-Za-z][A-Za-z0-9.\-_]{1,31}")
HIDDEN = "not-listed"  # the name for a zone that the account may not list
BRIDGE = "if {} {} of the node and not a network of a zone"
WAITS = "if no change of the network {} waits to be applied"
IN_ZONE = "if the network {} is in the zone {}"
STILL = "if the {} is still there"  # when only a permission names it
APPLIED = "once the waiting change of the network {} is applied"
NO_DENIAL = "if no entry on /vms takes its rights away"
DENYING_POOL = "if {} is in no pool that takes these rights away"
UNUSED = f"unused-{random.randrange(10**12)}"  # a name that no pool has
OVER_SSH = "if you can reach it with SSH"
NO_SECOND_FACTOR = "if {} has no second factor"
PAST_SECOND_FACTOR = "if it gets past the second factor of {}"
NOT_SWITCHED_OFF = "if the account {} is still there and not switched off"
STILL_THERE = "if the account {} is still there"
UNSEEN = "its settings could not be read"
BLIND = "the account may copy or move it, but not read its settings"
LATER_UNREAD = "changes that wait for the next restart could not be read"
NOTHING_WAITS = "if no waiting change of {} prevents it"
BACKUP_UNREAD = "a backup of it could not be read"
SOME_VLANS = 50  # it asks for the rights on each of them if a trunk has no more than this
MANY_VLANS = 500  # or than this, if it does not see all permissions
ALTERNATIVES = 5000  # how many places of PCI devices it tries, see all_taken
POOL_LEVELS = 3  # a pool can be in another one, up to this
OLDER = 5  # how many older backups of a guest it reads in every storage, to find a better way
OLDER_IN_ALL = 500  # and how many of all guests
ENCRYPTED = "if its disk is not encrypted"
FOLDER = re.compile(r"[:/]((subvol|basevol)-[^/]*|[^/]*\.subvol)$")  # a disk that is a folder
OWN_SYSTEM = re.compile(r"start it from (another CD|that)\b")  # an image that it brought
LOSES = "which loses everything newer"  # of a guest that goes back to an old snapshot
CLOUD_INIT = "if cloud-init is installed in it"  # which its drive does not say
CLOUDBASE = "if Cloudbase-Init is installed in it"  # the same for Windows
SMALL = 4 << 20  # the settings of the firmware need no larger disk than this
FIRMWARE = "if it is not just for the settings of the firmware"
UNREAD = "if its settings, which could not be read, neither prevent it nor need another right"
SAME = "if the backup, which could not be read, has the same settings"
NOT_CHANGED = "if it still has the settings of its last backup"  # when it may not see the guest
SAME_AS_NOW = "if the snapshot, which could not be read, has the same settings as the guest now"
# The settings with which somebody with few rights gets furthest.
MOST_OPEN = {
    "qemu": {
        "agent": 1, "ostype": "l26", "ide2": "x:vm-1-cloudinit,media=cdrom",
        "ide3": "none,media=cdrom", "boot": "order=ide3",
    },
    "lxc": {"cmode": "shell"},
}
# Where a copy comes from. The settings of a backup may be others than those of the guest.
# With snapshots, it stands for those that the guest has, which have their own settings as well.
# The last one is False for a restore that refuses other settings.
Source = collections.namedtuple(
    "Source", "how needs only nodes restored storage snapshots options",
    defaults=[None, False, True],
)
# Where a copy can go: the words for it, its name, the rights on it once it is there, what it takes
# to make it, a condition, if a guest has to be stopped first, and the rights while it is made.
Place = collections.namedtuple("Place", "words name rights needs known stop during number",
                               defaults=[None])
# Rights on a copy, those used before it exists in its destination, the condition, and
# the rights on a later clone. inline starts a restore before its pool rights change.
Opening = collections.namedtuple("Opening", "inside more only final inline", defaults=[None, False])
# A guest that opens the disks of others: the privileges on it, what else it takes to get in, a
# condition, for a container see users_of, all privileges on it, the settings if it is a new guest
# or if the way into it changed them, if it did so, see plug, and this way. number keeps
# its fixed destination separate from the source named in the description.
Machine = collections.namedtuple(
    "Machine",
    "name kind node rights more only users mine config changed plug how after placed number",
    defaults=[False, ("", (), None, False), "", None, {}, None],
)
DISKS_OF = {"lxc": ("rootdir", "ct-vol"), "qemu": ("images", "vm-vol")}  # see storages_for
UNSURE_NODES = 9  # it looks if one of them is enough if no more of them hide their version
TWICE = re.compile(  # a condition that a later one says more precisely
    r"^if (node \S+|the server) runs Proxmox VE 9 and (?=.*\bif \1 runs Proxmox VE 9\.)|"
    r"^if (?:(?:and |or )?node \S+ )+runs? Proxmox VE 8 and (?=.*\bif this node has version 8)"
)
# What a way has only for the program: if it leads into a copy, this copy as a machine, the settings
# that the guest has afterwards, None if nobody knows them, if it is only there for the disks of
# other guests, as there is a better one, and once it is in another pool, the rights on the guest,
# and those that come from the pool with their path. boot holds the settings used by a start
# or reset, which can differ from the current settings if changes are waiting.
INSIDE = ("copy", "machine", "then", "spare", "after", "boot")
DISK_ELSEWHERE = (
    "it can start the disk of another guest, or a copy of it, as a new guest, but whether it can "
    "open the disk of this one there was not looked into"
)
STARTS_A_DISK = re.compile(r"\bstart (a copy of )?its disk\b")  # as a new guest, see disk_ways
# A disk: where it is in the settings, the volume, the node with it, the kind of its guest, if it
# is not in use, for a container see root_of, and if it is so small that it may be for the firmware.
Disk = collections.namedtuple(
    "Disk", "name volume node kind idle root small", defaults=[False, None, False]
)
# The users and groups in an unprivileged container start with this one on the node.
USERS = (("u", 0, 100000, 65536), ("g", 0, 100000, 65536))
# A file among the backups without the name of a guest. Only a right on the storage counts.
RENAMED = re.compile(r":backup/(?!vzdump-(openvz|lxc|qemu)-\d+-.)")


class Failure(Exception):
    """An error the user can do something about."""


class NoAnswer(Failure):
    """The server cannot be reached, or stopped in the middle."""

    status, body = 0, ""  # as in Refused, but the server did not say anything


class NoData(NoAnswer):
    """The server answered one request, but without any data."""


class Refused(Exception):
    """The server answered one request with an error."""

    def __init__(self, status, reason, body="", path=None):
        super().__init__(f"{status} {reason}")
        self.status = status
        self.body = body  # may say more about the reason
        self.path = path


def order(version):
    """A key that sorts the versions of packages as Debian does."""

    def part(text):
        key = []
        for letters, digits in re.findall(r"(\D*)(\d*)", text):
            # A tilde comes before the end, the end before letters, and those before the rest.
            key += [-1 if c == "~" else ord(c) + 256 * (not c.isalpha()) for c in letters]
            key += [0, int(digits or 0)]
        return functools.cmp_to_key(compare)(key)

    def compare(one, other):
        # Behind the end, there is only zero, so 9.2 and 9.2-0 are the same.
        pairs = itertools.zip_longest(one, other, fillvalue=0)
        return next((a - b for a, b in pairs if a != b), 0)

    epoch, _, rest = version.rpartition(":")
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return int(epoch or 0), part(upstream), part(revision)


def newer(packages, rule):
    """Do these packages have the rule? None if the one that counts is missing."""
    found = packages.get(rule.package)
    return order(found) >= order(rule.version) if found else None


class Release(tuple):
    """The version of Proxmox VE on a node, such as (9, 3, 1)."""

    def __new__(cls, text, packages=dict, others=dict):
        """packages is a function that returns the versions of the packages on this node.

        If they are not visible, others returns those of the nodes that it could be, by name.
        """
        if isinstance(text, cls):
            return text
        parts = [int(part) for part in re.findall(r"\d+", str(text))[:3]]
        self = super().__new__(cls, parts or (9,))
        self.known = bool(parts)
        self.read, self.seen = packages, None
        self.others, self.near = others, None
        return self

    def has(self, rule):
        """True or False, or None if the server does not show how old the package is.

        No version 8 has the rules of version 9. But if the version is a guess, the packages count.
        """
        if self.known and self >= rule.release:
            return True
        old = self < (min(9, *rule.release[:1]),)
        if self.seen is None and not (old and self.known):
            self.seen = self.read()
        if old and (self.known or newer(self.seen, rule) is None):
            return False
        if self.near is None and not self.seen:
            self.near = self.others()
        every = {newer(there, rule) for there in (self.near or {"": self.seen}).values()}
        return every.pop() if len(every) == 1 else None

    def only_on(self, rule, new):
        """Another node of the cluster that is known to have this rule or not, as a condition."""
        near = self.near or {}
        fits = [node for node in near if newer(near[node], rule) is new]
        return f"if it connects to node {fits[0]}" if fits else None

    def since(self, rule):
        """The condition for something that only works from this version on."""
        if self.has(rule):
            return None
        return self.only_on(rule, True) or f"with {rule.package} {rule.version} or later"

    def before(self, rule):
        """The condition for something that only works before this version."""
        if self.has(rule) is False:
            return None
        return self.only_on(rule, False) or f"with {rule.package} older than {rule.version}"

    def either(self, rule, old, new, rights):
        """The privileges in a list, and a condition, if a rule asks for another one than before.

        If nobody knows which one counts, it is best to hold both.
        """
        if self.has(rule) is None and {old, new} <= set(rights):
            return [old, new], None
        if self.has(rule) or (self.has(rule) is None and new in rights):
            return [new], self.since(rule)
        return [old], self.before(rule)


def token_of(user):
    """The last part of an API token such as bob@pve!backup, or an empty text."""
    return user.rpartition("@")[2].partition("!")[2]


def user_of(user):
    """The user of an API token, or this user. The name of a user can have a ! as well."""
    token = token_of(user)
    return user[: -len(token) - 1] if token else user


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
        self.answered = False  # did the last question get an answer?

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
        try:
            query = urllib.parse.urlencode(params or {})
        except UnicodeEncodeError:
            what = "the user name or the password has a character that is not text"
            raise Failure(what) from None
        url, body, headers = "/api2/json" + path, None, dict(self.headers)
        if method == "GET":
            url += "?" + query if query else ""
        else:
            body = query
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        for attempt in (1, 2, 3):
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
                self.answered = True
                break
            except ssl.SSLCertVerificationError as error:
                found = self._fingerprint()
                raise Failure(
                    f"the certificate of {self.host} is not trusted ({error.verify_message}).\n"
                    "Proxmox makes its own certificate, so this is common. To see the right\n"
                    "fingerprint, open the node in the web interface, then System, Certificates,\n"
                    "and view pveproxy-ssl.pem, or pve-ssl.pem if there is no such file. If it is\n"
                    "this one, add\n"
                    f"--fingerprint {found}\n"
                    "With -k, any certificate is accepted, also that of somebody in between."
                ) from None
            except (http.client.HTTPException, OSError) as error:
                self.connection.close()
                self.connection = None
                # The server closes idle connections, so an old one gets a second try.
                # After an update, the web server of the node starts again while this runs.
                # Before Python 3.10, a timeout of the socket is not a TimeoutError.
                late = isinstance(error, (TimeoutError, socket.timeout))
                again = self.answered and method == "GET" if fresh else attempt == 1
                if late or attempt == 3 or not again:
                    self.answered = False
                    raise self._no_answer(error) from None
                if fresh:
                    time.sleep(PAUSE)
        if answer.status != 200:
            raise Refused(answer.status, answer.reason, text.decode("utf-8", "replace"), path)
        try:
            data = json.loads(text)["data"]
        except (ValueError, KeyError, TypeError, RecursionError):
            data = None
        else:
            if data is None and method == "GET":
                raise NoData(f"{self.host} port {self.port} sent an empty answer for {path}")
        if data is None:
            asked = f" when asked for {path}" if method == "GET" else ""
            raise Failure(f"{self.host} port {self.port} did not answer like Proxmox VE{asked}")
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
            if not secret:
                raise Failure("the secret of the token is empty")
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
                        "password": "totp:" + "".join(ask_code().split()),
                    },
                )
        except Refused as error:
            if error.status == 401:
                raise Failure(f"{self.host} refused the login of {user}") from None
            raise
        self.headers["Cookie"] = "PVEAuthCookie=" + urllib.parse.quote(data["ticket"], safe="")
        return data.get("username") or user


class Memory:
    """Asks the server every question only once."""

    # Lists that come in another order every time. The report has to be the same each time.
    SHUFFLED = {f"/access/{name}" for name in ("acl", "domains", "groups", "users")}

    def __init__(self, api):
        self.api, self.host, self.known = api, api.host, {}

    def get(self, where, **params):
        question = (where, *sorted(params.items()))
        if question not in self.known:
            try:
                answer = self.api.get(where, **params)
                if where in self.SHUFFLED and isinstance(answer, list):
                    answer = sorted(answer, key=lambda item: json.dumps(item, sort_keys=True))
                self.known[question] = answer, None
            except (Refused, NoAnswer) as error:
                self.known[question] = None, error
        answer, error = self.known[question]
        if error:
            raise error
        return answer


class Held(set):
    """The rights on a path."""

    lent = {}  # those that it only has on a path above, but can give itself here, and that path


class Rights:
    """What the account may do on a path, as the server itself works it out."""

    world = who = None  # all permissions, if the account may see them
    now = None  # after a change, the rights that the account has now
    MEMBER = re.compile(r"/(vms/\d+|storage/[^/]+|sdn/zones/[^/]+/[^/]+(/\d+)?)")  # of a pool

    def __init__(self, api):
        self.api = api
        own = api.get("/access/permissions")  # the value of a right says if it is propagated
        self.stays = {}  # what it has on a path, but not below
        for path, privs in own.items():
            names = ["Permissions.Modify"] + ["Sys.Modify"] * (path == "/access")
            self.stays[path] = {name for name in names if str(privs.get(name, 1)) == "0"}
        self.entries = {path: set(privs) for path, privs in own.items()}
        # Those that are propagated, so that they do not come from a pool
        self.lasting = {path: {n for n in privs if is_on(privs[n])} for path, privs in own.items()}
        self.known, self.unused = {}, {}  # what ask found, and see below
        self.vague = {}  # paths where nobody can tell if it can use a right above, and that one
        self.doubts = {}  # all paths where an entry could prevent that, for each of these
        self.held_by = {}  # the hidden groups that may be the reason, and if a pool may be one
        self.trusts = ()  # those of them where it takes for granted that it can
        self.members = None  # the pools of every path, if it does not see the permissions

    def plain(self, path):
        """The rights on a path as the server says it, without what the account can change."""
        if path in self.entries:
            return self.entries[path]
        return set(self.api.get("/access/permissions", path=path).get(path) or {})

    def ask(self, path, there=None):
        """The rights on a path. After a change, there has those of now if they are known."""
        if path not in self.known:
            if self.now and path not in self.entries and self.MEMBER.fullmatch(path):
                there = self.now.plain(path) if there is None else there
                self.now.world.check(self.now.who, path, there)
            self.known[path] = self.answer(path)
        return self.known[path]

    def answer(self, path):
        found, lent = Held(self.plain(path)), {}
        # Whoever may change the entries above can make one that is propagated down to here.
        # With Sys.Modify on /access, it can give itself this right first. What is in a pool also
        # gets what goes down to that pool.
        ends = [path]
        if self.MEMBER.fullmatch(path) and any(map(self.stays.get, self.above_pools())):
            ends += [f"/pool/{name}" for name in sorted(self.pools_of(path))]
        for end in ends:
            above = end.rpartition("/")[0]
            while above:
                more = self.stays.get(above, set()) - found
                if more and self.goes_down(above, path, end):
                    found |= more
                    lent.update(dict.fromkeys(more, above))
                above = above.rpartition("/")[0]
        found.lent = lent
        return found

    def above_pools(self):
        """The paths of and above pools that the server has listed."""
        return [path for path in self.entries if f"{path}/".startswith("/pool/")]

    def pools_of(self, path):
        """The pools that it can see this in."""
        if self.world:
            self.compare(path)
            return self.world.pools_of(path)
        if self.members is None:
            self.members = read_pools(self.api)[0]
        return self.members.get(path, ())

    def compare(self, path):
        """See if a pool that the account does not see changes the rights here."""
        if not self.now and self.MEMBER.fullmatch(path) and path not in self.unused.values():
            self.world.check(self.who, path, set(self.plain(path)))

    def unsure(self, path, name="it", uses=None):
        """The condition if a pool that the account does not see may take the rights here away.

        This only matters after a change. The server knows the rights of now. uses are the only
        ones that matter, if not all of them do.
        """
        if not self.now or not self.ask(path):
            return None
        pools = self.world.denying(self.who, path, uses)
        if not pools:
            return None
        if None in pools:
            return DENYING_POOL.format(name)
        inside = [pool.removesuffix(f"/{UNUSED}") for pool in pools if pool.endswith(UNUSED)]
        pools = [pool for pool in pools if not pool.endswith(UNUSED)]
        where = [f"in the pool {' or '.join(pools)}"] if pools else []
        where += [f"in a pool below {' or '.join(inside)}"] if inside else []
        return f"if {name} is not {' or '.join(where)}"

    def goes_down(self, above, path, end=None):
        """Does an entry that it makes on a path above count here? end is the path itself, or a
        pool that has it. If nobody can tell, the answer is no, and vague keeps the path.
        """
        end, unsure = end or path, []
        if self.world:
            self.compare(path)
            after = self.world.with_entry(self.who, above)
            if "Permissions.Modify" not in after.privs(self.who, path):
                return False
            pool = not self.now and bool(after.denying(self.who, path))
            unsure += [path] if pool else []
            if not self.now:
                parts = path.split("/")
                between = ["/".join(parts[:n]) for n in range(above.count("/") + 2, len(parts) + 1)]
                hold = {n for there in between for n in after.may_count(self.who, there)}
                self.held_by[path] = hold, pool
                if hold:
                    unsure = [path]
        else:
            parts = end[len(above) + 1 :].split("/")
            for number in range(1, len(parts) + 1):
                there = "/".join([above, *parts[:number]])
                beaten = self.beaten(there, there == end)
                if beaten:
                    return False
                unsure += [there] if beaten is None else []
            if end != path and not self.plain(path):  # something may take all rights away here
                if self.plain(self.beside(path.rpartition("/")[0])):
                    return False
                unsure.append(path)
        self.vague.update(dict.fromkeys(unsure, above))
        self.doubts.update((there, unsure[: number + 1]) for number, there in enumerate(unsure))
        return all(there in self.trusts for there in unsure)

    def beaten(self, path, last):
        """Does an entry of its own on this path take away what comes from above?

        It does not see the entries. But the server lists every path with an entry, also with one
        of somebody else, and what is in a pool, if the account has a right there. So an entry is
        its own if it has other rights there than next to it, unless they come from a pool. If it
        has the same or none at all, nobody can tell, and this returns None. If this path is not
        the last one, only what is propagated further down matters.
        """
        if path in self.unused.values():
            return False
        others = self.plain(self.beside(path.rpartition("/")[0]))
        asked = path if last else self.beside(path)
        mine, known = self.plain(asked), set(others)
        if self.MEMBER.fullmatch(asked):
            pools = [there for there in self.entries if there.startswith("/pool/")]
            for there in [*pools, self.beside("/pool")]:
                known |= self.plain(there) if self.plain(there) <= mine else set()
        if mine != known:
            return True
        return None if path in self.entries or not mine else False

    def may_get(self, path):
        """By which right above it could give itself every one on a guest, and the condition."""
        above = self.vague.get(path)
        if not above:
            return None, None
        there = f"on {' or '.join(self.doubts[path])}"
        return f"Permissions.Modify on {above}", self.unless(self.may_deny(path), there, path)

    def may_deny(self, path):
        """Could a pool take away what it gives itself here? If so, it has no rights there now."""
        if self.world:
            return self.held_by.get(path, ((), False))[1]
        return bool(self.MEMBER.fullmatch(path)) and not self.plain(path)

    def unless(self, denied, there, *paths):
        """The condition for a right from above, see goes_down. denied is what may_deny says."""
        entry = [] if self.world else [f"it and its groups have no entry {there}"]
        hold = {name for path in paths for name in self.held_by.get(path, ((), False))[0]}
        entry += [not_in(user_of(self.who), hold)] if hold else []
        return f"if {' and '.join(entry + ['no pool takes these rights away'] * denied)}"

    def may_give(self, *paths):
        """What the report says about paths of which nobody can tell, if it has rights above."""
        groups = {}
        for path in sorted(path for path in paths if path in self.vague):
            groups.setdefault((self.vague[path], self.may_deny(path)), []).append(path)
        for (above, denied), some in sorted(groups.items()):
            more = f" and {len(some) - SHOWN} more" if len(some) > SHOWN else ""
            others = {there for path in some for there in self.doubts[path]} - set(some)
            there = [*sorted(others), some[0] if len(some) == 1 else "these paths"]
            there = f"on {' or '.join(there)}"
            yield (
                f"it can give itself every right on {', '.join(some[:SHOWN])}{more} with "
                f"{min(self.stays[above])} on {above}, {self.unless(denied, there, *some)}"
            )

    def pools_to_see(self):
        """What it may give itself in pools without seeing what is in them, in words."""
        for above in sorted(path for path in self.above_pools() if self.stays[path]):
            # It sees all others in there, or has an entry of its own on them, which stays.
            if above.count("/") <= POOL_LEVELS and "Pool.Audit" not in self.below(above):
                yield (
                    f"it can give itself every right on what is in the pools under {above} with "
                    f"Permissions.Modify on {above}, but may not see what that is"
                )

    def on(self, kind, name):
        """The rights on something that the server has listed, such as ("/vms", 100).

        The first answer of the server has every path with an entry of its own, unless the
        account has no rights there, and then it is not listed either. All others under the
        same parent have the same rights, so one question covers them.
        """
        path = f"{kind}/{name}"
        if self.now:
            now = self.now
            return self.ask(path, now.plain(path if path in now.entries else now.beside(kind)))
        if path in self.entries:
            return self.ask(path)
        return self.known.setdefault(path, self.below(kind))

    def below(self, kind):
        """The rights on everything under this path that has no entry of its own."""
        return self.ask(self.beside(kind))

    def beside(self, kind):
        """A path under this one that nobody uses.

        It is another one every time, because any fixed name could have an entry, and the server
        does not say so if that takes all rights away.
        """
        if self.now:  # the same one, so that it asks the server only once
            return self.now.beside(kind)
        if kind not in self.unused:
            unused = f"unused-{random.randrange(10**12)}"
            if kind == "/vms":
                unused = random.randrange(9 * 10**8, 10**9)
            elif kind.startswith("/sdn/"):
                unused = random.randrange(4095, 10**4)  # too high for a VLAN
            self.unused[kind] = f"{kind}/{unused}"
        return self.unused[kind]

    def of_guest(self, number, listed):
        return self.on("/vms", number) if listed else self.ask(f"/vms/{number}")

    def in_pool(self, there, name=None, guest=None):
        """The rights on a guest once it is in a pool and in no other.

        there are those on the pool, and name is None if this pool is a new one. Without a
        guest, it is a new one as well.
        """
        others = self.below("/vms")
        if self.world is None:
            mine = guest["mine"] if guest else others
            if guest and guest.get("pool"):  # it loses those of the pool where it is now
                stays = self.lasting.get(f"/vms/{guest['vmid']}", set())
                mine = mine & stays | mine - self.ask(f"/pool/{guest['pool']}")
            return there | mine
        number = guest["vmid"] if guest else random.randrange(9 * 10**8, 10**9)
        pools = {name or f"unused-{random.randrange(10**12)}"}
        found = set(self.world.privs(self.who, f"/vms/{number}", pools))
        # What it gives itself above counts here too, unless a deeper entry hides it.
        for rights in (there, others):
            above = getattr(rights, "lent", {}).get("Permissions.Modify")
            after = above and self.world.with_entry(self.who, above)
            if after and "Permissions.Modify" in after.privs(self.who, f"/vms/{number}", pools):
                found.add("Permissions.Modify")
        return found


class World:
    """Who may do what, worked out from the list of all permissions as Proxmox VE does it.

    So it can also tell what an account may do after a change that was never made.
    """

    # The server always says what the account may do on these.
    TOP = ("/", "/access", "/access/groups", "/nodes", "/pool", "/sdn", "/storage", "/vms")

    def __init__(
        self, acl, roles, groups, limited=None, pools=None, built_in=(), names=(), gone=(),
        absent=()
    ):
        self.acl = {}  # the entries on every path, such as {("user", "bob@pve"): {role: 1}}
        for entry in acl:
            here = self.acl.setdefault(entry["path"], {})
            owner = here.setdefault((entry["type"], entry["ugid"]), {})
            owner[entry["roleid"]] = is_on(entry.get("propagate"))
        self.roles = roles  # the privileges in every role
        self.groups = groups  # the users in every group
        self.limited = limited or {}  # tokens, and if they have rights of their own
        self.pools = pools or {}  # the pools of a path such as /vms/100
        self.names = names  # of all pools that it can see
        self.absent = absent  # those that only have an entry, as it could see them otherwise
        self.maybe_in = {}  # the other pools that a path may be in, None for one without a name
        self.guessed = {}  # the pools that check knew before it added one that fits, by path
        self.also_in = {}  # those that a path may be in besides this one
        self.wrong = set()  # paths with less than this says, for a reason that it does not see
        self.first = None  # the permissions of now, before any change
        self.open_token = False  # it does not know if the token that asks has limits
        self.unseen = set()  # groups with members that it may not see
        self.unread = set()  # pools with members that could not be read
        self.settled = set()  # users that it took out of all groups but those that it knows
        self.doubtful = set()  # groups that may only have permissions left
        self.built_in = built_in  # the roles that nobody can change
        self.gone = frozenset(gone)  # groups and users that only have permissions left
        self.of, self.denied = {}, {}  # what owners and is_denied have found out before

    @staticmethod
    def paths_of(member):
        """The paths that get the rights of a pool with this member."""
        if member.get("type") == "storage":
            return [f"/storage/{member['storage']}"]
        if member.get("type") == "network":  # such as vnet/zone/name, or with /5 or /* behind it
            path = "/sdn/zones/" + member["network"].partition("/")[2]
            return [path, path[:-2]] if path.endswith("/*") else [path]
        return [f"/vms/{member['vmid']}"]

    def changed(self, **more):
        """The same with another acl, roles, groups or pools."""
        other = copy.copy(self)
        other.__dict__.update(more, of={}, denied={})
        return other

    def if_there(self, names):
        """The condition for groups that it only knows from permissions, which can stay."""
        some = [name for name in names if name in self.doubtful and not self.groups.get(name)]
        return f"if {named('group', some)} still exist{'s' * (len(some) == 1)}" if some else None

    def with_entry(self, who, path):
        """The same after this account has given itself every right on a path."""
        token = token_of(who)
        here = {("user", user_of(who)): {"Administrator": True}}
        if token:
            here["token", who] = {"Administrator": True}
        return self.changed(acl={**self.acl, path: {**self.acl.get(path, {}), **here}})

    def can_control(self, who):
        """Can a root grant reach every known path, including deeper overrides?"""
        if who == "root@pam":
            return True
        if "Permissions.Modify" not in self.privs(who, "/") or self.wrong:
            return False
        after = self.with_entry(who, "/")
        paths = after.paths() | after.tops()
        for path in sorted(paths, key=lambda path: (path.count("/"), path)):
            if "Permissions.Modify" not in after.privs(who, path):
                return False
            after = after.with_entry(who, path)
        return all("Permissions.Modify" in after.privs(who, path) for path in after.sample())

    def without_group(self, name):
        """Deleting a group also removes its permissions, but leaves its users in place."""
        acl = {path: {owner: here[owner] for owner in here if owner != ("group", name)}
               for path, here in self.acl.items()}
        return self.changed(acl=acl, groups={**self.groups, name: set()},
                            gone=self.gone | {("group", name)})

    def owners(self, who, groups=None):
        """The entries that count for an account: its own, and those of its groups."""
        if groups is None:
            if who not in self.of:
                self.of[who] = [name for name, users in self.groups.items() if who in users]
            groups = self.of[who]
        return {("token" if token_of(who) else "user", who)}, {("group", name) for name in groups}

    def roles_on(self, who, path, groups=None, conservative=False):
        """The roles of an account on a path, and if they are propagated. Not those of pools.

        groups replaces the groups that it is in.
        """
        own, groups = self.owners(who, groups)
        found, parts = {}, path.split("/")[1:] if path != "/" else []
        for end in range(len(parts) + 1):
            here = self.acl.get("/" + "/".join(parts[:end]), {})
            # An entry of its own beats those of its groups, and a deeper one those above it.
            for owners in (own, groups):
                new = {}
                for owner in owners & set(here):
                    for role, stays in here[owner].items():
                        if stays or end == len(parts):
                            new[role] = (new.get(role, True) and stays if conservative
                                         else new.get(role) or stays)
                if new:
                    found = new
                    break
        return {"NoAccess": False} if "NoAccess" in found else found

    def privs(self, who, path, pools=None, delegation=False):
        """The privileges on a path, and if they are propagated. pools replaces its pools."""
        if who == "root@pam":
            return dict.fromkeys(self.roles["Administrator"], True)
        if path in self.wrong:
            return {}
        token, more = token_of(who), None
        if token:
            more = self.privs(user_of(who), path, pools, delegation=delegation)
            if not self.limited.get(who, True):
                return more
        pools = self.pools_of(path) if pools is None else pools
        roles, others = self.roles_on(who, path, conservative=delegation), {}
        for name in pools:
            name = UNUSED if name is None else name
            others.update(self.roles_on(who, f"/pool/{name}", conservative=delegation))
        if "NoAccess" not in roles:
            roles = {**dict.fromkeys(others, False), **roles}
        found = {}
        if "NoAccess" not in roles:
            for role, stays in roles.items():
                for name in self.roles.get(role, ()):
                    found[name] = found.get(name) or stays
        if more is None:
            return found
        return {name: found[name] and more[name] for name in found if name in more}

    def of_roles(self, names):
        """All privileges in some roles."""
        return set().union(*(self.roles.get(name, ()) for name in names))

    def pools_of(self, path):
        """The pools that a guest, storage or network is in, as far as it knows."""
        pools = set(self.pools.get(path, ()))
        if re.fullmatch(r"/sdn/zones/[^/]+/[^/]+/\d+", path):
            pools |= set(self.pools.get(path.rpartition("/")[0] + "/*", ()))
        return pools

    def own_roles(self, who):
        """The roles that an account has anywhere, and that can be changed."""
        token = token_of(who)
        owners = set().union(*self.owners(who))
        if token:
            owners |= set().union(*self.owners(user_of(who)))
        entries = [here[owner] for here in self.acl.values() for owner in owners & set(here)]
        return {role for roles in entries for role in roles} - set(self.built_in)

    def paths(self):
        """Every path that has an entry, is above one, or is in a pool."""
        found = set(self.TOP)
        for path in self.acl:
            while path not in found:
                found.add(path)
                path = path.rpartition("/")[0] or "/"
        return found | set(self.pools)

    def tops(self):
        """The paths with others below them."""
        above = {path.rpartition("/")[0] or "/" for path in self.paths()}
        return {*self.TOP, "/access/realm", "/mapping", *above}

    def sample(self):
        """The same, but of all members of a pool without an entry only one of each kind. If an
        entry is not propagated, others count below it, so this also has a path there.
        """
        found = {path: path for path in self.paths() - (set(self.pools) - set(self.acl))}
        for path, entries in self.acl.items():
            if path != "/" and not all(all(roles.values()) for roles in entries.values()):
                found[path, None] = f"{path}/{UNUSED}"
        for path, names in self.pools.items():
            if path not in found:
                found[path.rpartition("/")[0], frozenset(names)] = path
        return set(found.values())

    def check(self, who, path, there):
        """Compare the rights on a path with those on the server, for all worlds after changes.

        It does not see the members of some pools. The rights of now tell which of them the path
        may be in, and the others matter for what it says later.
        """
        if path in self.wrong or path in self.maybe_in:
            return
        now = self.pools_of(path)
        if now and path.startswith("/vms/"):  # a guest has only one
            return
        fits = [
            name for name in self.hidden(who) if set(self.privs(who, path, now | {name})) == there
        ]
        if set(self.privs(who, path)) != there:
            # A group that a token does not see may be the reason as well.
            here, me = self.acl.get(path, {}), user_of(who)
            unseen = self.unseen if token_of(who) and me not in self.settled else ()
            if not fits or any(
                set(self.changed(groups={**self.groups, name: {me}}).privs(who, path)) == there
                for name in unseen if ("group", name) in here
            ):
                self.wrong.add(path)
                return
            self.guessed[path] = now
            self.pools[path] = both = now | {fits.pop(0)}
            if not path.startswith("/vms/"):
                self.also_in[path] = [
                    name for name in self.hidden(who)
                    if name not in both and set(self.privs(who, path, both | {name})) == there
                ]
        self.maybe_in[path] = fits

    def may_count(self, who, path):
        """The groups with an entry on a path that a token does not see, if its user may be in
        them, and if this would then leave it less there. It has to fit to the rights of now.
        """
        entries, me, first, found = self.acl.get(path, {}), user_of(who), self.first or self, []
        for name in sorted(self.unseen) if token_of(who) and me not in self.settled else ():
            if ("group", name) in entries and me not in self.groups.get(name, ()):
                now, after = (world.changed(groups={**world.groups, name: {me}})
                              for world in (first, self))
                kept = {role: first.roles.get(role, set()) for role in entries["group", name]
                        if role not in self.own_roles(who)}
                after.roles = {**after.roles, **kept}
                if (now.privs(who, path).keys() == first.privs(who, path).keys()
                        and self.privs(who, path).keys() - after.privs(who, path).keys()):
                    found.append(name)
        return found

    def hidden(self, who):
        """The pools whose members this account does not see, None for one without a name.

        A pool in one with an entry that is not propagated can have other rights. If no entry
        names it, this has it with UNUSED at the end.
        """
        names = {path[len("/pool/") :] for path in self.acl if path.startswith("/pool/")}
        blind = "Pool.Audit" not in self.privs(who, f"/pool/{UNUSED}")
        inside = {
            f"{name}/{UNUSED}"
            for name in names - {*self.absent}
            if name.count("/") < POOL_LEVELS - 1
            and not all(all(roles.values()) for roles in self.acl[f"/pool/{name}"].values())
            and "Pool.Audit" not in self.privs(who, f"/pool/{name}/{UNUSED}")
        }
        return sorted(names - {*self.names, *self.absent} | inside) + [None] * blind

    def is_denied(self, who, name):
        """Does this pool take all rights away from an account on what is in the pool?"""
        if (who, name) not in self.denied:
            token, path = token_of(who), f"/pool/{UNUSED if name is None else name}"
            denied = bool(token) and self.is_denied(who[: -len(token) - 1], name)
            if not token or self.limited.get(who, True):
                denied = denied or "NoAccess" in self.roles_on(who, path)
            self.denied[who, name] = denied
        return self.denied[who, name]

    def denying(self, who, path, uses=None):
        """The pools that would take rights on this path away, if it is in one of them. For uses,
        see Rights.unsure.
        """
        others, more = self.maybe_in.get(path, ()), self.also_in.get(path, ())
        mine = self.privs(who, path).keys() if others or more else set()
        mine = mine if uses is None else mine & uses
        if not mine:
            return []
        # A guest is only in one pool, so another one would be there instead of the one it knows.
        # And check only takes one of those that fit, which can be another one for everything.
        instead = path in self.guessed or path.startswith("/vms/") and self.pools_of(path)
        sure = self.guessed.get(path, set())
        return [
            name
            for name in others
            if self.is_denied(who, name)
            or instead and mine - self.privs(who, path, sure | {name}).keys()
        ] + [name for name in more if name not in others and self.is_denied(who, name)]

    def fits(self, who, rights):
        """Does this give the same answers as the server for the account itself?

        If not, it does not know everything. A guest or a storage may have more rights on the
        server, from a pool that the account cannot list, or none, if it is denied such a pool.
        """
        denied = any(self.is_denied(who, name) for name in self.hidden(who))
        for path in self.paths() | set(rights.entries):
            here, there = set(self.privs(who, path)), rights.entries.get(path, set())
            by_pool = here < there or denied and not there
            if here != there and not (by_pool and re.match("/(vms|storage|sdn)/", path)):
                return False
        return True


def pool_name(name):
    """What a note calls one of those that World.hidden returns."""
    if name is None:
        return "pools that it does not see"
    if name.endswith(UNUSED):
        return f"a pool below {name.removesuffix(f'/{UNUSED}')}"
    return f"pool {name}"


def read_pools(api):
    """The pools of every path that is in one, and the names of all pools that it can see.

    The third value has the names of those as well whose members it could not read. It is None if
    there is no list.
    """
    pools, names, listed = {}, [], None
    with contextlib.suppress(Refused, NoAnswer):
        listed = [pool["poolid"] for pool in api.get("/pools")]
    for name in listed or ():
        try:
            members = [m for pool in api.get("/pools", poolid=name) for m in pool["members"]]
        except (Refused, NoAnswer, KeyError):
            continue
        names.append(name)
        for path in {path for member in members for path in World.paths_of(member)}:
            pools.setdefault(path, set()).add(name)
    return pools, names, listed


def read_world(api, user, rights):
    """The permissions of all accounts, or None if this one may not see enough of them."""
    if "Sys.Audit" not in rights.ask("/access"):
        return None
    acl = api.get("/access/acl")
    roles, built_in = {}, {"NoAccess", "Administrator"}
    for role in api.get("/access/roles"):
        roles[role["roleid"]] = set((role.get("privs") or "").split(",")) - {""}
        if is_on(role.get("special")):
            built_in.add(role["roleid"])
    groups = {entry["ugid"]: set() for entry in acl if entry["type"] == "group"}
    listed = set()
    for group in api.get("/access/groups"):
        listed.add(group["groupid"])
        groups[group["groupid"]] = set((group.get("users") or "").split(",")) - {""}
    accounts = set()
    for account in api.get("/access/users", full=1):  # it sees its own groups in any case
        accounts.add(account["userid"])
        for name in filter(None, (account.get("groups") or "").split(",")):
            groups.setdefault(name, set()).add(account["userid"])
    # A permission can stay when its group or user is gone, such as after the sync of a realm.
    top, sees = "/access/groups", {"User.Modify", "Sys.Audit"}
    gone = {
        ("group", name)
        for name in groups.keys() - listed
        if not groups[name] and rights.ask(f"{top}/{name}") & {*sees, "Group.Allocate"}
    }
    # So can the members of a group. The server lists all users to those who may see all groups,
    # and otherwise those in the groups that the account may see.
    wide = rights.ask(top) & sees
    named = {entry["ugid"] for entry in acl if entry["type"] == "user" and wide}
    for name in {entry["ugid"] for entry in acl if entry["type"] == "group"}:
        if wide or rights.ask(f"{top}/{name}") & sees:
            named |= groups[name]
    gone |= {("user", name) for name in named - accounts - {"root@pam"}}
    if wide:
        unseen = set()
    else:  # these can have members that it does not see
        unseen = {name for name in groups.keys() - listed if ("group", name) not in gone}
    doubtful = {name for name in groups.keys() - listed if ("group", name) not in gone}
    pools, names, there = read_pools(api)
    paths = {entry["path"] for entry in acl if entry["path"].startswith("/pool/")}
    absent = {path[len("/pool/") :] for path in paths if "Pool.Audit" in rights.ask(path)}
    absent = set() if there is None else absent - set(there)
    unread = set(there or ()) - set(names)
    token = token_of(user)
    limits = [True]
    if token:
        try:
            path = f"/access/users/{quote(user_of(user))}/token/{quote(token)}"
            limits = [is_on(api.get(path).get("privsep", 1))]
        except (Refused, NoAnswer):
            limits = [True, False]  # only one of them may fit to what the server says
    worlds = [
        World(acl, roles, groups, {user: limit}, pools, built_in, names, gone, absent)
        for limit in limits
    ]
    worlds = [world for world in worlds if world.fits(user, rights)]
    if worlds:  # the first one has limits, which is sure to be right
        worlds[0].open_token, worlds[0].first = len(worlds) > 1, worlds[0]
        worlds[0].unseen, worlds[0].doubtful, worlds[0].unread = unseen, doubtful, unread
    return worlds[0] if worlds else None


class Pretend:
    """Answers as the server would after changes of roles, groups or users that nobody made."""

    def __init__(self, api, world, who):
        self.api, self.world, self.who = api, world, who

    def get(self, where, **params):
        if where == "/access/permissions":
            who = params.get("userid", self.who)
            paths = [params["path"]] if "path" in params else self.world.paths()
            found = {path: self.world.privs(who, path) for path in paths}
            return {
                path: {name: int(stays) for name, stays in privs.items()}
                for path, privs in found.items()
                if privs
            }
        if where == "/pools" and not params:
            mine = {name: self.world.privs(self.who, f"/pool/{name}") for name in self.world.names}
            return [{"poolid": name} for name in mine if "Pool.Audit" in mine[name]]
        return self.api.get(where, **params)


def rights_in(api, world, who, now=None):
    """The rights of an account in this world. now has those that the account has now."""
    rights = Rights(Pretend(api, world, who))
    rights.world, rights.who, rights.now = world, who, now
    return rights


def way(how, *needs, only=None, **more):
    step = {"how": how, "needs": list(dict.fromkeys(needs)), **more}
    if only:
        step["only"] = only
    return step


@functools.lru_cache(maxsize=100_000)
def also(*conditions):
    """All of these conditions, each of them once. One can consist of several."""
    parts = dict.fromkeys(part for some in conditions if some for part in SEVERAL.split(some))
    if sum(part.startswith("with ") for part in parts) > 1:
        strictest = {}  # of two versions of one package, only one matters
        for part in parts:
            found = re.fullmatch(r"with (\S+) (older than )?(\S+?)( or later)?", part)
            if found:
                version = order(found[3])
                old = strictest.setdefault((found[1], found[2]), (version, part))
                if version < old[0] if found[2] else version > old[0]:
                    strictest[found[1], found[2]] = version, part
                parts[part] = found[1], found[2]
        parts = [part for part, key in parts.items() if not key or strictest[key][1] == part]
    return " and ".join(parts)


def trouble(step):
    """How much is missing: 3 if it only reads, 2 if somebody else has to do something first,
    1 if the account has to know a name that the server does not list."""
    only = step.get("only", "")
    if step.get("reads"):
        return 3
    if on_others(only):
        return 2
    return int(any(name in only for name in (KNOWS_BACKUP, KNOWS_OTHER, KNOWS_POOL)))


def never(only):
    """Does a condition ask for a package that is older and newer at once?"""
    newest = {name: order(end) for name, end in re.findall(r"with (\S+) older than (\S+)", only)}
    return any(
        name in newest and order(start) >= newest[name]
        for name, start in re.findall(r"with (\S+) (\S+) or later", only)
    )


def conditions_of(step):
    """The conditions of a way, whatever their order."""
    return frozenset(SEVERAL.split(step.get("only") or ""))


def without(step, condition):
    """The same way without this condition at its end."""
    left = step.get("only", "").removesuffix(condition).removesuffix(" and ")
    step = {name: step[name] for name in step if name != "only"}
    return {**step, "only": left} if left else step


def version_in(step):
    """The version of Proxmox VE that a way needs as a node does not say its own, see either."""
    found = re.search(r"if .*? runs? Proxmox VE ([89])(?= and |$)", step.get("only", ""))
    return found and found[1]


def on_others(only):
    """True for a condition that somebody else has to fulfil."""
    return LATER in only or "once " in only


def rank(step):
    """This is lower for a way with easier and fewer conditions."""
    only = step.get("only", "")
    conditions = len(re.findall(r"(?:^| and )(?:if|once|after|with) ", only))
    return trouble(step), conditions + (10 if step.get("reads") and on_others(only) else 0)


def is_sure(ways):
    """True if one of these ways has no condition."""
    return any(rank(step) == (0, 0) for step in ways)


def best(ways):
    """The way with the easiest and fewest conditions, in a list of its own."""
    return sorted(ways, key=rank)[:1]


def held(rights, privilege, path=None):
    """By which privilege it has this one: itself, or the one that lets it hand out all."""
    for name in (privilege, "Permissions.Modify"):
        if name in rights:
            return f"{name} on {getattr(rights, 'lent', {}).get(name, path)}" if path else name
    return None


def doubt(guest, what):
    """Note for the report what could not be looked at, so that ways may be missing."""
    if what not in guest.setdefault("unknown", []):
        guest["unknown"].append(what)


def not_read(more, storage):
    """What the report says about so many older backups of a guest in this storage."""
    what = f"{more} older backups of it" if more > 1 else "an older backup of it"
    return f"{what} in storage {storage} {'were' if more > 1 else 'was'} not read"


def quote(text):
    return urllib.parse.quote(str(text), safe="")


# ----------------------------------------------------------------- full control


class Passwords:
    """How to log in as another user, with a new password or without any."""

    # Realms that leave it to a server to say if a password is right
    SERVERS = {"ad": "LDAP server", "ldap": "LDAP server", "openid": "OpenID provider"}

    def __init__(self, api):
        self.api = api
        realms = api.get("/access/domains")
        self.kinds = {realm["realm"]: realm.get("type") for realm in realms}
        self.strict = {realm["realm"] for realm in realms if realm.get("tfa")}
        # The second factors are only listed for these, whatever the account may do later.
        self.listed = {account["userid"] for account in api.get("/access/users", full=1)}

    def has_second_factor(self, user):
        """If one is switched on. None if the account that asks does not get to know that."""
        if user not in self.listed:
            return None
        try:
            entries = self.api.get("/access/tfa")
        except (Refused, NoAnswer):
            return None
        return any(
            is_on(factor.get("enable", 1))
            for entry in entries
            if entry["userid"] == user
            for factor in entry.get("entries") or ()
        )

    def new(self, user, off=None):
        """What to do, and the condition for it. off is the one for a user that is disabled.

        A token cannot do that. The privilege for the password is enough to add or remove a
        second factor.
        """
        has, realm = self.has_second_factor(user), user.rpartition("@")[2]
        change = "replace" if realm in self.strict else "remove"
        if has is None and user in self.listed:  # so the server has a problem with that list
            has, off = False, also(off, NO_SECOND_FACTOR.format(user))
        if has is None:
            did = f"{change} any second factor of {user}"
        elif has:
            did = f"{change} the second factor of {user}"
        elif realm in self.strict:
            did = f"add a second factor to {user}"
        else:
            return f"set a new password for {user}", off
        return f"{did} and set a new password for this user", off

    def create(self, realm, name=None):
        """The words for a new user, who may need a second factor. It can come with the user."""
        factor = " with a second factor" if realm in self.strict else ""
        return f"create the user {name} again{factor}" if name else f"create a new user{factor} in"

    def elsewhere(self, rights, users=()):
        """The realms whose server the account may change to one of its own, and by which right.

        That one then lets in every user of the realm. The users stay if it deletes the realm and
        adds it again, so it can also choose the kind of the server. Known users can also name a
        realm that is gone, while their accounts or permissions are still there.
        """
        right = held(rights.ask("/access/realm"), "Realm.Allocate", "/access/realm")
        found = [realm for realm, kind in self.kinds.items() if kind in self.SERVERS]
        missing = {user.rpartition("@")[2] for user in users}
        found += sorted(realm for realm in missing - self.kinds.keys() - {"pam", "pve"}
                        if REALM.fullmatch(realm))
        return dict.fromkeys(found, right) if right else {}

    def joins(self, rights, groups):
        """The realms where a new user can be in some of these groups, and by which right.

        An OpenID provider says in which groups a user is. The server adds the name of the realm
        to each and puts the user into those that it has. So with a provider of its own, "staff"
        in the realm "office" is the group "staff-office", whoever made that one.
        """
        right, found = held(rights.ask("/access/realm"), "Realm.Allocate", "/access/realm"), {}
        for name in groups if right else ():
            for part in re.finditer("-", name):
                realm = name[part.end() :]
                usable = realm not in self.kinds or self.kinds[realm] in self.SERVERS
                if part.start() and usable and REALM.fullmatch(realm):
                    found.setdefault(realm, set()).add(name)
        return right, found

    def sends(self, realm, kind):
        """The words for a realm that then has a server of its own, of this kind."""
        server = f"{self.SERVERS[kind]} of its own"
        if realm not in self.kinds:
            return f"add the realm {realm} with an {server}"
        if self.SERVERS[self.kinds[realm]] == self.SERVERS[kind]:
            return f"send the logins of the realm {realm} to an {server}"
        return f"delete the realm {realm}, add it again with an {server}"

    def by_server(self, user, off, right, removes, asks=True):
        """The same as new, for a user of such a realm, but there may be two ways to do it. The
        third value says if an OpenID provider lets the user in. It may then say in which groups
        the user is, but Proxmox has no password to check. The login is not in the words yet.

        right is if the account may change the user, and removes if it may also remove a second
        factor. asks is False if nothing asks for a password after the login.
        """
        realm, first = user.rpartition("@")[2], off
        if user not in self.listed:
            first = (STILL_THERE if right else NOT_SWITCHED_OFF).format(user)
        has, kind = self.has_second_factor(user), self.kinds.get(realm)
        if kind in (None, "openid") or has is not False or realm in self.strict:
            # Proxmox never asks for a second factor then.
            yield self.sends(realm, "openid"), first, True
            if not asks:
                return
        did, only = self.sends(realm, "ldap"), first
        if has is not False and removes and (has or user not in self.listed):
            did = f"remove {'the' if has else 'any'} second factor of {user}, {did}"
        elif has is not False:
            only = also(only, (PAST_SECOND_FACTOR if has else NO_SECOND_FACTOR).format(user))
        if realm in self.strict and kind != "openid":  # this is a setting of the realm as well
            did = f"switch off the second factor of the realm {realm}, {did}"
        yield did, only, False


def delegates(path, mine):
    """The right that lets it take away permissions on a path that has these rights, or None."""
    name = next((name for start, name in DELEGATES.items() if path.startswith(start)), None)
    return f"{name} on {path}" if name in mine else None


ROOT_ENTRIES = (
    "if no deeper permission entry takes away Permissions.Modify after it gives itself rights on /"
)


def root_condition(world, who):
    """What a root grant still depends on when some group memberships are hidden."""
    if world is None:
        return ROOT_ENTRIES
    after = world.with_entry(who, "/")
    held = {name for path in world.acl for name in after.may_count(who, path)}
    return f"if {not_in(user_of(who), held)}" if held else None


def full_control(api, user, rights, version):
    """Ways to get every right on every object.

    Also returns what may lead there: groups that it can put a user into and users that it
    can log in as, without seeing what they are allowed to do ("*" if it does not even see
    their names), and users that it can make a token for if the packages are old.
    """
    maybe, version = {"groups": [], "users": [], "tokens": []}, Release(version)
    if user == "root@pam":
        return [way("this is root@pam, the built-in administrator")], maybe
    world = rights.world
    if "Permissions.Modify" in rights.ask("/") and (world is None or world.can_control(user)):
        only = root_condition(world, user)
        return [way("give itself every right", "Permissions.Modify on /", only=only)], maybe

    token = token_of(user)
    me = user_of(user)
    sees = "Sys.Audit" in rights.ask("/access")
    acl = api.get("/access/acl") if sees else []
    listed = World(acl, {}, {})
    # Whoever may change roles can put every right into all but the built-in ones.
    editor = held(rights.ask("/access"), "Sys.Modify", "/access")
    roles = {role["roleid"]: role for role in api.get("/access/roles")} if editor or sees else {}

    def privs_of(name):
        return set((roles.get(name, {}).get("privs") or "").split(",")) - {""}

    def is_special(name):
        return name not in roles or is_on(roles[name].get("special"))

    def roles_on(path, account, names=()):
        """The roles of an account in these groups."""
        return set(listed.roles_on(account, path, names)) - {"NoAccess"}

    def privs_on(*where):
        return set().union(*map(privs_of, roles_on(*where)))

    every = set().union(*map(privs_of, roles))
    limited = False  # a limited token does not get the new rights of its user
    if token:
        try:
            info = api.get(f"/access/users/{quote(me)}/token/{quote(token)}")
            limited = is_on(info.get("privsep", 1))
        except (Refused, NoAnswer):
            # It may not even look at itself. A limited one has no right that is not in its own
            # entries. Another one may have entries as well, but they do not count.
            limited = not sees or all(
                rights.ask(path) <= privs_on(path, user) for path in ("/", "/access")
            )

    def can_grow(mine, limited=False):
        """True if some of these rights come from a role that is not a built-in one."""
        if limited:  # it has what two roles have in common, and only this is in no built-in one
            return "Sys.Modify" in mine
        special = [privs_of(name) for name in roles if is_special(name)]
        return bool(mine.difference(*(privs for privs in special if privs <= mine)))

    own = set(world.roles_on(user, "/")) if world else set()
    if world and token:
        own = own | set(world.roles_on(me, "/")) if limited else set(world.roles_on(me, "/"))
    own -= set(world.built_in) if world else set()
    grows = world and editor and world.changed(roles={
        name: world.roles["Administrator"] if name in own else privs
        for name, privs in world.roles.items()
    })
    itself = way("put every right into its own role on /, which is not built in", editor,
                 only=root_condition(grows, user))
    if len(own) > 1:
        itself["how"] = "put every right into the roles " + " and ".join(sorted(own))
    if editor and can_grow(rights.ask("/"), limited) and (
        world is None or grows and grows.can_control(user)
    ):
        return [itself], maybe

    def gain(account, names, path="/"):
        """The roles that such an account has to change to get every right on a path, or None."""
        if token and account == me and names == mine:
            # It does not see the groups of its user, and an entry for one can beat the others.
            now = every if me == "root@pam" else privs_on(path, me, mine)
            now = now & privs_on(path, user) if limited else now
            if not now <= rights.ask(path) or hidden and not now:
                return None
        # The account root@pam has every right without any entry.
        sides = [(account, names)] if account != "root@pam" else []
        if limited and account == me:  # it can do what both the token and its user can do
            sides.append((user, ()))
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
        if world is not None and path == "/":
            after = world.changed(
                roles={name: world.roles["Administrator"] if name in fill else privs
                       for name, privs in world.roles.items()},
                groups={name: users - {account} | ({account} if name in names else set())
                        for name, users in world.groups.items()},
            )
            if not after.can_control(user if token and account == me else account):
                return None
        return sorted(set(fill))

    grown = {}  # where it only has a right after a change of its own role, and where that one is

    def can(path, privilege):
        """The privilege that lets it use this one on a path."""
        there = rights.ask(path)
        right = held(there, privilege, path)
        if not right and editor and (can_grow(there, limited) or gain(me, mine, path)):
            grown[path] = there.lent.get("Sys.Modify", path)
        return right or (editor if path in grown else None)

    top = "/access/groups"
    groups = {
        group["groupid"]: (group.get("users") or "").split(",") for group in api.get(top)
    }
    # The list leaves out groups that it may not look at. Their members are not known. If it has
    # one of the rights that show a group, this one was deleted, and only a permission is left.
    hidden = {entry["ugid"] for entry in acl if entry["type"] == "group"}
    hidden |= {path[len(top) + 1 :] for path in rights.entries if path.startswith(top + "/")}
    shown = {"User.Modify", "Sys.Audit", "Group.Allocate"}
    hidden = {name for name in hidden - set(groups) if not shown & rights.ask(f"{top}/{name}")}
    groups.update((name, []) for name in hidden)
    accounts = {account["userid"]: account for account in api.get("/access/users", full=1)}
    if me in accounts:  # an account sees its own groups, but a token does not
        for name in filter(None, (accounts[me].get("groups") or "").split(",")):
            groups.setdefault(name, []).append(me)
    mine = {name for name in groups if me in groups[name]}
    if editor and gain(me, mine):  # maybe with the same privileges as a role that is built in
        return [itself], maybe
    passwords = Passwords(api)
    outside = passwords.elsewhere(rights, accounts)
    if outside and not sees:
        maybe["users"] += [n for n in accounts if n.rpartition("@")[2] in outside and n != me]
        if not {"User.Modify", "Sys.Audit"} & rights.ask(top):  # these list all users
            maybe["users"].append("*")
    if not sees and version.has(OPENID_GROUPS) is not False:
        maybe["groups"] += sorted(set().union(*passwords.joins(rights, groups)[1].values()))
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

    def path_of(account):
        """Where it has this right."""
        some = [f"{top}/{name}" for name in editable if account in groups[name]]
        return top if everyone else some[0] if some else None

    def filling(how, *paths, roles=()):
        """The words for this, after it put every right into these roles. If it only has a right
        on one of the paths after a change of its own role there, that one is a part of them.
        """
        roles, unnamed = {*roles}, []
        for path in dict.fromkeys(grown[path] for path in paths if path in grown):
            own = sees and gain(me, mine, path)
            roles.update(own or ())
            unnamed += [] if own else [path]
        words = [f"the role {name}" for name in sorted(roles)]
        words += [f"its own role on {' and on '.join(unnamed)}"] if unnamed else []
        return f"put every right into {' and '.join(words)} and {how}" if words else how

    refused = version.has(FOREIGN_TOKENS_REFUSED)  # does it refuse a token for another user?
    if over("root@pam"):
        if refused is False:
            only = switched_off(accounts.get("root@pam", {}))
            did = filling("make an API token for root@pam", path_of("root@pam"))
            return [way(did, over("root@pam"), only=only)], maybe
        if refused is None:
            maybe["tokens"].append("root@pam")

    realms = {}  # the realms with passwords of their own in which it may change users
    for realm, kind in passwords.kinds.items():
        right = can(f"/access/realm/{realm}", "Realm.AllocateUser")
        if kind == "pve" and right:
            realms[realm] = right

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
            if more and name not in maybe["groups"]:
                maybe["groups"].append(name)
            continue
        tries = []
        if over(me):
            where = path_of(me)
            tries.append((f"add {me} to", me, mine | {name}, over(me), where))
            tries.append((f"move {me} from its groups to", me, {name}, over(me), where))
        if realms:
            realm, right_there = next(iter(realms.items()))
            where = f"/access/realm/{realm}"
            tries.append((passwords.create(realm), "", {name}, right_there, where))
        for how, account, names, other, where in tries:
            fill = gain(account, names)
            if fill is None:
                continue
            how += f' the group "{name}"'
            if not fill:
                how += ", which can do everything"
            elif not editor:
                how += f" and put every right into the role {' and the role '.join(fill)}"
            # It may lose this right with its old groups, so it uses that first.
            there = top if everyone else f"{top}/{name}"
            how = filling(how, there, where, roles=fill if editor else ())
            needs = [right, other, *([editor] if fill and editor else [])]
            only = f'if the group "{name}" still exists' if name in hidden - mine else None
            ways.append(way(how, *needs, only=only))
            break
        else:
            if may_join and gain(me, {name}) is not None:
                maybe["groups"].append(name)
    listing = {"User.Modify", "Sys.Audit"}
    if everyone and not sees:
        if not shown & rights.below(top):
            maybe["groups"].append("*")

    for name in accounts:
        realm, right = name.rpartition("@")[2], over(name)
        if not right or name == "root@pam" or (name == me and not limited):
            continue
        if refused is False:
            off = switched_off(accounts[name])
            did = filling(f"make an API token for {name}", path_of(name))
            step = way(did, right, only=off)
        elif not token and realm in realms:
            how, only = passwords.new(name, switched_off(accounts[name]))
            how = filling(how, path_of(name), f"/access/realm/{realm}")
            step = way(how, right, realms[realm], only=only)
        elif refused is None:
            step = None
        else:
            continue
        there = rights_of(name, "/") if sees else set()
        grows = "Permissions.Modify" not in there
        if sees and world is not None:
            its = {group for group in groups if name in groups[group]}
            if gain(name, its) is None:
                continue
        if sees and grows:
            changes = editor or held(rights_of(name, "/access"), "Sys.Modify")
            its = {group for group in groups if name in groups[group]}
            if not changes or not (can_grow(there) or gain(name, its)):
                continue
        if step is None:
            maybe["tokens"].append(name)
        elif not sees:
            maybe["users"] += [name] if name not in maybe["users"] else []
        elif grows:
            step["how"] += " and put every right into the role of this user on /"
            step["needs"] = list(dict.fromkeys([*step["needs"], *([editor] if editor else [])]))
            ways.append(step)
        else:
            step["how"] += ", who can do everything"
            ways.append(step)
    # Users that it may change, but does not see: all, or those who are in a hidden group
    if not listing & rights.ask(top) if everyone else hidden & set(editable):
        if refused is False or (realms and not token):
            maybe["users"] += ["*"] if "*" not in maybe["users"] else []
        elif refused is None:
            maybe["tokens"].append("*")
    return ways, maybe


# --------------------------------------------------------- one change after another

# The account after some changes: the permissions, who it is then and if it has no password that
# Proxmox checks, as with a token, what it did, the privileges for that, a condition, and who it
# was since it changed the roles.
State = collections.namedtuple("State", "world who no_password did needs only since")
TRIES = 2000  # how many changes it tries
FEW = 4  # of so many groups, it tries every combination, and of one more permission
ALONE = 20  # of so many permissions that hold it back, it tries to remove each one alone
RESULTS = 200  # and for how many of the results it looks at all guests and backups
SHOWN = 5  # how many changes it describes that give rights on something it may not list now


def named(what, names, word="and"):
    """Such as: the group "a", or: the groups "a" and "b"."""
    names = [f'"{name}"' for name in sorted(names)]
    return f"the {what}{'s' if len(names) > 1 else ''} {f' {word} '.join(names)}"


def not_in(user, names):
    """The condition that a user is in none of these groups, without the if."""
    return f"{user} is not in {named('group', names, 'or')}"


def some_of(names):
    """Some of these at once: every combination of a few, or else one of them or all."""
    names = sorted(names)
    sizes = range(1, len(names) + 1) if len(names) <= FEW else (1, len(names))
    for size in sizes:
        yield from itertools.combinations(names, size)


# What the server asks for on such a path. Pools pass on all that they have.
ASKED = {"vms": "VM Sys", "storage": "Datastore", "sdn": "SDN", "mapping": "Mapping",
         "nodes": "Sys", "access": "User Group Realm Sys"}


def asked(path, privilege):
    """Is there anything that needs this privilege on this path?"""
    kinds = ASKED.get(path.split("/")[1])
    return not kinds or privilege.split(".")[0] in ("Permissions", *kinds.split())


MADE_UP = r"\bnew-\d+@[\w.-]+"  # see new_name


def new_name(realm):
    """A name for a user that it can create, which nobody has yet."""
    return f"new-{random.randrange(10**9)}@{realm}"


class Climb:
    """Finds out what the account can turn itself into by changing roles, groups and users.

    It works out the rights after every change and goes on from there, without making any.
    """

    # Known gap: this does not check every change of roles, permissions and login realms.
    USEFUL = re.compile("/(vms|pool|storage|sdn|mapping|nodes)(/|$)")

    def __init__(self, api, user, world, release, older=None):
        """older is the condition for a node that has an older version than the one it asks."""
        self.api, self.release, self.older = api, release, older
        self.accounts = {a["userid"]: a for a in api.get("/access/users", full=1)}
        self.passwords = Passwords(api)
        self.refused, self.before = (
            release.has(FOREIGN_TOKENS_REFUSED), release.before(FOREIGN_TOKENS_REFUSED)
        )
        self.start = State(world, user, bool(token_of(user)), (), (), None, None)
        # Groups without an entry change nothing.
        owners = {owner for here in world.acl.values() for owner in here}
        self.strong = {name for kind, name in owners if kind == "group"}
        self.users = {name for kind, name in owners if kind == "user"}
        self.hidden = world.hidden(user)
        self.cut = False  # did it leave out some combination of groups?
        self.blind = set()  # groups with members that it could become, if it knew them

    def is_there(self, name):
        """The condition for a user that it only knows from a permission or as a member of a group,
        as both can stay. It knows those that it creates, also if they were there before.
        """
        start = self.start.world
        named = name in self.users or any(name in some for some in start.groups.values())
        made = not named or ("user", name) in start.gone
        there = made or name in self.accounts or name == "root@pam"
        return None if there else STILL_THERE.format(name)

    def mixes(self, world, names, account=None):
        """Which of these groups an account can be in at once, as far as it matters.

        Most groups only add something, so the more the better. But a permission also hides those
        on the paths above it, and NoAccess takes everything away.
        """
        names = sorted(names)
        if len(names) <= FEW:
            return list(some_of(names))
        odd = self.taking_away(world, names, account)
        self.cut = self.cut or len(odd) > FEW
        rest = [name for name in names if name not in odd]
        chosen = [(name,) for name in names]
        chosen += [tuple(sorted([*rest, *some])) for some in [(), *some_of(odd)] if rest or some]
        return list(dict.fromkeys(chosen))

    @staticmethod
    def taking_away(world, names, account):
        """Those of these groups that can take rights away from an account that is in them."""
        now = {name for name, users in world.groups.items() if account in users}
        others = {("user", account), *(("group", name) for name in now | set(names))}

        def hides(path, roles, above):
            """Is there a privilege above that these roles do not have?"""
            here, there = (
                {name for role in some for name in world.roles.get(role, ()) if asked(path, name)}
                for some in (roles, above)
            )
            return not there <= here

        def takes_away(name):
            for path, entries in world.acl.items():
                roles = entries.get(("group", name))
                if roles and "NoAccess" in roles:
                    return True
                parts = path.split("/")
                for end in range(1, len(parts)) if roles and path != "/" else ():
                    above = world.acl.get("/".join(parts[:end]) or "/", {})
                    if any(hides(path, roles, above[owner]) for owner in others & set(above)):
                        return True
            return False

        return [name for name in names if takes_away(name)]

    def holding(self, world, account):
        """The groups that would take rights away from a user, if it may not see that this user is
        in them.
        """
        unseen = sorted(world.unseen & self.strong)
        if not unseen or account in world.settled or account == "root@pam":
            return []
        groups = self.start.world.groups.values()
        if account in self.accounts or not (
            account in self.users or any(account in users for users in groups)
        ):
            return []  # it sees the groups of this one, or creates it
        return self.taking_away(world, unseen, account)

    def next(self, state, did, *needs, only=None, since=None, **new):
        """The state after one more change."""
        who, world = user_of(new.get("who", state.who)), new.get("world", state.world)
        if new.get("who", state.who) != state.who:
            hold = self.holding(world, who)
            only = also(only, f"if {not_in(who, hold)}" if hold else None)
        new = state._replace(
            did=(*state.did, did),
            needs=(*state.needs, *(need for need in needs if need not in state.needs)),
            only=also(state.only, only) or None,
            **new,
        )
        since = (*(state.since or ()), (new.who, new.world)) if state.since else since
        return new._replace(since=since)

    def steps(self, state):
        """The states after every change that it may make now."""
        gifts = self.gifts(state)
        for new in self.changes(state, gifts):
            token = token_of(new.who) if new.who != state.who else None
            if not token:
                yield new
            if gifts and new.who != state.who:  # the other account may not have the same limits
                yield from self.with_gifts(new, gifts)

    def remove_groups(self, state, names):
        """Remove these groups before a login, keeping the right to remove the next one."""
        left, top = sorted(names), "/access/groups"
        while left:
            right = held(rights_in(self.api, state.world, state.who).ask(top),
                         "Group.Allocate", top)
            if not right:
                return None
            for name in left:
                after = state.world.without_group(name)
                remains = held(rights_in(self.api, after, state.who).ask(top), "Group.Allocate")
                if len(left) == 1 or remains:
                    state = self.next(state, f'delete the group "{name}"', right, world=after)
                    left.remove(name)
                    break
            else:
                return None
        return state

    def gifts(self, state):
        """The roles that it can give to another account on a path, and by which right, if it does
        not get all of these rights itself below that path, or the other account has more to add.
        """
        world, who, found = state.world, state.who, []
        paths = world.paths() | {f"/pool/{name}" for name in world.names}
        accounts = self.users.union(*(world.groups[name] for name in self.strong))
        for path in sorted(world.tops() | paths):
            # Conflicting propagation flags for the same role in two groups can
            # depend on server iteration order. Only a propagated lower bound is
            # sufficient for delegating a role with propagation.
            mine, after = world.privs(who, path, delegation=True), world
            right = "Permissions.Modify" if "Permissions.Modify" in mine else None
            if right:
                right, roles = f"{right} on {path}", {"Administrator": True}
                after = world.with_entry(who, path)
            else:
                right, roles = delegates(path, mine), {}
                if path.startswith("/sdn/") and self.release.has(NETWORK_ENTRIES) is False:
                    right = None
                able = {n for n, names in world.roles.items() if names and names <= mine.keys()}
                for name in sorted(able, key=lambda n: (-len(world.roles[n]), n)) if right else ():
                    spread = all(mine[privilege] for privilege in world.roles[name])
                    covered = {role for role in roles if roles[role] or not spread}
                    if not world.roles[name] <= world.of_roles(covered):
                        roles[name] = spread
            what, down = world.of_roles(roles), f"{path.rstrip('/')}/"
            below = [p for p in paths if p.startswith(down)] if any(roles.values()) else []
            for member, pools in world.pools.items() if path in ("/", "/pool") else ():
                below += [member] if pools else []
            if path.startswith("/pool/"):
                name = path[len("/pool/") :]
                below += [p for p, pools in world.pools.items()
                          if name in pools or any(roles.values()) and any(
                              pool.startswith(name + "/") for pool in pools)]
            given = world.changed(acl={**world.acl, path: {
                **world.acl.get(path, {}), ("user", ""): roles,
            }})
            bypasses = any(
                {name for name in given.privs("", p) if asked(p, name)}
                - after.privs(who, p).keys()
                for p in below
                if p not in world.wrong
            )
            complementary = False
            if roles and self.USEFUL.match(path):
                useful = {name for name in what if asked(path, name)}
                own = after.privs(who, path).keys()
                for account in accounts - {user_of(who)}:
                    theirs = world.privs(account, path).keys()
                    if useful - theirs and {name for name in theirs - own
                                            if asked(path, name)}:
                        complementary = True
                        break
            if bypasses or complementary:
                found.append((path, roles, right))
        return found

    def with_gifts(self, state, gifts):
        """The states after another account has these roles as well."""
        token = token_of(state.who)
        user = user_of(state.who)

        def given(owners):
            acl = dict(state.world.acl)
            for path, roles, _ in gifts:
                acl[path] = dict(acl.get(path, {}))
                for owner in owners:
                    old = {} if "Administrator" in roles else acl[path].get(owner, {})
                    acl[path][owner] = {**old, **roles}
            return state.world.changed(acl=acl)

        every = [path for path, roles, _ in gifts if "Administrator" in roles]
        what = [f"every right on {' and '.join(every)}"] if every else []
        what += [
            f"the role{'s' * (len(roles) > 1)} {' and '.join(sorted(roles))} on {path}"
            for path, roles, _ in gifts
            if "Administrator" not in roles
        ]
        late = any(path.startswith("/sdn/") and path not in every for path, *_ in gifts)
        only, needs = self.release.since(NETWORK_ENTRIES) if late else None, [n for *_, n in gifts]
        own = ("token", state.who), ("user", user)  # a token has what both of them have
        for whom, owners in [("it", own[:1]), (f"it and {user}", own)] if token else [
            ("this user", own[1:])
        ]:
            did = f"give {whom} {' and '.join(what)}"
            yield self.next(state, did, *needs, only=only, world=given(owners))

    def changes(self, state, gifts):
        """What it can do now. With gifts, also what only leads to an account to give them to."""
        world, who = state.world, state.who
        token = token_of(who)
        me = user_of(who)
        rights = rights_in(self.api, world, who)

        def can(path, privilege):
            return held(rights.ask(path), privilege, path)

        def beside(after):
            """The condition if a group that a token does not see, but whose member its user may
            be, would leave it without what this change gives it somewhere.
            """
            hold = {name for path in world.acl for name in after.may_count(who, path)}
            return f"if {not_in(me, hold)}" if hold else None

        editor = can("/access", "Sys.Modify")
        if editor and not state.since:
            # This changes all roles that are not built in. The text names those that matter.
            every = world.roles["Administrator"]
            roles = {n: world.roles[n] if n in world.built_in else every for n in world.roles}
            full = world.changed(roles=roles)
            yield self.next(state, None, editor, only=beside(full), since=((who, full),),
                            world=full)

        # It can give itself every right on a path, and so on everything below it.
        for path in sorted(world.tops()):
            if "Permissions.Modify" in rights.plain(path):
                did, need = f"give itself every right on {path}", f"Permissions.Modify on {path}"
                after = world.with_entry(who, path)
                yield self.next(state, did, need, only=beside(after), world=after)

        # It can remove an entry with which it has less than without it.
        without = list(filter(None, (self.without(state, path, rights) for path in world.acl)))
        alone = without if len(without) > 1 else []
        if len(without) > FEW + 1:  # not every combination, but each one, and all of them
            again = any((did or "").startswith("remove the permissions") for did in state.did)
            alone = [] if again else without[:ALONE]
            self.cut = self.cut or not again and len(without) > ALONE
        # What is in a pool has rights from there, and what is below a path from that one. So these
        # come last, as it may need them to remove the others.
        without.sort(key=lambda one: (one[0].startswith("/pool"), -one[0].count("/")))
        for some in [*([one] for one in alone), without]:
            if some:
                names = " and ".join(sorted({name for *_, names in some for name in names}))
                paths = ", ".join(path for path, *_ in some)
                late = any(path.startswith("/sdn/") for path, *_ in some)
                left = {path: entries for path, _, entries, _ in some}
                yield self.next(
                    state,
                    f"remove the permissions of {names} on {paths}",
                    *(right for _, right, *_ in some),
                    only=self.release.since(NETWORK_ENTRIES) if late else None,
                    world=world.changed(acl={**world.acl, **left}),
                )

        top = "/access/groups"
        everyone = can(top, "User.Modify")
        makes = can(top, "Group.Allocate")
        editable = {
            name: everyone or can(f"{top}/{name}", "User.Modify")
            for name in world.groups
            if makes or ("group", name) not in world.gone
        }
        editable = {name: right for name, right in editable.items() if right}
        useful = self.strong & set(editable)

        def into(did, chosen):
            """The words for this and some groups, what it takes, and the condition. It creates
            those again that are gone, since their permissions are still there.
            """
            lost = [name for name in chosen if ("group", name) in world.gone]
            first = f"create {named('group', lost)} again and " if lost else ""
            needs = [*([makes] if lost else []), *(editable[name] for name in chosen)]
            return f"{first}{did} {named('group', chosen)}", needs, world.if_there(chosen)

        def over(account):
            """The privilege that lets it change this user."""
            return everyone or next(
                (right for name, right in editable.items() if account in world.groups[name]), None
            )

        def with_groups(account, chosen, leaves=False):
            """The same, but this user is in these groups as well, or in no others."""
            return world.changed(
                groups={
                    name: users | {account}
                    if name in chosen
                    else users - {account} if leaves else users
                    for name, users in world.groups.items()
                },
                gone=world.gone - {("user", account), *(("group", name) for name in chosen)},
                settled=world.settled | ({account} if leaves else set()),
            )

        def moved(account, chosen):
            """What it takes to leave this user only these groups. None if that changes nothing."""
            now = {name for name in world.groups if account in world.groups[name]}
            others = now & set(editable) - self.strong or set(editable) - self.strong
            lost = now & self.strong - set(chosen)
            # The list of its new groups must not be empty, unless it may change every user.
            if not lost or not (chosen or others or everyone):
                return None
            keep = chosen or (() if everyone else sorted(others)[:1])
            did, needs, only = into(f"move {account} from its groups to", keep)
            if not set(keep) - now:
                did = f"take {account} out of {named('group', lost)}"
            return did, [over(account), *needs], only, with_groups(account, keep, True)

        if me != "root@pam" and over(me):
            now = {name for name in world.groups if me in world.groups[name]}
            for chosen in self.mixes(world, useful - now, me):
                (did, needs, only), after = into(f"add {me} to", chosen), with_groups(me, chosen)
                only = also(only, beside(after))
                yield self.next(state, did, over(me), *needs, only=only, world=after)
            mixes = [(), *self.mixes(world, useful, me)]
            for did, needs, only, after in filter(None, (moved(me, some) for some in mixes)):
                yield self.next(state, did, *needs, only=only, world=after)
        for name in sorted(self.strong) if makes else ():  # its permissions go with a group
            if me in world.groups[name]:
                after = world.without_group(name)
                did, only = f'delete the group "{name}"', beside(after)
                yield self.next(state, did, makes, only=only, world=after)

        passwords = {}  # the realms with passwords of their own in which it may change users
        for realm, kind in self.passwords.kinds.items():
            right = can(f"/access/realm/{realm}", "Realm.AllocateUser")
            if kind == "pve" and right:
                passwords[realm] = right
        for realm, right in itertools.islice(passwords.items(), 1):
            new = new_name(realm)
            any_group = sorted(set(editable) - self.strong or editable)[:1]
            for chosen in [*self.mixes(world, useful), *([any_group] if gifts else [])]:
                did, needs, only = self.passwords.create(realm), [everyone], None
                if chosen:
                    did, needs, only = into(did, chosen)
                elif everyone:  # only this right lets it create a user who is in no group
                    did = did[: -len(" in")]
                else:
                    continue
                yield self.next(state, did, *needs, right, only=only, who=new,
                                world=with_groups(new, chosen), no_password=False)
        for name in sorted(name for kind, name in world.gone if kind == "user"):
            right, some = passwords.get(name.rpartition("@")[2]), sorted(editable)[:1]
            if right and (everyone or some):  # its permissions are still there
                did = f"{self.passwords.create(name.rpartition('@')[2], name)}"
                did, needs, only = (
                    (did, [everyone], None) if everyone else into(f"{did} in", some)
                )
                after = with_groups(name, () if everyone else some)
                yield self.next(state, did, *needs, right, only=only, world=after, who=name,
                                no_password=False)

        strong = self.users.union(*(world.groups[name] for name in self.strong), {"root@pam"})
        strong -= {name for kind, name in world.gone if kind == "user"}
        others = [name for name in self.accounts if name not in strong and name != me]
        # User.Modify can also re-enable a helper or clear its expiry. Its inactive
        # state is kept as a prerequisite when making the token or logging in below.
        others = [name for name in others if over(name)]
        others.sort(key=lambda name: (bool(switched_off(self.accounts[name])), name))
        if not passwords:  # it cannot create a user, but maybe put another one into a group
            strong.update(others[:1])

        def in_groups(name):
            """This state and those after a change of the groups of a user, if that can matter."""
            yield state
            if name in (me, "root@pam") or not over(name):
                return
            # A group may hold it back. A new user can be in the same groups, but does not have
            # the permissions of this one.
            now, own = {n for n in useful if name in world.groups[n]}, name in self.users
            joins = self.mixes(world, useful - now, name) if own or not passwords else ()
            for chosen in joins:
                did, needs, only = into(f"add {name} to", chosen)
                after = with_groups(name, chosen)
                yield self.next(state, did, over(name), *needs, only=only, world=after)
            joins = self.mixes(world, useful, name) if own or not passwords else ()
            for chosen in [(), *joins]:
                if moved(name, chosen):
                    did, needs, only, after = moved(name, chosen)
                    yield self.next(state, did, *needs, only=only, world=after)

        for name in sorted(strong):  # the list of users may leave some of them out
            right, realm = over(name), name.rpartition("@")[2]
            if not right or (name == me and not token):
                continue
            off = switched_off(self.accounts.get(name, {})) or self.is_there(name)
            token_too = self.refused is not True or self.older
            limited_too = gifts and self.refused is not False and name != "root@pam"
            password = realm in passwords and not state.no_password and name != "root@pam"
            for before in in_groups(name) if token_too or limited_too or password else ():
                if token_too:
                    known = self.before if self.refused is not True else None
                    if self.refused is not False and self.older:
                        known = self.older
                    did = f"make an API token for {name}"
                    only = also(off, known)
                    yield self.next(before, did, right, only=only, who=name, no_password=True)
                if limited_too:
                    limited = f"{name}!new-{random.randrange(10**9)}"  # this one is not refused
                    did = f"make a limited API token for {name}"
                    yield self.next(before, did, right, only=off, who=limited, no_password=True)
                if password:
                    (did, only), needs = self.passwords.new(name, off), [right, passwords[realm]]
                    yield self.next(before, did, *needs, only=only, who=name, no_password=False)
                    # Setting the password need not log out the account that set it. It can
                    # remove a group first, even if that removes its right to change this user.
                    groups = {group for group in self.strong
                              if name in before.world.groups[group]}
                    blocked = self.taking_away(before.world, groups, name)
                    for chosen in self.mixes(before.world, blocked, name) if makes else ():
                        prepared = self.next(before, did, *needs, only=only)
                        prepared = self.remove_groups(prepared, chosen)
                        if prepared:
                            yield self.next(prepared, f"log in as {name}", who=name,
                                            no_password=False)

        def asks(name, there):
            """May this user change others? Proxmox asks for the password of the user then."""
            top, changes = "/access/groups", {"Permissions.Modify", "Sys.Modify", "User.Modify"}
            paths = ["/access", top, *(path for path in there.acl if path.startswith(top))]
            whole = "Permissions.Modify" in there.privs(name, "/")  # it does not need to
            return not whole and any(changes & there.privs(name, path).keys() for path in paths)

        by_realm, joins = self.passwords.joins(rights, self.strong)
        newer, can_name = self.release.has(OPENID_GROUPS), self.release.since(OPENID_GROUPS)
        joins = joins if newer is not False else {}

        def said(name, realm):
            """In which groups an OpenID provider can put this user, in words. It can add some,
            and the realm can have the setting that takes the user out of all others before.
            """
            yield "", with_groups(name, ())
            can_join = joins.get(realm, set())
            now = {group for group in self.strong if name in world.groups[group]}
            for chosen in self.mixes(world, can_join - now, name):
                yield f" that puts {name} into {named('group', chosen)}", with_groups(name, chosen)
            if (now or self.holding(world, name)) and newer is not False:
                yield f" that takes {name} out of all groups", with_groups(name, (), True)
                for chosen in self.mixes(world, can_join, name):
                    if now - set(chosen):
                        words = f" that puts {name} only into {named('group', chosen)}"
                        yield words, with_groups(name, chosen, True)

        logins = self.users.union(*(world.groups[name] for name in self.strong))
        outside = self.passwords.elsewhere(rights, logins | set(others))
        helpers = {}
        for name in others:
            realm = name.rpartition("@")[2]
            if realm in outside:
                helpers.setdefault(realm, name)
        logins.update(helpers.values())
        if passwords and not state.no_password or self.refused is not True or self.older:
            self.blind |= world.unseen & set(editable)
        if outside:
            self.blind |= world.unseen
        for name in sorted(logins):
            right, off = over(name), switched_off(self.accounts.get(name, {}))
            realm = name.rpartition("@")[2]
            if realm in outside and ("user", name) in world.gone:
                for words, after in said(name, realm):
                    did = f"{self.passwords.sends(realm, 'openid')}{words}"
                    yield self.next(
                        state, f"{did}, let it create {name} again and log in as this user",
                        outside[realm], only=can_name if words else None, world=after, who=name,
                        no_password=True,
                    )
            elif realm in outside and (right or not off):
                removes = right and not state.no_password
                choices = []
                for before in in_groups(name):
                    needs_password = asks(name, before.world)
                    tries = list(self.passwords.by_server(
                        name, off, right, removes, needs_password,
                    ))
                    just_groups = not tries[0][2]
                    if just_groups:  # OpenID is only better if the groups change with the login
                        tries.append((self.passwords.sends(realm, "openid"), tries[0][1], True))
                    choices.extend((index, choice, before, just_groups)
                                   for index, choice in enumerate(tries))
                # Keep the preference between providers across the prepared group states.
                for _, choice, before, just_groups in sorted(choices, key=lambda each: each[0]):
                    did, only, none = choice
                    needs = [outside[realm], *([right] if off or "remove " in did else [])]
                    there = [("", before.world)]
                    for words, after in said(name, realm) if none and before is state else there:
                        if words or not (none and just_groups):
                            yield self.next(
                                before, f"{did}{words} and log in as {name}", *needs,
                                only=also(only, can_name if words else None), world=after,
                                who=name, no_password=none,
                            )

        if gifts and outside and not joins:
            joins = {min(outside): set()}
        for realm, names in sorted(joins.items()):
            did = self.passwords.sends(realm, "openid")
            new = new_name(realm)
            for chosen in [*self.mixes(world, names), *([()] if gifts else [])]:
                lost = [name for name in chosen if ("group", name) in world.gone]
                again = f", let it create {named('group', lost)} again" if lost else ""
                lost = [name for name in chosen
                        if name in world.doubtful and not world.groups.get(name)]
                if lost:  # this does no harm if the group is still there
                    again += f", let it create {named('group', lost)} if missing"
                where = f" in {named('group', chosen)}" if chosen else ""
                yield self.next(
                    state,
                    f"{did}{again} and log in as a new user{where}",
                    outside.get(realm) or by_realm,
                    only=can_name if chosen else None,
                    world=with_groups(new, chosen),
                    who=new,
                    no_password=True,
                )

    def without(self, state, path, rights):
        """The entries on a path without those that give the account less there than it would have
        otherwise. None if it cannot remove these. With the path, the right for it, and whose
        entries these are.
        """
        world, who = state.world, state.who
        here, now = world.acl[path], world.privs(who, path)
        mine = rights.ask(path)
        right = delegates(path, mine)
        if path.startswith("/sdn/") and self.release.has(NETWORK_ENTRIES) is False:
            return None
        if not right or "Permissions.Modify" in mine:
            return None
        sides = [*world.owners(who), *(world.owners(user_of(who)) if token_of(who) else ())]
        found = None
        for chosen in some_of(range(len(sides))):
            owners = set().union(*(sides[number] for number in chosen)) & set(here)
            roles = {role for owner in owners for role in here[owner]}
            if not owners or "NoAccess" in roles:
                continue
            if any(not world.roles.get(role, set()) <= mine for role in roles):
                continue
            left = {owner: here[owner] for owner in here if owner not in owners}
            then = world.changed(acl={**world.acl, path: left}).privs(who, path)
            gained = sum(then[name] > now.get(name, -1) for name in then)
            if gained and (found is None or gained > found[0]):
                names = [f'the group "{n}"' if kind == "group" else n for kind, n in owners]
                found = gained, (path, right, left, names)
        return found and found[1]

    def rights_of(self, state):
        """What counts in a state, to compare it with others: rights, and how it can go on."""
        world, who = state.world, state.who
        found = {path: world.privs(who, path) for path in world.sample()}
        found = {(path, name): stays for path in found for name, stays in found[path].items()}
        for name in self.hidden:  # it may keep its rights on what is in there, or not
            found[f"/pool/{name}", "not denied"] = not world.is_denied(who, name)
        me = user_of(who)
        top = "/access/groups"
        groups = [name for name, users in world.groups.items() if me in users]
        if any((f"{top}/{name}", "User.Modify") in found for name in groups):
            found["it can change itself"] = True
        # An entry of its own stays when it leaves a group.
        for path in world.acl:
            if world.acl[path].get(("user", me)) == {"Administrator": True}:
                found["it has an entry", path] = True
        found["it has a password"] = not state.no_password
        found["it changed the roles"] = bool(state.since)
        found["it needs nothing else"] = not state.only
        return found

    def find(self):
        """The states with every right, those with more rights on guests, storages or networks
        than now, the nearest first, and if there may be more.
        """
        first = self.rights_of(self.start)
        seen, full, found, bits = [(self.start, first)], [], [], {}

        def keeps(acl, other):
            """Are all entries of the other acl still in this one?"""
            return acl is other or all(
                roles.items() <= acl.get(path, {}).get(owner, {}).items()
                for path, entries in other.items()
                if entries is not acl.get(path)
                for owner, roles in entries.items()
            )

        def beaten(mine, acl, others):
            """Does one of these have the same rights or more, and did not take away more?"""
            return any(mine & old == mine and keeps(rest, acl) for old, rest in others)

        def as_bits(mine):
            """The rights as a number, which is fast to compare. One that is propagated is more."""
            more = ((key, stays) for key, stays in mine.items() if stays)
            return sum(1 << bits.setdefault(key, len(bits)) for key in (*mine, *more))

        def go_on(briefly):
            """Try what comes next, also after what this adds. False if there was too much."""
            def look(mine):
                return as_bits(self.relevant(mine) if briefly else mine)

            tries, known = 0, [(look(mine), state.world.acl) for state, mine in seen]
            for number, (state, mine) in enumerate(seen):
                if state.world.can_control(state.who):
                    continue
                others = known[:number] + known[number + 1 :] if briefly else ()
                if beaten(*known[number], others):
                    continue
                for new in self.steps(state):
                    tries += 1
                    if tries > TRIES:
                        return False
                    then = self.rights_of(new)
                    if beaten(look(then), new.world.acl, known):
                        continue
                    seen.append((new, then))
                    known.append((look(then), new.world.acl))
                    if new.world.can_control(new.who):
                        if new.only not in {state.only for state in full}:
                            full.append(new)
                        if not new.only:
                            return True
                        continue
                    more = [key for key in then if first.get(key, -1) < then[key]]
                    paths = [key[0] for key in more if isinstance(key, tuple)]
                    if ("/", "Sys.Modify") in more or any(map(self.USEFUL.match, paths)):
                        found.append(new)
            return True

        # A few groups can be mixed in many ways. If these are too many, it only goes on from the
        # states that no other one beats.
        done = go_on(False) or go_on(True)
        return full, found, self.cut or not done

    @staticmethod
    def relevant(found):
        """The same rights without those that nobody asks for on this path."""
        return {
            key: stays
            for key, stays in found.items()
            if not isinstance(key, tuple) or "." not in key[1] or asked(*key)
        }

    @classmethod
    def before(cls, state):
        """What it has to do first, with its condition, in words."""
        step = cls.told(state)
        return step["how"] + (f" ({step['only']})" if "only" in step else "")

    @staticmethod
    def told(state, last=None):
        """What it did to get there, and then maybe one of the ways of that account."""
        roles = set().union(*(world.own_roles(who) for who, world in state.since or ()))
        put = f"put every right into the role{'s' if len(roles) > 1 else ''} "
        put = put + " and ".join(sorted(roles)) if roles else None
        last = dict(last or {"how": None, "needs": []})
        did = filter(None, [*(did or put for did in state.did), last["how"]])
        only = also(state.only, last.pop("only", None))
        only = re.sub(MADE_UP, "this new user", only)
        did = re.sub(MADE_UP, "this new user", " and ".join(did))
        return {**last, **way(did, *state.needs, *last["needs"], only=only)}


def switched_off(account):
    """What to do first if an account is disabled or expired."""
    expired = 0 < int(account.get("expire") or 0) < time.time()
    if expired or not int(account.get("enable", 1)):
        return "the account is switched off, but it can switch it on"
    return None


# ------------------------------------------------------------ nodes and storages


class Nodes:
    """Asks the nodes of the cluster, but none that does not answer a second time."""

    def __init__(self, api, rights=None, release="9"):
        self.api, self.rights = api, rights
        self.names, self.silent, self.off = [], {}, set()
        self.unsure = set()  # the nodes that did not say their version
        self.old = set()  # those that it takes for version 8, and the others for version 9
        self.used = set()  # those of them that somebody asked for
        for node in sorted(api.get("/nodes"), key=lambda node: node["node"]):
            self.names.append(node["node"])
            if node.get("status") == "offline":
                self.off.add(node["node"])
                self.silent[node["node"]] = NoAnswer(f"node {node['node']} is offline")
        # The first one is the node that it asks. Rights on packages are those of its real name.
        first = Release(release)
        self.asked = asked = self.names[0] if len(self.names) == 1 else "localhost"
        if first.known:
            text = ".".join(map(str, first))
            first = Release(text, lambda: packages_of(self, asked), self.packages)
            self.releases = {None: first, asked: first}
        else:
            self.releases = {}

    def packages(self):
        """The versions of the packages on every node that may be the one that it asks."""
        return {name: packages_of(self, name) for name in self.names if name not in self.off}

    def get(self, node, path, **params):
        if node in self.silent:
            raise self.silent[node]
        try:
            return self.api.get(f"/nodes/{quote(node)}{path}", **params)
        except (Refused, NoAnswer) as error:
            # A storage may be slow on a node that is fine. 595 means that the node which was
            # asked could not connect to this one.
            slow = path.startswith(("/storage", "/vzdump")) or path.endswith("/agent/info")
            slow = slow and error.status != 595
            if too_late(error) and not slow:
                self.silent[node] = error
            raise

    def release(self, node=None):
        """The version of this node, or of the one that it asks."""
        if node in self.releases:
            return self.releases[node]
        name, others = node or self.asked, dict if node else self.packages
        packages = functools.partial(packages_of, self, name)
        if node not in self.unsure:
            text = None
            with contextlib.suppress(Refused, NoAnswer):
                text = self.get(name, "/version").get("version")
            found = Release(text or packages().get("pve-manager"), packages, others)
            if found.known:
                self.releases[node] = found
                return found
            self.unsure.add(node)
        self.used.add(node)
        found = Release("8" if node in self.old else "9", packages, others)
        found.known = False
        return found

    def either(self, find):
        """The ways that find returns, for the versions that the nodes may have.

        If a node does not say its version, some of them may only work with 8 or only with 9.
        """

        def ways(old):
            """What it finds if only these nodes have version 8."""
            if old not in tried:
                self.old = old
                tried[old] = find()
                self.old = set()
            return tried[old]

        self.used, tried = set(), {}
        new = ways(frozenset())
        old = ways(frozenset({None, *self.names})) if self.used else new
        if new == old:
            return new
        used = sorted(self.used, key=str)
        every = frozenset(used)
        tried[every] = old

        def names_for(step, version):
            """The nodes that need this version for this way, in words."""

            def works(nodes):
                """Is it also there if only these nodes have this version?"""
                return step in ways(frozenset(nodes) if version == "8" else every - {*nodes})

            def needed(nodes):
                """Those of them without which it is not there. It tries half of them at once."""
                if works(every - {*nodes}):
                    return []
                half = len(nodes) // 2
                return needed(nodes[:half]) + needed(nodes[half:]) if half else nodes

            nodes, word = needed(used), " and "
            if not nodes and len(used) <= UNSURE_NODES and all(works([node]) for node in used):
                word = " or "
            nodes = nodes if nodes and works(nodes) else used
            names = word.join(f"node {node}" if node else "the server" for node in nodes)
            return f"{names} run{'' if ' and ' in names else 's'}"

        found = []
        for version, steps, others in (("9", new, old), ("8", old, new)):
            for step in steps:
                if step not in others:
                    only = f"if {names_for(step, version)} Proxmox VE {version}"
                    found.append({**step, "only": also(only, step.get("only"))})
                elif version == "9":
                    found.append(step)
        return found

    def each(self, node, find):
        """What find returns for this node, with None. If the node does not say its version, this
        is what it returns for 9 and for 8, with each of them.
        """
        used, old = set(self.used), self.old
        self.release(node)
        if node in self.releases:
            return [(None, find())]
        found = []
        for version in ("9", "8"):
            self.old = old | {node} if version == "8" else old - {node}
            found.append((version, find()))
        self.used, self.old = used, old
        return found


def packages_of(nodes, node):
    """The versions of the packages on this node, if the account may see them."""
    if nodes.rights is not None and "Sys.Audit" in nodes.rights.on("/nodes", node):
        with contextlib.suppress(Refused, NoAnswer):
            listed = nodes.get(node, "/apt/versions")
            return {i["Package"]: i["OldVersion"] for i in listed if i.get("OldVersion")}
    return {}


def too_late(error):
    """True if nothing came back, or a node had to give up waiting for another one."""
    if isinstance(error, NoData):
        return False
    return isinstance(error, NoAnswer) or error.status >= 595


# How two notes start, and what the result is without these storages: only a part of it.
NO_STORAGES, HIDDEN_STORAGES = "the storages of node", "there may be more storages"


def read_storages(nodes, rights, notes):
    """All storages the account can see, with the backups and CDs it may read."""
    storages, unread, down, unseen = {}, {}, {}, {}
    for node in nodes.names:
        try:
            entries = nodes.get(node, "/storage")
        except (Refused, NoAnswer) as error:
            notes.append(f"{NO_STORAGES} {node} are missing here: {error}")
            unseen[node] = str(error)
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
                    "off": set(),  # where it is disabled or does not work
                    "shared": bool(int(entry.get("shared") or 0)),
                    "backups": [],
                    "cds": set(),
                    "images": {},  # the names of all CD images on each node, or for None if shared
                    "read": set(),
                    "unknown": [],
                },
            )
            if not int(entry.get("enabled", 1)):
                storage["off"].add(node)
                continue
            if not int(entry.get("active", 1)):
                storage["off"].add(node)
                down.setdefault(name, []).append(node)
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
                if content == "iso":
                    storage["images"][None if shared else node] = {
                        str(item.get("volid")) for item in items}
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
    for name, there in down.items():
        storage, where = storages[name], one_of(there).replace("one of ", "")
        if "backup" in storage["content"] and not (storage["shared"] and storage["nodes"]):
            storage["unknown"].append(f"it does not work on {' and '.join(there)}")
        notes.append(
            f"storage {name} does not work on {where} now. What the account can do there once it "
            "works again is missing here"
        )
    for storage in storages.values():  # each node has its own files in it, if it is not shared
        if "backup" in storage["content"] and not storage["shared"]:
            storage["unknown"] += [f"it was not read on {node}: {unseen[node]}" for node in unseen]
    for (name, _, content), error in unread.items():
        if content == "backup":
            storages[name]["unknown"].append(f"it was not read {error}")
        else:
            notes.append(
                f"the CD images in storage {name} are missing here. It was not read {error}"
            )
    return storages


def hidden_storages(rights, storages, notes):
    """Say which storages it has power over although the server does not list them."""
    paths = {path for path in rights.entries if re.fullmatch("/storage/.+", path)}
    paths = {path for path in paths if path[len("/storage/") :] not in storages}
    paths = {path: rights.ask(path) for path in paths}
    paths["/storage"] = rights.below("/storage")
    for path, mine in sorted(paths.items()):
        right = held(mine, "Datastore.Allocate", path)
        if right and not mine & {"Datastore.Audit", "Datastore.AllocateSpace"}:
            notes.append(
                f"{HIDDEN_STORAGES}: the account has {right}, but may not list them. Backups that "
                "it can delete, guests that it can open from them, and CD images are missing here"
            )


def storages_for(storages, node, *content):
    """The storages of the node where it may put something of this kind, and the right to."""
    for name, storage in sorted(storages.items()):
        if storage.get("type") in NO_NEW_DISKS and "backup" not in content:
            continue
        if node in storage["nodes"] and storage["content"] & set(content):
            right = held(storage["rights"], "Datastore.AllocateSpace", f"/storage/{name}")
            if right:
                yield storage, right


def storage_for(storages, node, *content):
    return next((right for _, right in storages_for(storages, node, *content)), None)


def on_server(storage, only):
    """This condition if the backups in a storage are on a Proxmox Backup Server, or None."""
    return only if storage["type"] == "pbs" else None


def reads_and_brings(name, storage):
    """The right to use the images in a storage, and that to upload one, or None for each."""
    mine, path = storage["rights"], f"/storage/{name}"
    read = ("Datastore.Audit", "Datastore.AllocateSpace", "Datastore.Allocate")
    use = next((held(mine, right, path) for right in read if right in mine), None)
    own = held(mine, "Datastore.AllocateTemplate", path)
    if own and own.startswith("Permissions.Modify"):
        use = use or own
    return use, own


def cd_for(storages, node):
    """What it takes to use a CD image on the node, and if it can bring its own.

    None if there is no CD image. Without a node, it looks at all of them.
    """
    found = None
    for name, storage in sorted(storages.items()):
        if "iso" not in storage["content"] or not (node is None or node in storage["nodes"]):
            continue
        use, own = reads_and_brings(name, storage)
        if own and use:
            return [own, use], True
        if use and (storage["cds"] & {None, node} or (node is None and storage["cds"])):
            found = found or ([use], False)
    return found


def image_for(storages, node):
    """What it takes to upload a disk image and give a copy of it to a guest on the node.

    None if it cannot do that. Without a node, it looks at all of them.
    """
    nodes = {node} if node else set().union(*(some["nodes"] for some in storages.values()))
    for place in sorted(nodes):
        space = storage_for(storages, place, "images", "vm-vol")
        for name, storage in sorted(storages.items()):
            if space and "import" in storage["content"] and place in storage["nodes"]:
                if storage.get("type") == "esxi":  # shows the disks of another server
                    continue
                use, own = reads_and_brings(name, storage)
                if own and use:
                    return [own, use, space]
    return None


# ----------------------------------------------------------------------- guests


def parts_of(setting, first=""):
    """The parts of a setting such as "local:iso/x.iso,media=cdrom". They can be in any order.

    One of them can stand there without its name, which is the one in first.
    """
    parts = {}
    for part in str(setting).split(","):
        if not part.strip():
            continue
        name, named, value = part.partition("=")
        parts.setdefault(name if named else first, value if named else part)
    return parts


def pci_devices(config):
    """The devices of the node that this virtual machine has for itself: the name of each, if it is
    mapped, and if it may only have a part of it, see alone.
    """
    found = []
    for name, value in sorted((config or {}).items()):
        parts = parts_of(value, "host") if re.fullmatch(r"hostpci\d+", name) else {}
        part = "mdev" in parts
        if part and not re.fullmatch(r"nvidia-\d+", parts["mdev"]):
            continue
        if parts.get("mapping"):
            found.append((parts["mapping"], True, part))
        elif parts.get("host"):
            found += [(one, False, part) for one in parts["host"].split(";")]
    return found


def same_device(one, other):
    """Is this the same PCI device, such as 01:00.0? Without the last part, it is all of them."""
    (slot, _, part), (other_slot, _, other_part) = (
        name.removeprefix("0000:").partition(".") for name in (one, other)
    )
    return slot == other_slot and (part == other_part or not part or not other_part)


def all_taken(places, others):
    """Can the others together prevent every one of these places? Each of them has one place out of
    a list of its own, and nobody knows which one. A place is a list of PCI addresses.
    """

    def meet(one, other):
        return any(same_device(here, there) for here in one for there in other)

    others = [
        [(place, {n for n, mine in enumerate(places) if meet(mine, place)}) for place in other]
        for other in others
    ]
    others = [[one for one in other if one[1]] for other in others]
    others, tries = [other for other in others if other], [ALTERNATIVES]
    if sum(max(len(hits) for _, hits in other) for other in others) < len(places):
        return False

    def fill(free, left, held):
        for number, other in enumerate(left) if free else ():
            for place, hits in other:
                tries[0] -= 1
                if tries[0] < 0:
                    return True  # too many to try them all, so better a condition too many
                if min(free) in hits and not any(meet(place, one) for one in held):
                    if fill(free - hits, left[:number] + left[number + 1 :], [*held, place]):
                        return True
        return not free

    return fill(set(range(len(places))), others, [])


def file_of(value):
    """The volume, folder or device in the setting of a disk or drive."""
    parts = parts_of(value)
    return next((parts[name] for name in ("file", "volume", "") if name in parts), "")


def is_on(setting):
    """Read a Proxmox setting such as "1", "enabled=1,type=virtio" or "0"."""
    return parts_of(setting, "enabled").get("enabled", "0").lower() in ("1", "on", "yes", "true")


def is_cloud_init(value):
    """Is this the drive with the settings for cloud-init? Proxmox VE goes by the name too."""
    kinds = r"raw|qcow2?|qed|vmdk|cloop"
    return bool(re.search(rf"[:/](vm-\d+-)?cloudinit(\.({kinds}))?$", file_of(value)))


def is_cd(value):
    """Is this drive a CD drive? The one for cloud-init does not count."""
    empty = file_of(value) in ("none", "cdrom")
    return empty or parts_of(value).get("media") == "cdrom" and not is_cloud_init(value)


def starts_from_cd(config):
    """True if a virtual machine tries its CD drive before its disks."""
    boot = str(config.get("boot", ""))
    first = re.search(r"order=([a-z]+\d+)", boot)
    if first:
        return is_cd(config.get(first[1]))
    return bool(re.match("(legacy=)?d", boot))


def starts_from_disk(config):
    """Is an installed disk among the enabled boot devices? A data CD cannot replace it."""
    disk = system_disk(config)
    if not disk or is_cd(config[disk]) or file_of(config[disk]) in ("", "none", "cdrom"):
        return False
    boot = parts_of(config.get("boot", ""), "legacy")
    if "order" in boot:
        return disk in boot["order"].split(";")
    return "boot" not in config or "c" in boot.get("legacy", "")


def has_cd_slot(config):
    """Can it add or replace a CD without taking an attached hard disk away?"""
    return config is None or any(
        f"{bus}{number}" not in config or is_cd(config[f"{bus}{number}"])
        for bus, count in (("ide", 4), ("sata", 6), ("scsi", 31)) for number in range(count)
    )


def on_one_of(nodes):
    """The condition that a guest is on one of these nodes."""
    names = nodes if len(nodes) < 6 else [*nodes[:4], f"one of {len(nodes) - 4} others"]
    return f"if the guest is on node {' or '.join(names)}"


def lock_of(guest):
    """The condition to change, copy, start or stop a guest, if something has locked it."""
    lock = guest.get("lock")
    if lock == "suspended":
        return "once somebody resumes it, as it is suspended"
    return f"once it is not locked any more ({lock})" if lock else None


def resumes(config):
    """Does this machine go on from its saved memory at its next start? Then what waits for a start
    has to wait for the one after it.
    """
    return bool(config and (config.get("lock") == "suspended" or "vmstate" in config))


def unlocked(guest, step, mine):
    """A way into a guest itself, with the condition for a guest that is locked. mine are the
    rights on it, which can be others than now if the way moves it first.
    """
    known = lock_of(guest) and lock_of(guest) in step.get("only", "")
    if known or not any(blocked(guest, need) for need in step["needs"]):
        return step
    if guest["lock"] == "suspended" and "VM.PowerMgmt" in mine:
        needs = [*step["needs"], *({"VM.PowerMgmt"} - {*step["needs"]})]
        return {**step, "how": f"resume it, {step['how']}", "needs": needs}
    return {**step, "only": also(step.get("only"), lock_of(guest))}


def may_run(guest):
    """True for a guest that runs, and for one whose state the server does not know."""
    return guest.get("status") in ("running", "unknown")


def blocked(guest, need):
    """Does the lock of a guest keep the account from what it needs this privilege for?"""
    if need == "VM.PowerMgmt" and guest.get("lock") in ("suspended", "mounted"):
        return False  # both can start and stop
    able = r"VM\.(Config\.\w+|PowerMgmt|Backup|Migrate|Snapshot(\.Rollback)?)"
    return bool(guest.get("lock") and re.fullmatch(able, need))


def restart(rights, instead=None):
    """What it takes to restart a guest, what to call it, and a condition.

    instead has the same for something else that restarts it, such as a backup.
    """
    if "VM.PowerMgmt" in rights:
        return ["VM.PowerMgmt"], "restart it", None
    return instead or ([], None, None)


def vm_ways(rights, config, cd, version, instead=None, image=None):
    """Ways into a virtual machine. config is None if the account may not read it.

    cd is what cd_for returns, and image what image_for returns. For instead see restart.
    """
    ways, switch, only = [], [], "if the agent runs in the guest and allows it"
    power, again, _ = restart(rights, instead)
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
            ways.append(way(how, *sorted(full), *switch, only=only))
        else:
            if AGENT + "FileWrite" in rights:
                how = first + "write any file as root or SYSTEM with the guest agent"
                ways.append(way(how, AGENT + "FileWrite", *switch, only=only))
            if AGENT + "FileRead" in rights:
                how = first + "read any file with the guest agent"
                ways.append(way(how, AGENT + "FileRead", *switch, only=only, reads=True))
    system = str((config or {}).get("ostype") or "other")
    has_drive = any(
        re.fullmatch(DRIVE, name) and is_cloud_init(value) for name, value in (config or {}).items()
    )
    how = "set a new password or SSH key with cloud-init" + (f" and {again}" if again else "")
    if "user=" in str((config or {}).get("cicustom", "")):  # the node takes only this file then
        how = f"{NO_CUSTOM}, {how}"
    adds_drive, installed = None, CLOUDBASE if system.startswith("w") else CLOUD_INIT
    room = has_cd_slot(config)
    replaces = not room and "VM.Config.Disk" in rights
    for_slot = ["VM.Config.Disk"] if replaces else []
    spare = "if it can spare a disk drive" if replaces else None
    if (room or replaces) and {"VM.Config.Cloudinit", "VM.Config.CDROM"} <= rights and (
        re.match("l|w|other", system)
    ):
        needs = ["VM.Config.Cloudinit", "VM.Config.CDROM", *power]
        if replaces:
            needs.append("VM.Config.Disk")
        first = ("replace a secondary disk drive with a cloud-init drive" if replaces else
                 "add a cloud-init drive")
        adds_drive = way(f"{first}, {how}", *needs, only=also(installed, spare, later))
    if has_drive or (config is None and not adds_drive):
        drive = installed if has_drive else also("if it has a cloud-init drive", installed)
        if "VM.Config.Cloudinit" in rights:
            ways.append(way(how, "VM.Config.Cloudinit", *power, only=also(drive, later)))
        elif "VM.Config.Network" in rights and not version.has(CLOUD_INIT_HAS_ITS_OWN_RIGHT):
            only = version.before(CLOUD_INIT_HAS_ITS_OWN_RIGHT)
            ways.append(way(how, "VM.Config.Network", *power, only=also(drive, only, later)))
    other = "" if not power else again.removeprefix("restart it")  # such as " with a backup"
    other += ", which restarts it" * bool(other)
    before, screen, shows, first = len(ways), screen_of(config), [], ""
    if screen is None and "VM.Config.HWType" in rights:
        screen, shows, first = "", ["VM.Config.HWType"], "delete its setting vga, "
    if cd and "VM.Config.CDROM" in rights and (room or replaces):
        (images, own), needs = cd, ["VM.Config.CDROM", *power, *for_slot]
        only = also(ENCRYPTED, spare)
        order = [] if starts_from_cd(config or {}) else ["VM.Config.Disk"]
        alone = own and rights.issuperset(order)
        # With a screen, it can choose the CD in the boot menu.
        if {"VM.PowerMgmt", "VM.Console"} <= rights and screen is not None and not (
            screen and alone
        ):
            if not own:
                only += " and one of the CD images starts a system"
            only = also(only, screen or None)
            how = f"{first}start it from another CD and open its disk"
            if replaces:
                how = (f"{first}replace a secondary disk drive with another CD, "
                       "start it from that and open its disk")
            ways.append(way(how, *needs, "VM.Console", *shows, *images, only=only))
        elif alone:
            how = "upload a CD image that opens the disk by itself"
            how += (", replace a secondary disk drive with it and start it from that" if replaces
                    else " and start it from that")
            how += other
            ways.append(way(how, *needs, *order, *images, only=also(only, later)))
    if image and "VM.Config.Disk" in rights and len(ways) == before:
        how = "upload a disk image that opens the disk by itself and start it from that"
        needs = ["VM.Config.Disk", *power, *image]
        ways.append(way(how + other, *needs, only=also(ENCRYPTED, later)))
    attached = any(
        re.fullmatch(DRIVE, name) and is_cd(value) and file_of(value) not in ("", "none", "cdrom")
        for name, value in (config or {}).items()
    )
    existing_cd = len(ways) == before and attached and screen is not None and {
        "VM.PowerMgmt", "VM.Console"
    } <= rights
    only, shell = has_open_menu(config, bool(shows)), BOOT_SHELL
    if "VM.Console" in rights and only:
        if power and (shows or "VM.Backup" not in power):
            ways.append(way(f"{first}{again} and {shell}", "VM.Console", *power, *shows, only=only))
        else:
            only = also("if Ctrl+Alt+Del restarts it", only, later if shows else None)
            how = f"{first}press Ctrl+Alt+Del on its console and {shell}"
            ways.append(way(how, "VM.Console", *shows, only=only))
    if existing_cd:
        # The boot menu can select a medium already attached to this guest. It need not
        # replace the medium, change the boot order or have access to another CD image.
        ways.append(way(
            first + ATTACHED_CD, "VM.Console", *power, *shows,
            only=also(ENCRYPTED, "if it can boot a system from an attached CD", screen or None),
            boot=config,
        ))
    data_cd = cd and cd[1] and "VM.Config.CDROM" in rights and not has_drive and (room or replaces)
    if data_cd and re.match("l|other", system):
        # A NoCloud seed is an ordinary, non-bootable ISO. It does not use the
        # node's cloud-init drive or its configuration privilege.
        disk = system_disk(config or {})
        if disk and (is_cd(config[disk]) or file_of(config[disk]) in ("", "none", "cdrom")):
            disk = None
        own_system = starts_from_disk(config or {})
        selects = disk and not own_system and "VM.Config.Disk" in rights
        if own_system or selects or config is None:
            how = "upload a CD image with cloud-init settings, "
            how += "replace a secondary disk drive with it" if replaces else "attach it"
            how += f" and {again}" if again else ""
            choose = ["VM.Config.Disk"] if selects else []
            after = {**config, "boot": f"order={disk}"} if selects else None
            if selects:
                how = f"set its boot disk to {disk}, {how}"
            linux = "it runs Linux and " if system == "other" else ""
            only = f"if {linux}cloud-init in it accepts settings from that CD"
            unknown = "if it has no other cloud-init drive" if config is None else None
            ways.append(way(
                how, "VM.Config.CDROM", *for_slot, *choose, *power, *cd[0],
                only=also(only, unknown, spare, later),
                **({"then": after, "boot": after} if after else {}),
            ))
    if config and screen is not None and {"VM.Config.Disk", "VM.Console"} <= rights:
        primary = system_disk(config)
        disks = [name for name, value in sorted(config.items()) if re.fullmatch(DRIVE, name)
                 and file_of(value) not in ("", "none", "cdrom")
                 and not is_cd(value) and not is_cloud_init(value)]
        primary = primary if primary in disks else next(iter(disks), None)
        for disk in disks if len(disks) > 1 else ():
            if disk == primary:
                continue
            booted = {**config, "boot": f"order={disk}"}
            if shows:
                booted.pop("vga", None)
            how = f"{first}set its boot disk to {disk}"
            how += f", {again} and open its other disks" if again else " and open its other disks"
            only = "if that disk starts a system whose administrator login it can use"
            serial = screen.replace("boot menu", "login prompt") if screen else None
            ways.append(way(
                how, "VM.Config.Disk", *power, "VM.Console", *shows,
                only=also(ENCRYPTED, only, serial, later), then=booted, boot=booted,
            ))
    if adds_drive and not has_drive:
        ways.append(adds_drive)
    if config is None:
        ways = [{**step, "only": also(step.get("only"), UNREAD)} for step in ways]
    return ways


def screen_of(config):
    """The condition to use a virtual machine while it starts, "" if there is none.

    None if it has neither a screen nor a serial port that the console can show.
    """
    fields = str((config or {}).get("vga", "")).split(",")
    kinds = [field.removeprefix("type=") for field in fields if re.match("type=|[^=]*$", field)]
    if not re.match("none|serial", kinds[0] if kinds else ""):
        return ""
    # A port can also lead to a device of the node, and then the console does not show it.
    ports = [name for name in config if re.fullmatch(r"serial\d+", name)]
    shown = any(config[name] == "socket" for name in ports)
    return "if it shows its boot menu on the serial port" if shown else None


def has_open_menu(config, shown=False):
    """The condition to start a root shell from the boot menu of a virtual machine, or None.

    With shown, it gets a screen first, whatever its settings say.
    """
    system = str((config or {}).get("ostype") or "other")
    screen = "" if shown else screen_of(config)
    if screen is None or not re.match("l|other", system):
        return None
    linux = "it runs Linux, and " if system == "other" else ""
    return also(f"if {linux}neither its boot menu nor its disk has a password", screen or None)


def with_answer(ways, commands):
    """The ways into a running guest, now that its agent has said which commands it allows.

    commands is None if it does not answer.
    """
    known, end = [], " with the guest agent"
    for step in ways:
        does = step["how"].removesuffix(end)
        if does not in dict(AGENT_DOES):
            known.append(step)
        elif commands is None:
            only = "once the agent runs in the guest, which it does not now, and if it allows it"
            unsure = UNREAD if UNREAD in step.get("only", "") else None
            known.append({**step, "only": also(only, unsure)})
        else:
            every = does == AGENT_DOES[0][0]
            able = [what for what, needs in AGENT_DOES if needs <= commands]
            able = [what for what in able if every or what == does]
            if "exec" in commands:
                able = able[:1]  # who runs commands needs nothing else
            for what in sorted(able, key=lambda what: what.startswith("set")):
                only = "if it accepts a login with a password" if what[:3] == "set" else None
                reads = {"reads": True} if what[:4] == "read" else {}
                if not reads or not any(text.startswith("write") for text in able):
                    known.append(way(what + end, *step["needs"], only=only, **reads))
    return known


def withdrawn(config, later):
    """The settings after the next start without some changes that wait, and which these are.

    For a virtual machine, this takes any right to change settings, whatever the change is. But
    drives, networks and devices need more, and who has that can also set them again.
    """
    # Known gap: not confirmed on a real server yet.
    own = rf"{VOLUME}|(net|serial|parallel|usb|hostpci|rng|virtiofs)\d+|tags"
    names = [
        name
        for name in sorted({*config, *later})
        if config.get(name) != later.get(name) and not re.fullmatch(own, name)
    ]
    for back in [[name] for name in names] + [names] * (len(names) > 1):
        mixed = {name: value for name, value in later.items() if name not in back}
        yield {**mixed, **{name: config[name] for name in back if name in config}}, back


def after_restart(direct, config, read_later, runs, power, sets=None, unsure=lambda later: None):
    """The ways into a guest that may have settings which wait for its next start.

    direct returns the ways for some settings, and read_later the settings after the next start.
    It is not asked if the account surely gets in now without a restart. power is what the
    account needs to restart the guest, and sets the one to withdraw a change that waits. unsure
    returns the condition for a start with the later settings, such as if they are not known.
    """
    needs, again, able = power

    def waits(step):
        return bool({*needs} & {*step["needs"]}) or LATER in step.get("only", "")

    every = direct(config)
    now = [step for step in every if not waits(step)]
    if runs and now == every and any(rank(step) == (0, 0) for step in now):
        return every
    later = read_later()
    steps, starts = direct(later), unsure(later)

    def started(step, *only):
        only = also(starts, step.get("only"), *only)
        return {**step, "only": only} if only else step

    def effort(step):
        """If the guest is off and it may not start it, all ways have to wait for that."""
        waits = runs or again or LATER in step.get("only", "")
        return rank(step if waits else {**step, "only": also(step.get("only"), LATER)})

    if later == config:
        return [started(step) if waits(step) or not runs else step for step in steps]
    for mixed, back in withdrawn(config, later) if sets else ():
        for step in direct(mixed):
            cost, easiest = effort(step), min(map(effort, steps), default=(4, 0))
            # The same effort can depend on different software in the guest. Keep that
            # alternative unless an existing way has no additional conditions.
            different = not any(
                conditions_of(other) <= conditions_of(step)
                for other in steps if effort(other) <= cost
            )
            if (cost < easiest or cost == easiest and different) and (waits(step) or not runs):
                how = f"withdraw its waiting change of {' and '.join(back)}, {step['how']}"
                listed = any(need.startswith("VM.Config.") for need in step["needs"])
                needed = [*step["needs"], *([] if listed else [sets])]
                steps.append({**step, "how": how, "needs": needed})
    if not runs:
        return [started(step) for step in steps]
    ways, known = list(now), {step["how"] for step in now}
    for step in steps:
        if waits(step):
            ways += [started(step)] if step["how"] not in known else []
        elif step["how"] not in known and again:
            how = f"{again}, which applies its waiting changes, and {step['how']}"
            ways.append(started({**step, "how": how, "needs": [*step["needs"], *needs]}, able))
        elif step["how"] not in known:
            ways.append({**step, "only": also(step.get("only"), LATER)})
    if needs == ["VM.PowerMgmt"] and not any(BOOT_SHELL in step["how"] for step in ways):
        for step in every:  # a reset does not apply what waits
            if step["how"] == f"{again} and {BOOT_SHELL}":
                ways.append({**step, "how": f"reset it and {BOOT_SHELL}"})
    if needs == ["VM.PowerMgmt"] and not any(
        step["how"] == f"reset it and {ATTACHED_CD}" for step in ways
    ):
        for step in every:
            if step["how"] == ATTACHED_CD:
                ways.append({**step, "how": f"reset it and {ATTACHED_CD}"})
    return ways


def container_ways(rights, config, version, instead=None):
    """Ways to become root in a container. For instead see restart."""
    if "VM.Console" in rights and (config or {}).get("cmode") == "shell":
        return [way("open its console, which is a root shell", "VM.Console")]
    if "VM.Config.Options" not in rights:
        return []
    needs, only = ["VM.Config.Options"], None
    if "VM.Console" in rights:
        how, needs = "switch its console to a root shell", ["VM.Console", *needs]
    elif version.has(START_COMMAND) is not False:
        how = "give it another start command, which runs as root,"
        only = version.since(START_COMMAND)
    else:
        return []
    power, again, able = restart(rights, instead)
    unread = UNREAD if config is None else None
    waits = way(how.rstrip(","), *needs, only=also(only, LATER, unread))
    if not power:
        return [waits]
    found = [way(f"{how} and {again}", *needs, *power, only=also(only, able, unread))]
    # If it needs more than a node that can run it, a move is no easier than to wait.
    return [*found, waits] if " and " in (able or "") else found


def networks(config):
    """The name of every bridge or network that the guest uses, with its VLANs."""
    for name, value in sorted(config.items()):
        if re.fullmatch(r"net\d+", name):
            parts = parts_of(value)
            yield parts.get("bridge"), parts.get("tag"), parts.get("trunks")


def has_other_networks(guest, config):
    """Do these older settings of a guest have a network that it does not use now?"""
    return bool({name for name, *_ in networks(config or {})} - guest.get("networks", set()))


def uid_of(config):
    """What tells a guest from an earlier one with the same number, or None in older versions."""
    return parts_of((config or {}).get("meta", "")).get("uid")


def vlans(text):
    """All VLANs in a list such as "5;20-30"."""
    for part in text.split(";"):
        first, _, last = part.partition("-")
        yield from range(int(first), max(int(first), int(last or 0)) + 1)


def has_folder(config):
    """True if a container uses a folder of the node, which only root may restore."""
    return any(
        re.match(r"mp\d", name) and file_of(value).startswith("/")
        for name, value in config.items()
    )


def left_out(config):
    """The disks and folders of a guest that are not in its backups."""
    for name, value in sorted(config.items()):
        parts = parts_of(value)
        if re.fullmatch(r"mp\d+", name) and not is_on(parts.get("backup")):
            yield name
        if re.fullmatch(DRIVE, name) and parts.get("media") != "cdrom":
            if not is_on(parts.get("backup", "1")):
                yield name


def files_of(config):
    """The CD images that a guest uses, and the other files of the node that its start needs."""
    drives = [value for name, value in config.items() if re.fullmatch(DRIVE, name)]
    images = {volume_in(value) for value in drives if is_cd(value)} - {None}
    others = {config["hookscript"]} if "hookscript" in config else set()
    if any(map(is_cloud_init, drives)):
        others |= {volume_in(value) for value in parts_of(config.get("cicustom", "")).values()}
    return sorted(images), sorted(others - {None})


def devices_of(config):
    """The devices of the node that a guest names by their path. It does not start without them."""
    names = r"(dev|serial|parallel)\d+"
    paths = {parts_of(value, "path").get("path") for name, value in (config or {}).items()
             if re.fullmatch(names, name)}
    return sorted(path for path in paths if path and path.startswith("/dev/"))


def of_disks(kind, config):
    """The setting of every disk of a guest, also of those for its firmware."""
    names = r"rootfs|mp\d+" if kind == "lxc" else rf"{DRIVE}|efidisk0|tpmstate0"
    for name, value in config.items():
        if re.fullmatch(names, name) and parts_of(value).get("media") != "cdrom":
            yield value


def has_quota(config):
    """Does a disk in a backup of this container have a quota? An unprivileged one does not start
    with that.
    """
    saved = {name: value for name, value in config.items() if name not in left_out(config)}
    return any(is_on(parts_of(value).get("quota")) for value in of_disks("lxc", saved))


def newest_first(snapshots):
    """The snapshots of a guest in this order. Each one is newer than its parent, even if both are
    from the same second or somebody set the clock back.
    """
    named = {entry["name"]: entry for entry in snapshots}

    def age(entry):
        line = [entry]
        while (before := named.get(line[-1].get("parent"))) and before not in line:
            line.append(before)
        return max(int(one.get("snaptime") or 0) for one in line), len(line)

    return sorted(snapshots, key=age, reverse=True)


def owner_of(volume):
    """The number of the guest that a volume belongs to, or None."""
    owner = owner_in_volume(volume)
    return int(owner) if owner else None


def owner_in_volume(volume):
    """The number of its guest, as the name of a volume has it, maybe with zeros in front.

    In a storage with files, this is the folder, whatever the name of the file says. In the
    others it is in the name. The disk that a linked clone was made from comes before both.
    """
    name = volume.partition(":")[2]
    found = re.fullmatch(r"(?:\d+/[^/\s]+/)?(\d+)/[^/\s]+", name) or re.fullmatch(
        r"(?:(?:base|basevol)-\d+-[^/\s]+/)?(?:vm|base|subvol|basevol)-(\d+)-[^/\s]+", name
    )
    return found[1] if found else None


def is_base(volume):
    """True for the disk of a template."""
    return bool(re.search(r"[:/](base|basevol)-[^/]*$", volume))


def volume_in(value):
    """The volume in a setting like "local:100/vm-100-disk-0.raw,size=8G", or None."""
    file = file_of(value)
    return file if re.match("[^:/]+:.", file) else None


def system_disk(config):
    """The disk that a virtual machine starts from, or None if it has no disk at all."""
    kinds, disks = ("ide", "scsi", "virtio", "sata"), []  # Proxmox looks in this order
    for name, value in config.items():
        found = re.fullmatch(DRIVE, name)
        if found and parts_of(value).get("media") != "cdrom" and not is_cloud_init(value):
            disks.append((kinds.index(found[1]), int(name[len(found[1]) :]), name))
    disks = [name for *_, name in sorted(disks)]
    order = re.search(r"order=([^,]*)", str(config.get("boot")))
    order = order[1].split(";") if order else [config.get("bootdisk")]
    return next((name for name in order if name in disks), disks[0] if disks else None)


def disks_in(guest, config):
    """The disks of a guest, the one that it starts from first and those not in use last."""
    kind, node = guest["type"], guest["node"]
    names = r"rootfs|mp\d+" if kind == "lxc" else DRIVE
    first, found = "rootfs" if kind == "lxc" else system_disk(config), []
    for name, value in config.items():
        volume, idle = volume_in(value), bool(re.fullmatch(r"unused\d+", name))
        is_disk = parts_of(value).get("media") != "cdrom"
        if kind == "qemu" and is_cloud_init(value):
            continue  # the server neither copies nor imports it like a disk
        if volume and (idle or re.fullmatch(names, name)) and is_disk:
            root = root_of(guest.get("users"), value) if kind == "lxc" and not idle else None
            found.append(Disk(name, volume, node, kind, idle, root))
    return sorted(found, key=lambda disk: (disk.idle, disk.name != first, disk.name))


def users_of(config):
    """Which users of the node those in a container are: the first ones in there and on the node,
    and how many. This is empty in a privileged one, as they are the same.
    """
    maps = [
        re.fullmatch(r"([ug])\s+(\d+)\s+(\d+)\s+(\d+)\s*", str(value))
        for name, value in config.get("lxc") or ()
        if name in ("lxc.idmap", "lxc.id_map")
    ]
    if maps:  # these count, whatever else is there
        return tuple((found[1], *map(int, found.groups()[1:])) for found in maps if found)
    return USERS if is_on(config.get("unprivileged")) else ()


def without_users(config, **more):
    """The settings of a container after a restore. Only root keeps the lines with users in it."""
    return {**config, "lxc": (), **more}


def root_of(users, setting):
    """The user and the group on the disk of a container to which the files of its root belong.

    None if nobody knows.
    """
    if not users:
        return None if users is None else (0, 0)
    own, found = str(parts_of(setting).get("idmap", "")), []
    for kind in "ug":
        maps = [(first, there) for name, first, there, _ in users if name == kind]
        if own == "passthrough":
            maps = [(0, 0)]
        for part in own.split(";"):
            if part.startswith(f"{kind}:0:"):
                maps.insert(0, (0, int(part.split(":")[2])))
        found.append(next((there for first, there in maps if first == 0), None))
    return None if None in found else tuple(found)


def no_folder(config, newer):
    """The settings with which a virtual machine does not start with a folder of its node.

    newer is true if its version has SHARES_WITHOUT_SIZE.
    """
    wrong = []
    if config is None or "memory" in re.split(r"[,;\s]+", str(config.get("hotplug"))):
        wrong.append("hotplug")
    if not newer and not is_on((config or {}).get("numa")):
        if not re.fullmatch(r"\d+", str((config or {}).get("memory"))):
            wrong.append("memory")
    return wrong


def has_member(rights, pool):
    """Does a guest, storage or network have rights that seem to come from this pool?"""
    gives, acl = rights.ask(pool), rights.world.acl if rights.world else ()
    return any(
        gives <= rights.ask(path) and not gives <= rights.lasting[path]
        for path in rights.entries
        if re.fullmatch(r"/vms/\d+|/storage/[^/]+|/sdn/zones/[^/]+/.+", path) and path not in acl
    )


def without_repeats(places):
    """Only the first of all places where the account has the same rights, as in many pools."""
    found = {}
    for place in places:
        rights, during = frozenset(place.rights), frozenset(place.during)
        found.setdefault((rights, during, tuple(place.needs), place.known, place.stop), place)
    return list(found.values())


def place_number(place):
    """The fixed number of a destination, if it has one."""
    found = re.fullmatch(r"the new guest (\d+)", place.name)
    return place.number if place.number is not None else int(found[1]) if found else None


def firsts(machines):
    """The first one of each kind on each node, as the others there are no better.

    One that takes a new snapshot does not work with every disk, so that others stay too.
    A fixed guest number can own volumes that another one cannot attach.
    """
    kinds = {(m.kind, m.node, m.users, m.plug[3], m.number): m for m in reversed(machines)}
    return list(kinds.values())[::-1]


def takes_password(config):
    """True if a restore can set the root password, and the console then asks for it."""
    init = str(config.get("entrypoint", "/sbin/init")).split()[:1]
    return config.get("ostype") != "unmanaged" and init == ["/sbin/init"]


def on_network(config):
    """True if a guest is on a network, so that somebody may reach it with SSH."""
    return any(name for name, *_ in networks(config))


OPENVZ = "openvz"  # a container of Proxmox VE 3, with settings in another format


def backup_kind(item):
    """Is this the backup of a container ("lxc") or of a virtual machine ("qemu")?"""
    kind = type_of(item)
    return "lxc" if kind == OPENVZ else kind


def is_tar(item):
    """Is this a backup of a virtual machine from before Proxmox had a format of its own?"""
    old = re.search(r"\.(tar|tgz)(\.\w+)?$", str(item.get("volid")))
    return bool(old) and type_of(item) == "qemu"


def type_of(item):
    """What the server calls the kind of guest in a backup."""
    if item.get("subtype") in ("lxc", "qemu", OPENVZ):
        return item["subtype"]
    # The name of the storage, and words after the number, can look like a type as well.
    found = re.match(r"[^:/]*:backup/(?:vzdump-(lxc|openvz)-|(ct)/)", str(item.get("volid")))
    return (found[1] or "lxc") if found else "qemu"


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

    def __init__(self, api, nodes, rights, storages, notes):
        self.api, self.nodes, self.rights, self.storages = api, nodes, rights, storages
        self.release, self.notes = nodes.release, notes
        self.asker = rights  # those of the account that asks, see look_again
        self.targets = {}
        self.copied = None, {}  # see copies_once
        self.opened = {}  # see opens
        self.found_media = {}  # see media
        self.slow = set()  # nodes and their storages that did not answer about a backup
        self.waited = 0  # seconds that it spent on questions to guest agents
        self.agents = {}  # what these said, see agent_of
        self.read = {}  # the settings in the backups that it looked at
        self.older = 0  # how many of these are not the newest
        self.made = {}  # see new_machines
        self.unseen = {}  # see unseen_ways
        self.divided = {}  # see alone
        self.templates = {}  # which storages have a template for a container
        self.maps = {}  # the mapped devices of every node
        self.here = {}  # the bridges and networks of every node that listed them
        self.entered = set()  # those that only a permission names, which may be gone
        # Where each network will be once all changes are applied, and where it is now. These are
        # the zones where it can be, and a condition for each if the server does not say which.
        self.sites = {}
        self.bridges = {}  # the nodes where each bridge is certain not to be such a network
        self.waiting = set()  # the networks that no node has before a change is applied
        self.lists_failed = self.other_zones = False  # see find_zones and hiding
        self.named, self.vlans = {}, {}  # the zones and VLANs that permissions name, by network
        self.zones = self.find_zones()
        self.trunks = {}  # see on_trunk
        try:
            self.replicated = {str(job["guest"]) for job in api.get("/cluster/replication")}
        except (Refused, NoAnswer):
            self.replicated = None
        # A new guest gets the rights of /vms, and those of the pool that it is made in.
        others = rights.below("/vms")
        self.places = [Place("as a new guest", "a new guest", others, ["VM.Allocate"], None, False,
                             others)]
        pools = {path for path in rights.entries if path.startswith("/pool/")}
        self.old_pools = ()  # those that only a permission names, as no list has them
        asker = rights.now or rights  # these lists have what it may see now, not after a change
        try:
            listed = {f"/pool/{pool['poolid']}" for pool in api.get("/pools")}
            # The list has every pool that it may see, so an entry for another one is a mistake.
            hidden = {path for path in pools - listed if "Pool.Audit" not in asker.ask(path)}
            pools = listed | hidden
            hidden = {path for path in hidden if not has_member(asker, path)}
            self.old_pools = {path[len("/pool/") :] for path in hidden}
        except (Refused, NoAnswer) as error:
            if error.status != 403:
                self.old_pools = {path[len("/pool/") :] for path in pools}
            if error.status != 403 or any(
                "Pool.Audit" in mine for path, mine in asker.entries.items()
                if path == "/" or path == "/pool" or path.startswith("/pool/")
            ):
                self.notes.append(f"the pools could not be read: {error}")
        self.pools = {path[len("/pool/") :]: rights.ask(path) for path in sorted(pools)}
        for name in sorted(rights.world.unread) if rights.world else ():
            self.notes.append(
                f"the members of the pool {name} could not be read. What the account can do with "
                "them because of this pool can be missing here"
            )
        # An entry on /vms can take away what a pool gives, and not every account sees that.
        unsure = rights.world is None and not others and not self.shows_pool_rights()
        denied = NO_DENIAL if unsure else None

        def add(there, name, title, *needs, known=None):
            during = there | others  # the server takes both while it makes the guest
            if held(during, "VM.Allocate"):
                place = f"a new guest in {title}"
                self.places.append(
                    Place(f"as {place}", place, rights.in_pool(there, name),
                          [*needs, "VM.Allocate"], also(known, denied) or None, False, during)
                )

        for name, mine in self.pools.items():
            add(mine, name, f"the pool {name}", known=self.old_pool(name))
        # What it may do in a pool that it makes, or that the server does not list for it
        unseen, sees = rights.below("/pool"), "Pool.Audit" in asker.below("/pool")
        paths = [f"/pool/{name}" for name in self.pools]
        self.sees_pools = sees and all(
            "Pool.Audit" in asker.ask(path) and "Pool.Audit" in asker.below(path) for path in paths
        )
        if rights.world and rights.world.hidden(rights.who):  # there is one that is not listed
            self.sees_pools = False
        self.new_pool = unseen if held(unseen, "Pool.Allocate") else None
        self.other_pool = None if sees else unseen
        if self.new_pool:
            add(unseen, None, "a new pool", "Pool.Allocate")
        elif self.other_pool is not None:
            add(unseen, None, "a pool", known=KNOWS_POOL)
        self.places = without_repeats(self.places)
        self.unclear = set()  # the numbers for which the server did not say if there is a guest
        self.numbers = self.free_numbers()

    def free_numbers(self):
        """Places for a new guest with a number on which the account has rights of its own."""
        listed = {str(guest["vmid"]) for guest in self.api.get("/cluster/resources", type="vm")}
        others, found = self.rights.below("/vms"), {}
        for path in sorted(self.rights.entries):
            number, mine = path[len("/vms/") :], self.rights.ask(path)
            if not re.fullmatch(r"/vms/\d+", path) or number in listed:
                continue
            if held(mine, "VM.Allocate") and not mine <= others:
                if not self.refusal(number):
                    name = f"the new guest {number}"
                    found[number] = Place(
                        f"as {name}", name, mine, ["VM.Allocate"], None, False, mine
                    )
        return list(found.values())

    def disk_numbers(self, numbers):
        """Keep useful disk owners as destinations, including creation in a pool."""
        existing = {place.name for place in self.numbers}
        for number in sorted(numbers - {None}):
            mine = self.rights.ask(f"/vms/{number}")
            if number < 100:
                continue
            candidates = []
            name = f"the new guest {number}"
            if held(mine, "VM.Allocate") and name not in existing:
                candidates.append(Place(
                    f"as {name}", name, mine, ["VM.Allocate"], None, False, mine, number,
                ))
            for place in self.places[1:]:
                match = re.fullmatch(r"a new guest in the pool (.+)", place.name)
                pool = match[1] if match else None
                there = self.pools[pool] if pool else self.new_pool or self.other_pool or set()
                during = mine | there
                if not all(held(during, need) for need in place.needs):
                    continue
                title = place.name.replace("a new guest", name, 1)
                if title in existing:
                    continue
                guest = {"vmid": number, "mine": mine}
                after = self.rights.in_pool(there, pool, guest)
                denied = (f"if no entry on /vms/{number} takes its rights away"
                          if self.rights.world is None and not mine else None)
                candidates.append(Place(
                    f"as {title}", title, after, place.needs,
                    also(place.known, denied) or None, False, during, number,
                ))
            if candidates and not self.refusal(number):
                self.numbers += candidates
                existing.update(place.name for place in candidates)
                self.made.clear()  # earlier candidates did not include these destinations

    def seconds(self, place, places):
        """Clone destinations distinct from the restored template's fixed number."""
        number = place_number(place)
        return [other for other in places if number is None or place_number(other) != number]

    def old_pool(self, name):
        """The condition for a way through this pool, if nobody knows whether it still exists."""
        return STILL.format(f"pool {name}") if name in self.old_pools else None

    def shows_pool_rights(self):
        """Does a guest in a pool have the rights of this pool, so that nothing denies them?"""
        for guest in self.api.get("/cluster/resources", type="vm"):
            there, path = self.pools.get(guest.get("pool")), f"/vms/{guest['vmid']}"
            # An entry of its own would replace the one on /vms.
            if there and not self.rights.lasting.get(path) and there <= self.rights.ask(path):
                return True
        return False

    def find_zones(self):
        """The zone of every bridge and network that the account can use."""
        lists, failed, unsure, spots = [], [], set(), {}
        asker = self.rights.now or self.rights
        for path in {*self.rights.entries, *(asker.world.acl if asker.world else asker.entries)}:
            if path.startswith("/sdn/zones/"):
                zone, name, *vlan = [*path.split("/")[3:], None][: 3]
                self.named.setdefault(name, set()).add(zone)
                if vlan and vlan[0]:
                    self.vlans.setdefault(path.rpartition("/")[0], []).append(path)
        self.other_zones = asker.world is None or any(
            asker.world.is_denied(asker.who, pool) for pool in asker.world.hidden(asker.who)
        )
        for when in ({}, {"running": 1}):
            nets = []
            try:
                nets = self.api.get("/cluster/sdn/vnets", **when)
            except (Refused, NoAnswer) as error:
                if error.status != 501:  # version 8 can be without any of this
                    failed.append(len(lists))
                    why = f"the networks of the zones could not be read: {error}"
                    self.notes += [why] if why not in self.notes else []
            lists.append({net["vnet"]: net["zone"] for net in nets})
        (soon, now), self.lists_failed = lists, bool(failed)
        zones = {**dict.fromkeys(now, "localnetwork"), **soon}
        known = sorted(path.split("/") for path in self.rights.entries if "/sdn/zones/" in path)
        known = [parts for parts in known if len(parts) > 4]
        for parts in sorted(known, key=lambda parts: not self.uses(self.rights, *parts[3:5])):
            # If it may look at one of a zone, but the server does not list it, there is none.
            known_gone = parts[3] not in ["localnetwork", *self.hiding(parts[4])]
            if parts[4] not in zones and (failed or not known_gone):
                zones[parts[4]] = parts[3]
                self.entered.add(parts[4])
        for node in self.nodes.names:
            try:
                nets = self.nodes.get(node, "/network", type="any_bridge")
            except (Refused, NoAnswer) as error:
                if node not in self.nodes.silent:
                    self.notes.append(f"the networks of node {node} are missing here: {error}")
                continue
            self.here[node] = {net["iface"] for net in nets}
            self.entered -= self.here[node]
            for net in nets:
                name = net["iface"]
                if net.get("type") != "vnet":
                    self.bridges.setdefault(name, set()).add(node)
                    if name not in soon and name not in now:  # whatever zone a permission names
                        zones[name] = "localnetwork"
                elif name not in now:
                    # It may use this network, but not list it, and so not look up its zone.
                    if 1 in failed:  # nothing says which one it is
                        unsure.add(name)
                        zones.setdefault(name, HIDDEN)
                        continue
                    # It is in one of these, but nobody can say in which one.
                    may_be, fits = [zone for zone in self.hiding(name) if zone], []
                    for rights in (self.rights, self.rights.now or self.rights):
                        fits = [z for z in may_be if self.uses(rights, z, name, True)] or fits
                    if not fits:  # it is in a zone where the account may not use it
                        now[name] = HIDDEN
                        if name not in soon:
                            zones[name] = HIDDEN
                    else:
                        now[name] = fits[0]
                        spots[name] = {zone: IN_ZONE.format(name, zone) for zone in fits}
                        if HIDDEN in fits[1:]:
                            spots[name][HIDDEN] = f"if the network {name} is in another zone"
                        if len(fits) == 1:
                            spots[name] = {fits[0]: None}
                        if name not in soon:
                            zones[name] = fits[0]
        unsure |= self.entered if 1 in failed else set()
        for name in {*soon, *now, *unsure, *([*self.bridges, *self.entered] if failed else ())}:
            hiding, moved = self.hiding(name), f"if the network {name} is about to be moved"
            gone = {
                "localnetwork": f"if the network {name} is about to be deleted, and not moved to a "
                "zone that it may not list",
                **{zone: f"{moved} to the zone {zone}" for zone in hiding},
            }
            if HIDDEN in hiding:
                gone[HIDDEN] = moved + (
                    ", and not deleted" if {*hiding} <= {HIDDEN, None} else " to another zone"
                )
            if not hiding and not failed:
                gone = {"localnetwork": None}
            elif name in self.bridges:  # there may be such a network in a zone of other nodes
                self.bridges[name] = set()
            here = {"localnetwork": BRIDGE.format(name, "is a bridge")}
            if name in self.entered:
                here = gone = {zones[name]: None}
            if name in now:
                here = spots.get(name, {now[name]: None})
            there = {soon[name]: None} if name in soon else gone
            if name in spots and name not in soon:
                there = {
                    **{zone: also(only, WAITS.format(name)) for zone, only in here.items()},
                    **{zone: only for zone, only in gone.items() if zone not in here},
                }
            if failed:  # it can be in any zone then
                *listed, last = self.hiding(name, False)
                listed = [zone for zone in [*listed, last] if zone]
                every = {zone: IN_ZONE.format(name, zone) for zone in listed}
                which = "another" if len(listed) > 1 else "a"
                every[HIDDEN] = f"if the network {name} is in {which} zone"
                every.update({None: None} if last is None else {})
                if 1 in failed:
                    first = {soon[name]: WAITS.format(name)} if name in soon else {}
                    here = {**first, **every, **({} if name in unsure else here), **first}
                if 0 in failed:
                    there = dict.fromkeys((*here, *every, "localnetwork"), WAITS.format(name))
            self.sites[name] = [there, here]
        if 1 not in failed:
            self.waiting = {*soon} - {*now}.union(*self.here.values())
        return zones

    def uses(self, rights, zone, name, looks=False):
        """Do these rights let it use this network, or a VLAN of it? With looks, or see it?"""
        path = f"/sdn/zones/{zone}/{name}"
        paths = [path, *self.vlans.get(path, ())]
        some = {"SDN.Use", "Permissions.Modify", *(["SDN.Audit"] if looks else [])}
        return any(some & rights.ask(one) for one in paths)

    def hiding(self, name, unlisted=True):
        """The zones where a network may be without being listed, or all if unlisted is False.

        The server leaves out those that the account may not look at. HIDDEN stands for every zone
        without a permission of its own. None is for zones that nothing names, and where it has no
        rights: only the list of all permissions tells if there is one, or a pool that takes all
        rights away.
        """
        asker, looks = self.rights.now or self.rights, {"SDN.Audit", "SDN.Allocate"}
        zones = self.named.get(None, set()) | self.named.get(name, set())
        found = [
            zone for zone in [*sorted(zones - {"localnetwork"}), HIDDEN]
            if not (unlisted and looks & asker.ask(f"/sdn/zones/{zone}/{name}"))
        ]
        return [*found, *([None] if self.other_zones else [])]

    def connected(self, config, kind, node):
        """The rights to use every network of the guest on a node, and a condition. None twice if
        one is missing.
        """
        version = self.release(node)
        if config is None:
            return None, None
        needs, unsure = [], []
        for name, tag, trunks in networks(config):
            if not name:  # older versions allow this only for root
                if version.has(CARD_WITHOUT_BRIDGE[kind]) is False:
                    return None, None
                unsure.append(version.since(CARD_WITHOUT_BRIDGE[kind]))
                continue
            asks, bridge = version.has(NETWORKS_NEED_MORE), BRIDGE.format(name, "is a bridge")
            places = self.sites.get(name, [{self.zones.get(name, "localnetwork"): None}])
            waits = name in self.waiting  # once it is applied, only the new zone counts
            for place in places[:1] if asks is False or waits else places:
                found = [
                    (zone, *self.in_zone(zone, name, tag, trunks, version))
                    for zone in place if zone
                ]
                found = [(zone, right, known) for zone, right, known in found if right]
                if not found and (place is places[0] or asks):
                    return None, None
                if not found:
                    unsure.append(version.before(NETWORKS_NEED_MORE))
                needs += [right for _, right, _ in found[:1]]
                # If it may use the network in every zone, what each of them asks for counts. The
                # same if it may in every one where the network can be if no change of it waits.
                counts, only = found, place[found[0][0]] if found else None
                if len(found) < len(place):
                    now = [entry for entry in found if entry[0] in places[-1]]
                    stays = WAITS.format(name)
                    if stays in (only or "") and len(now) == len(places[-1]):
                        counts, only = now, stays
                    else:
                        counts = found[:1]
                unsure += [one for *_, known in counts for one in known]
                if len(found) < len(place) or len(place) == 1:
                    unsure.append(only)
                if node in self.bridges.get(name, ()):
                    # Without that list, this could still be a network of a zone of other nodes.
                    unsure = [known for known in unsure if known != bridge]
            if waits:
                unsure.append(APPLIED.format(name))
        return list(dict.fromkeys(needs)), also(*dict.fromkeys(unsure))

    def in_zone(self, zone, name, tag, trunks, version):
        """The right to use a network with these VLANs, or None, and a list of conditions."""
        path, asks = f"/sdn/zones/{zone}/{name}", False
        if trunks and not tag:
            asks = version.has(NETWORKS_NEED_MORE)
        right, parts, known = None, [], []
        if trunks and asks is not False:
            right, parts, *known = self.on_trunk(path, f"1;{trunks}")
        if trunks and not right and not asks:
            right, parts, *known = self.on_trunk(path, ";".join(filter(None, (tag, trunks))))
            known += [version.before(NETWORKS_NEED_MORE)] if asks is None else []
        elif not trunks:
            parts = [f"{path}/{tag}" if tag else path]
            right = held(self.rights.ask(parts[0]), "SDN.Use", parts[0])
        if right and zone == HIDDEN:  # there is no zone with this name
            right = f"{right.partition(' on ')[0]} on the network {name}"
        return right, known + [self.rights.unsure(part, f"network {name}") for part in parts]

    def on_trunk(self, path, trunks):
        """The right to use all these VLANs of a network, or None, the paths that count for that,
        and a condition.

        The server asks for the right on every VLAN. All those that no permission and no pool
        names have the same rights.
        """
        if (path, trunks) in self.trunks:  # often, many guests have the same ones
            return self.trunks[path, trunks]
        rights, name, known = self.rights, path.rpartition("/")[2], None
        parts = [f"{path}/{vlan}" for vlan in vlans(trunks)]
        few, world, asker = parts, rights.world, rights.now or rights
        if len(parts) > SOME_VLANS and world and not any(
            world.is_denied(rights.who, pool) for pool in asker.world.hidden(asker.who)
        ):
            few = [part for part in parts if part in world.acl or part in world.pools]
        elif len(parts) > MANY_VLANS:
            few = [part for part in parts if part in rights.entries]
            known = f"if no permission takes the right to one of these VLANs of {name} away"
        each = [rights.ask(part) for part in few]
        each += [rights.below(path)] if len(few) < len(parts) else []
        right = held(set.intersection(*each), "SDN.Use", f"{path}/{trunks}")
        if not right and all({"SDN.Use", "Permissions.Modify"} & privs for privs in each):
            right = f"SDN.Use or Permissions.Modify on {path}/{trunks}"  # one of them on each
        self.trunks[path, trunks] = right, few, known
        return right, few, known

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
            names = used & others - self.here.get(node, set()) if node else set()
            if node in self.here:  # nor may other nodes that did not answer be the only ones
                names |= used - self.here[node] - self.entered - self.waiting
            return f"if node {node} has {' and '.join(sorted(names))}" if names else None
        what = "is a bridge" if len(names) == 1 else "are bridges"
        return BRIDGE.format(" and ".join(sorted(names)), what)

    def still(self, name):
        """The condition if only a permission names this network, or None."""
        if name not in self.entered:
            return None
        zone = self.zones[name]
        if zone == "localnetwork" and not self.lists_failed and self.hiding(name):
            return BRIDGE.format(name, "is a bridge")  # the node does not list one with this name
        if self.lists_failed or zone == "localnetwork":
            return STILL.format(f"network {name}")
        return f"if the network {name} is still in the zone {zone}"

    def lacks(self, guest, config):
        """The condition if older settings of a guest have networks, files or devices that it does
        not use now.
        """
        node = guest["node"]
        names = {name for name, *_ in networks(config) if name} - guest.get("networks", set())
        names = sorted(names - self.here.get(node, set()))
        files = [file for some in self.absent(guest, config, node) for file in some]
        off = self.broken(files, node)
        names += [file for file in files if file.partition(":")[0] not in off]
        more = {*self.mapped_in(config)} - guest.get("mapped", set())
        names += [f"the device {name}" for kind, name in sorted(more)
                  if guest["type"] == "qemu" and self.mapped(kind, name, node) is None]
        still = f"if node {node} still has {' and '.join(names)}" if names else None
        lost = self.without_disks(guest, config), self.without_devices(guest, config)
        return also(still, *(WORKS.format(name, node) for name in off), *lost) or None

    def other_network(self, kind, node):
        """What it takes to put a copy on another network than the original, and a condition."""
        version, rule = self.release(node), CARD_WITHOUT_BRIDGE[kind]
        none = version.has(rule)  # may the copy have no network at all?
        if none:
            return [], None
        paths = {path for path in self.rights.entries if re.match(r"/sdn/zones/[^/]+/.", path)}
        paths |= {f"/sdn/zones/{zone}/{name}" for name, zone in self.zones.items()}
        best = None
        for path in sorted(paths):
            name, *tag = path.split("/")[4:]
            waits = BRIDGE.format(name, "is a bridge") in self.sites.get(name, [{}])[-1].values()
            if waits and name not in self.bridges:
                continue  # no node has it before the change is applied
            net = {"net0": f"bridge={name}{''.join(f',tag={vlan}' for vlan in tag)}"}
            needs, denied = self.connected(net, kind, node)
            if needs:
                # This node may not have the networks of the others.
                known = also(self.still(name), self.unlisted(net, node), denied)
                if not known:
                    return needs, None
                best = best or (needs, known)
        if none is None:
            return [], version.since(rule)
        return best or (None, None)

    def reach(self, config, rights, restored, kind, node, new=False, asked=None):
        """How a copy with these rights gets its network on a node, or None.

        The rights on networks, the privileges on the copy, and a condition. For new and asked,
        see open_copy.
        """
        if config is None:
            return [], [], None  # UNREAD says that something may be missing
        needs, denied = self.connected(config, kind, asked or node)
        used = sorted({name for name, *_ in networks(config)} & self.entered)
        gone = [self.still(name) for name in used]
        unsure = also(*gone, self.unlisted(config, node if new else None), denied)
        if needs is None or (unsure and restored):  # better another network, or none
            other, known = self.other_network(kind, node)
            if other is not None and "VM.Config.Network" in rights:
                if needs is None or not known:
                    return other, ["VM.Config.Network"], known
        return None if needs is None else (needs, [], unsure)

    def mapped(self, kind, name, node):
        """Does a node have this mapped device? None if the server does not say."""
        if (kind, node) not in self.maps:
            try:
                entries = self.api.get(f"/cluster/mapping/{kind}", **{"check-node": node})
                self.maps[kind, node] = {entry["id"]: entry for entry in entries}
            except (Refused, NoAnswer):
                self.maps[kind, node] = None
        entry = (self.maps[kind, node] or {}).get(name)
        if entry is None:  # the server lists every one that the account may see
            mine = (self.rights.now or self.rights).ask(f"/mapping/{kind}/{name}")
            sees = {"Mapping.Audit", "Mapping.Use", "Mapping.Modify"} & mine
            return False if sees and self.maps[kind, node] is not None else None
        checks = [*(entry.get("checks") or []), *(entry.get("errors") or [])]
        if any(check.get("severity") == "error" for check in checks):
            return False
        there = [f"node={node}" in str(part).split(",") for part in entry.get("map") or []]
        return any(there) and (kind == "pci" or sum(there) == 1)  # no start with two of the others

    def devices(self, config, node, runs=False):
        """What it takes to copy the devices of the node that a guest uses, or None.

        The rights on them, the settings that replace the others in a restore, and a condition.
        The copy starts on this node. If the guest itself runs, it may use the device alone.
        """
        needs, settings, unsure = [], [], []
        for name, value in sorted(config.items()):
            kind = re.fullmatch(r"(usb|hostpci|virtiofs|rng)\d+", name)
            if not kind:
                continue
            parts = parts_of(value, {"rng": "source", "virtiofs": "dirid"}.get(kind[1], "host"))
            path = other = device = None
            if kind[1] == "usb":
                other = "spice"
                if parts.get("host", "").lower() == other:
                    continue
            if kind[1] == "rng":
                other = "/dev/urandom"
                if parts.get("source") != "/dev/hwrng":
                    continue
                path = "/mapping/hwrng"
            elif kind[1] == "virtiofs":
                device = "dir", parts.get("dirid")
            elif "mapping" in parts:
                device = "usb" if kind[1] == "usb" else "pci", parts["mapping"]
            if device:
                path = f"/mapping/{device[0]}/{device[1]}"
            right = path and held(self.rights.ask(path), "Mapping.Use", path)
            there = self.mapped(*device, node) if right and device else True
            if right and there is not False:
                needs.append(right)
                if there is None:
                    unsure.append(f"if node {node} has the device {device[1]}")
                if kind[1] == "hostpci" and runs:
                    unsure.append(f"if the device {device[1]} is free")
            elif other:
                settings.append(f"{name}={other}")
            else:
                return None
        return needs, settings, also(*unsure)

    def taken(self, config, node, stops, has=()):
        """The condition if another guest that may run now uses a device that this one needs.

        Only one at a time can have a PCI device, unless the node divides it. stops is the name of
        the guest that does not run then, and has are the devices that it does have now.
        """
        devices, used, busy, unread = pci_devices(config), [], [], False
        for other, settings in self.looked if set(devices) - set(has) else ():
            if other["visible"] and other["node"] == node and may_run(other):
                if f"guest {other['vmid']}" != stops:
                    used += pci_devices(settings)
                    unread |= settings is None and other["type"] == "qemu"  # it may have any
        used = [one[:2] for one in used if self.alone(*one, node) is not False]
        held = [self.choices(*one, node) for one in used]
        for name, mapped, part in devices if used or unread or len(devices) > 1 else ():
            # A mapped device and another one can be the same.
            choices, alone = self.choices(name, mapped, node), self.alone(name, mapped, part, node)
            if alone is False:
                continue
            taken = all_taken(choices, held) if choices else (name, mapped) in used
            if (taken or unread) and (name, mapped, part) not in has:
                shared = "" if alone else " or its driver shares it"
                busy.append(f"if the device {name} is free{shared}")
            held.append(choices)  # the next one cannot be in the same place
        return also(*busy) or None

    def to_start(self, guest, config, name, has=()):
        """The condition for a start of this guest with all that waits for it. name is what the text
        calls it, and for has see taken.
        """
        if config is None:
            return UNREAD
        later, only = config, None
        if not resumes(config):
            later = self.later(guest, config)
            only = NOTHING_WAITS.format(name) if self.unread(guest) else None
        return also(only, self.taken(later, guest["node"], f"guest {guest['vmid']}", has))

    def alone(self, name, mapped, part, node):
        """Can only one guest have this device, although its settings ask for a part of it?

        With the newer driver of NVIDIA, each part is a device of its own. None if nobody knows.
        """
        if not part:
            return True
        if node not in self.divided:
            self.divided[node] = None
            with contextlib.suppress(Refused, NoAnswer):
                cards = self.nodes.get(node, "/hardware/pci")
                self.divided[node] = [card["id"] for card in cards if is_on(card.get("nvidia"))]
        places, found = [one for some in self.choices(name, mapped, node) for one in some], set()
        for one in places if self.divided[node] is not None else ():
            found.add(any(same_device(one, card) for card in self.divided[node]))
        return found.pop() if len(found) == 1 else None

    def choices(self, name, mapped, node):
        """Where this PCI device can be on a node: lists of addresses, if that is known.

        The node takes one of these lists. Each of them can have several parts of one device.
        """
        if not mapped:
            return [[name]]
        self.mapped("pci", name, node)  # this reads it
        entry = (self.maps["pci", node] or {}).get(name) or {}
        found = [parts_of(value) for value in entry.get("map") or []]
        found = [parts.get("path", "") for parts in found if parts.get("node") == node]
        return [[path for path in paths.split(";") if path] for paths in found]

    def sources(self, guest, config, mine):
        """Where it can get a copy from."""
        node, template, status = guest.get("node"), guest.get("template"), guest.get("status")
        locked = also(lock_of(guest), self.off(guest), self.without_disks(guest, config)) or None
        direct = []  # the storages where it can put a backup without a job
        starts, backs_up = None, status != "deleted" and (
            "VM.Backup" in mine or "Sys.Modify" in self.rights.ask("/")
        )
        off = template or status in ("stopped", "unknown")
        if guest["type"] == "qemu" and config and off and backs_up:
            # To back up a virtual machine that is off, the node starts it for a while.
            its, busy = self.next_start(guest, config), None
            if template:  # it starts with nothing but its disks then
                others = r"(net|usb|hostpci|virtiofs)\d+"
                its = {name: its[name] for name in its if not re.fullmatch(others, name)}
            else:
                busy = self.to_start(guest, config, "it")
            starts = also(busy, self.without_disks(guest, its), self.without_files(guest, its))
        saves = self.without_disks(guest, self.saves(guest, config))
        reads = also(lock_of(guest), self.off(guest), saves) or None
        if status != "deleted" and "VM.Backup" in mine:
            for storage, right in storages_for(self.storages, node, "backup"):
                direct.append(storage)
                nodes = storage["nodes"] if storage["shared"] else {node}
                only = also(reads, starts, on_server(storage, SERVER_KEEPS)) or None
                yield Source("back it up, restore it", ["VM.Backup", right], only, nodes, True)
        if status != "deleted" and "Sys.Modify" in self.rights.ask("/"):
            # The jobs run as root, and nobody asks for a right on the guest.
            for name, storage in sorted(self.storages.items()):
                if storage in direct:
                    continue
                whole = held(storage["rights"], "Datastore.Allocate", f"/storage/{name}")
                nodes = storage["nodes"] if storage["shared"] else storage["nodes"] & {node}
                if whole and "backup" in storage["content"] and node in storage["nodes"]:
                    how = "back it up with a scheduled job, restore it"
                    only = also(reads, starts, on_server(storage, SERVER_KEEPS)) or None
                    yield Source(how, ["Sys.Modify on /", whole], only, nodes, True)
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
        if "VM.Clone" not in mine:
            return
        clone, only = self.clone_needs(guest, config)
        only, nodes = also(only, locked), self.clone_nodes(guest, config)
        if clone:
            blocks, copies = guest["type"] == "lxc" or "tpmstate0" in config, False
            if "VM.Snapshot" in mine:
                its = guest["type"], guest["node"], config
                copies = self.takes_snapshots(*its) is not False and self.copies_snapshots(*its)
            if not may_run(guest) or template or not blocks:
                yield Source("clone it", clone, only, nodes, False)
            elif "VM.PowerMgmt" in mine:
                yield Source("stop it, clone it", [*clone, "VM.PowerMgmt"], only, nodes, False)
            elif copies is not False:
                needs, only = [*clone, "VM.Snapshot"], also(copies, only)
                yield Source("clone a snapshot of it", needs, only, nodes, False)
            else:
                only = also(only, "once somebody stops it")
                yield Source("clone it", clone, only, nodes, False)
        if not template:
            nodes = set(self.nodes.names)
            locked = also(lock_of(guest), self.off(guest)) or None  # it has disks of its own
            yield Source("clone its snapshot", [], locked, nodes, False, snapshots=True)

    @staticmethod
    def saves(guest, config):
        """The settings with the disks that the node needs to back the guest up."""
        if config and guest.get("status") == ("running" if guest["type"] == "qemu" else "stopped"):
            return {name: config[name] for name in config.keys() - {*left_out(config)}}
        return config  # a virtual machine starts for it, and a container can start again after it

    def clone_nodes(self, guest, config):
        """The nodes where the server can put a clone of a guest with these settings.

        It can only go to another node if the disks of the clone are in a shared storage, and
        those of a virtual machine too. See also target_for.
        """
        home, kind = guest["node"], guest["type"]
        if config is None:
            return {home}
        drives = f"{DRIVE}|efidisk0|tpmstate0" if kind == "qemu" else "(?!)"
        volumes = {volume_in(value) for name, value in config.items() if re.fullmatch(drives, name)}
        stores = {volume.partition(":")[0] for volume in volumes - {None}}
        if not all(self.storages.get(name, {}).get("shared") for name in stores):
            return {home}
        others = {node for node in self.nodes.names if self.sends(home, node, kind) is not False}
        return {home} | others

    def sends(self, home, node, kind):
        """The condition for the server to send a guest of the first node to the other one.

        None if there is none, and False if it refuses that. Newer packages on the first one ask
        for a new version on the other one, whatever packages that has.
        """
        old, new = self.release(home), self.release(node)
        rule, asks = KNOWS_GUESTS[kind], []
        has = old.has(rule)
        if node == home or has is False or new >= KEEPS_IDENTITY:
            return None
        if has is None:
            asks.append(f"node {home} has {rule.package} older than {rule.version}")
        if node not in self.nodes.releases and new >= (9,):  # nobody knows how new it is
            text = ".".join(map(str, KEEPS_IDENTITY))
            asks.append(f"node {node} runs Proxmox VE {text} or later")
        return f"if {' or '.join(asks)}" if asks else False

    def target_for(self, source, node, home, kind):
        """The right to put the disks of a copy in a storage of this node, or None."""
        for storage, right in storages_for(self.storages, node, *DISKS_OF[kind]):
            if source.restored or node == home or (storage["shared"] and home in storage["nodes"]):
                return right
        return None

    def clone_needs(self, guest, config):
        """What it takes to clone a guest with these settings, and a condition. None twice if it
        cannot do that.
        """
        version, only = self.release(guest.get("node")), None
        if self.connected(config, guest["type"], guest.get("node"))[0] is None:
            return None, None
        if any(
            re.match(r"(mp|rootfs|scsi|sata|ide|virtio)\d*$", name)
            and file_of(value).startswith("/")
            for name, value in config.items()
        ):
            return None, None
        clone = ["VM.Clone"]
        model = parts_of(config.get("cpu", ""), "cputype").get("cputype", "")
        if model.startswith("custom-") and version.has(CPU_HAS_A_RIGHT) is not False:
            path = "/mapping/cpu/" + model.partition("-")[2]
            right = held(self.rights.ask(path), "Mapping.Use", path)
            if right or version.has(CPU_HAS_A_RIGHT):
                clone.append(right)
            else:
                only = version.before(CPU_HAS_A_RIGHT)
        state = config.get("vmstatestorage")
        if state:
            path = f"/storage/{state}"
            space = set() if self.rights.unsure(path) else self.rights.ask(path)
            clone.append(held(space, "Datastore.AllocateSpace", path))
        if any(
            re.fullmatch(DRIVE, name) and file_of(value) == "cdrom"
            for name, value in config.items()
        ):
            clone.append(held(self.rights.ask("/"), "Sys.Console", "/"))  # the real drive
        # It copies no CD, but asks for the settings of its storage. A disabled one still has them.
        drives = [volume_in(value) for name, value in config.items()
                  if re.fullmatch(DRIVE, name) and (is_cd(value) or is_cloud_init(value))]
        names = sorted({volume.partition(":")[0] for volume in filter(None, drives)})
        gone = [WORKS.format(name, guest["node"]) for name in names if self.removed(name)]
        only = also(only, *gone) or None
        return (None, None) if None in clone else (clone, only)

    def saved_in_snapshots(self, guest):
        """The name and the settings of every snapshot of the guest, the newest first.

        The settings are None if it could not read them. The third value is False for a snapshot
        that is not complete, which nobody can use, but which can be in the way.
        """
        path = f"/{guest['type']}/{guest['vmid']}/snapshot"
        try:
            listed = self.nodes.get(guest["node"], path)
        except (Refused, NoAnswer) as error:
            doubt(guest, f"its snapshots could not be read ({error})")
            return
        listed = newest_first([entry for entry in listed if entry["name"] != "current"])
        read = 0
        for entry in listed[: OLDER + 1]:
            name = entry["name"]
            key = guest["node"], guest["vmid"], name
            if key not in self.read:
                if read and self.older >= OLDER_IN_ALL:
                    break  # the newest one always counts
                self.read[key], self.older = None, self.older + (read > 0)
            read += 1
            try:
                saved = self.nodes.get(guest["node"], f"{path}/{quote(name)}/config")
            except (Refused, NoAnswer) as error:
                doubt(guest, f"its snapshot {name} could not be read ({error})")
                saved = None
            yield name, saved, not (entry if saved is None else saved).get("snapstate")
        more = len(listed) - read
        if more:
            one = "an older snapshot of it was"
            doubt(guest, f"{one if more == 1 else f'{more} older snapshots of it were'} not read")

    def snapshots_of(self, guest, source, config):
        """Every snapshot of the guest as a source of a copy, with its settings, the newest first.

        A copy of a snapshot gets the settings that the guest had then, not those of now.
        """
        for name, saved, whole in self.saved_in_snapshots(guest):
            if not whole:
                continue
            only = also(source.only, SAME_AS_NOW if saved is None else None)
            saved = config if saved is None else saved
            needs, known = self.clone_needs(guest, saved)
            copies = self.copies_snapshots(guest["type"], guest["node"], saved) if needs else False
            if copies is not False:
                only = also(only, copies, known, self.without_disks(guest, saved))
                how, only = f"{source.how} {name}", only or None
                nodes = self.clone_nodes(guest, saved)
                yield source._replace(how=how, needs=needs, only=only, nodes=nodes), saved

    def takes_snapshots(self, kind, node, config):
        """The condition to take a snapshot of a guest there, or False if its storage has none."""
        only = None
        for value in of_disks(kind, config):
            volume = volume_in(value)
            its_type = self.storages.get((volume or "").partition(":")[0], {}).get("type")
            if volume is None or its_type in NO_SNAPSHOTS or is_base(volume):
                return False
            if its_type in SNAPSHOTS_OF_FILES and not volume.endswith(".qcow2"):
                return False
            if its_type == "btrfs" and volume.endswith(".vmdk"):
                return False
            if its_type == "lvm" and self.release(node) < (9,):
                return False
            if its_type not in {*SNAPSHOTS_OF_FILES, *SNAPSHOTS}:
                only = TAKES_SNAPSHOTS
        return only

    def copies_snapshots(self, kind, node, config):
        """The condition to clone a snapshot with these settings, or False if that cannot work."""
        # The server also looks at the drive for cloud-init, which no snapshot has.
        drives = [config[name] for name in config if re.fullmatch(DRIVE, name)]
        drives = [value for value in drives if is_cloud_init(value)]
        only = None
        for value in [*of_disks(kind, config), *(drives if kind == "qemu" else ())]:
            volume = volume_in(value)
            its_type = self.storages.get((volume or "").partition(":")[0], {}).get("type")
            if volume is None or its_type in NO_SNAPSHOTS:
                return False
            if kind == "lxc":  # the node mounts the snapshot, which also works on ZFS
                files = its_type == "btrfs" and volume.endswith(".subvol")
                if files or its_type in {*SNAPSHOTS_OF_FILES, "zfs"}:
                    return False
            elif its_type in {"zfspool", "zfs"}:
                return False
            elif its_type in SNAPSHOTS_OF_FILES and not volume.endswith(".qcow2"):
                return False
            elif its_type == "btrfs" and volume.endswith(".vmdk"):
                return False
            elif its_type == "lvm" and self.release(node) < (9,):
                return False
            if its_type not in {*SNAPSHOTS_OF_FILES, *SNAPSHOTS}:
                only = COPIES_SNAPSHOTS + ("" if kind == "lxc" else ", which ZFS cannot")
        return only

    def goes_back_further(self, guest, volumes, newer):
        """Can it go back to a snapshot of these volumes? None if nobody knows.

        newer has the volumes in each snapshot that was made later, None if it could not read it.
        A snapshot of other volumes, such as before it got a new disk, is never in the way.
        """

        def types(names):
            stores = [self.storages.get(name.partition(":")[0], {}) for name in names]
            return {store.get("type") for store in stores}

        again = volumes & set().union(*filter(None, newer))
        if types(again) & ONLY_THE_NEWEST:
            return False
        any_one = SNAPSHOTS - ONLY_THE_NEWEST
        if self.release(guest["node"]) < (9,):  # newer versions can keep one file for each
            any_one |= FOLDERS
        return True if types(volumes if None in newer else again) <= any_one else None

    def rollback_ways(self, guest, config, mine, direct, every=False, used=()):
        """Go back to a snapshot, which brings back the settings of that time.

        The server can start the guest after it. Older versions do not ask for the right to do so,
        and newer ones only if it does not run before. So a new snapshot can also restart a guest.
        With every, this returns not only the best way, see restored_machines. If some are equally
        good, it takes one with a condition that is not in used, which has those of other ways.
        """
        # Known gap: only partly confirmed on real servers yet.
        rights = [name for name in ("VM.Snapshot.Rollback", "VM.Snapshot") if name in mine]
        gone = guest.get("template") or guest.get("status") == "deleted"
        if not rights or gone or not guest["visible"]:
            return []
        kind, version = guest["type"], self.release(guest["node"])
        runs, power = guest.get("status") == "running", "VM.PowerMgmt" in mine
        asks, again = STARTS_WITH_A_RIGHT[kind], STARTS_AGAIN[kind]
        free = version.has(asks) is False or runs and version.has(again)
        start, known, also_before = [], None, None
        if power and not free:
            start = ["VM.PowerMgmt"]
        elif not free and runs and version.has(again) is None:
            known = version.since(again)
            also_before = version.before(asks) if version.has(asks) is None else None
        elif not free and version.has(asks) is None:
            known = version.before(asks)
        elif not free:
            known = "once somebody starts it"
        ways, locked = [], lock_of(guest)

        def fitting(first, starts, *others):
            """All these conditions, or None if no version of a package can have them.

            starts are those for the start, of which one is enough.
            """
            rest = also(first, *others)
            tries = [also(first, one, *others) for one in starts]
            if len(starts) > 1 and f"with {asks.package} " not in rest:
                if all(one.startswith("with ") for one in starts):
                    either = f"with {asks.package} before {asks.version} or from {again.version} on"
                    tries.insert(0, also(first, either, *others))
            return next((only for only in tries if not never(only)), None)

        def busy(settings):
            """The condition if it may not start with these, as another guest has a device."""
            has = pci_devices(config) if runs else ()
            return self.taken(settings, guest["node"], f"guest {guest['vmid']}", has)

        # Without what waits for its next start, which can be in the way.
        drops = power and guest.get("status") in ("stopped", "running") and not resumes(config)
        drops = drops and self.later(guest, config or {}) != config
        able = config is not None and "VM.Snapshot" in mine and (drops or not power) and (
            self.takes_snapshots(kind, guest["node"], config)
        )
        if able is not False and not (known or "").startswith("once"):
            by_snapshot = (["VM.Snapshot"], "restart it with a snapshot", None)
            its = mine - {"VM.PowerMgmt"} if runs else mine
            for step in self.direct_ways(guest, its, config, by_snapshot):
                when = [known, also_before] if also_before else [known]
                changes = {need for need in step["needs"] if need.startswith("VM.Config.")}
                if runs and changes and not (kind == "qemu" and changes in CHANGE_AT_ONCE):
                    # The guest has to stop first, or the change is not in the snapshot.
                    if version.has(asks):
                        continue
                    when = [version.before(asks)]
                how, needs = step["how"], [*dict.fromkeys([*step["needs"], *start])]
                if "VM.Snapshot" not in needs:
                    if runs:
                        continue
                    needs = [*step["needs"], "VM.Snapshot", *start]
                    how = f"start it with a snapshot and {how}"
                reads = {"reads": True} if step.get("reads") else {}
                only = fitting(able, when, locked, step.get("only"), busy(config))
                if only is not None:
                    ways.append(way(how, *needs, only=only, **reads))
        newer, works = [], []
        for name, saved, whole in self.saved_in_snapshots(guest):
            volumes, before = None, also(*works)  # to delete one, the node needs its storages
            if saved is not None:
                volumes = {str(volume_in(value)) for value in of_disks(kind, saved)}
                its = [*map(volume_in, of_disks(kind, saved)), saved.get("vmstate")]
                off = self.broken(its, guest["node"])
                works += [WORKS.format(storage, guest["node"]) for storage in off]
            newer.append(volumes)
            if volumes is None or not whole:
                continue
            needs, only, first = [rights[0]], None, f"go back to its snapshot {name}"
            further = self.goes_back_further(guest, volumes, newer[:-1])
            if not further and "VM.Snapshot" in mine:
                needs = ["VM.Snapshot"]
                first = f"delete its snapshots after {name}, go back to this one"
                only = before or None
            elif not further:
                if further is False:
                    continue
                only = NOTHING_IN_THE_WAY
            only, starts = also(only, self.lacks(guest, saved), busy(saved)) or None, [None]
            memory = saved.get("vmstate")  # then it goes on from there, without a start
            if memory:
                if not runs and version.has(again) is not False:
                    if power:
                        needs.append("VM.PowerMgmt")
                    elif version.has(again):
                        continue
                    else:
                        only = also(only, version.before(again))
                first = f"{first}, {LOSES},"
            else:
                needs, starts = [*needs, *start], [known, also_before] if also_before else [known]
                first = f"{first} and start it, {LOSES},"
            for step in direct(saved, None, False):
                how, more = step["how"], step.get("only", "")
                if LATER in more:
                    continue
                if not memory and how.startswith("press Ctrl+Alt+Del"):
                    how, more = how.partition(" and ")[2], has_open_menu(saved)
                wants = dict.fromkeys([*needs, *step["needs"]])
                reads = {"reads": True} if step.get("reads") else {}
                only_if = fitting(only, starts, locked, more)
                if only_if is None:
                    continue
                ways.append(way(f"{first} and {how}", *wants, only=only_if, then=saved, **reads))
            if is_sure(ways) and not every:
                break
        others = sorted(ways, key=lambda step: conditions_of(step) in used)
        return ways if every else best(others)

    def off(self, guest):
        """The condition for a guest whose node is off, or None."""
        node = guest.get("node")
        return f"once somebody starts node {node} again" if node in self.nodes.off else None

    def wait_for_node(self, guest, ways):
        """Add this condition to the ways, but not to a copy that another node can restore."""
        off = self.off(guest)
        for step in ways if off else ():
            restored = step.get("copy") and step["how"].startswith(RESTORE)
            if off not in step.get("only", "") and not restored:
                step["only"] = also(step.get("only"), off)

    def broken(self, volumes, node):
        """The storages of these volumes that are gone, disabled or do not work on a node."""
        names = sorted({volume.partition(":")[0] for volume in volumes if volume})
        off = {name: self.storages.get(name, {}).get("off", ()) for name in names}
        return [name for name in names if node in off[name] or self.removed(name)]

    def removed(self, name):
        """Did somebody remove this storage? The server lists every one that it may see."""
        if name in self.storages:
            return False
        mine = (self.rights.now or self.rights).on("/storage", name)
        if not mine & {"Datastore.Audit", "Datastore.AllocateSpace"}:
            return False
        for node in self.nodes.names:
            with contextlib.suppress(Refused, NoAnswer):
                self.nodes.get(node, "/storage")
                return True
        return False

    def without_disks(self, guest, config, unused=False, moves=False):
        """The condition if a storage with a disk of the guest does not work on its node, or if it
        is not for containers any more. With unused, somebody only deletes the disks.
        """
        if not guest["visible"] or config is None:
            return None  # these are the settings of a backup, or nobody knows them
        disks = [*of_disks(guest["type"], config)]
        disks += [value for name, value in config.items() if unused and name.startswith("unused")]
        disks, wrong = [*filter(None, map(volume_in, disks))], []
        off = self.broken(disks, guest["node"])
        if guest["type"] == "lxc" and not unused:
            # To start it, the node does not check this for a folder, but to move it, it does.
            files = [name for name in disks if moves or not FOLDER.search(name)]
            wrong = {name.partition(":")[0] for name in files if not self.is_for("lxc", name)}
            wrong = sorted(wrong - {*off})
        works = [WORKS.format(name, guest["node"]) for name in off]
        return also(*works, *map(FOR_CONTAINERS.format, wrong)) or None

    def frees(self, guest, config):
        """The condition for a restore over this guest, which deletes the disks that it has now."""
        if guest["type"] != "lxc" or self.release(guest["node"]).has(SKIPS_OLD_DISKS):
            return None
        return self.without_disks(guest, config, True)

    def without_files(self, guest, config):
        """The condition if a guest cannot start with these settings, as its node does not have all
        files, devices or networks, or as a storage is not for its disks.
        """
        seen = guest["visible"] and config is not None and guest.get("status") != "deleted"
        if not seen:
            return None
        files = self.lacks_files(guest, config, guest["node"])
        others = self.without_devices(guest, config), self.without_networks(guest, config)
        return also(files, *others) or None

    def without_networks(self, guest, config):
        """The condition for a start with a network that its node does not list, although the
        account would see it. A guest that runs has its networks.
        """
        node, asker = guest["node"], self.rights.now or self.rights
        if node not in self.here:
            return None
        others = set().union(*self.here.values())
        names = {name for name, *_ in networks(config) if name} - self.here[node]
        names -= guest.get("networks", set()) if guest.get("status") == "running" else set()
        gone, waits = [], []
        for name in sorted(names):
            sees = {"SDN.Audit", "SDN.Use"} & asker.ask(f"/sdn/zones/localnetwork/{name}")
            if name in self.waiting:
                waits.append(APPLIED.format(name))
            elif sees and (name in others or not any(self.hiding(name))):
                gone.append(name)
        return also(*waits, f"if node {node} has {' and '.join(gone)}" if gone else None) or None

    @staticmethod
    def mapped_in(config):
        """The kinds and names of the mapped devices and folders in some settings."""
        for name, value in sorted((config or {}).items()):
            kind = re.fullmatch(r"(usb|hostpci|virtiofs)\d+", name)
            if not kind:
                continue
            if kind[1] == "virtiofs":
                device = "dir", parts_of(value, "dirid").get("dirid")
            else:
                device = kind[1].replace("host", ""), parts_of(value, "host").get("mapping")
            if device[1]:
                yield device

    def without_devices(self, guest, config):
        """The condition for a start of a virtual machine whose node does not have the devices in
        its settings any more, or that has a disk where none can be now. This also counts for the
        drive for cloud-init and for its saved memory.
        """
        if guest["type"] != "qemu":
            return None
        drives = [value for name, value in config.items() if re.fullmatch(DRIVE, name)]
        more = [volume_in(value) for value in drives if is_cloud_init(value)]
        more = [name for name in (*more, config.get("vmstate")) if name]
        off = self.broken(more, guest["node"])
        lost = [WORKS.format(name, guest["node"]) for name in off]
        disks = [*filter(None, map(volume_in, of_disks("qemu", config))), *more]
        wrong = {name.partition(":")[0] for name in disks if not self.is_for("qemu", name)}
        for kind, name in self.mapped_in(config):
            if self.mapped(kind, name, guest["node"]) is False:
                lost.append(f"once node {guest['node']} has the device {name} again")
        return also(*map(FOR_DISKS.format, sorted(wrong)), *lost) or None

    def without_cd(self, guest, config, mine):
        """The right to take out a CD that keeps the guest from a start, and the condition after
        that. None if there is no such CD, or no right.
        """
        if not self.without_files(guest, config) or guest.get("lock") == "suspended":
            return None, None  # this lock keeps it from a change, but not from a start
        *cds, others = self.absent(guest, config, guest["node"])
        right = held(mine, "VM.Config.CDROM") if any(cds) else None
        others = self.has_files(others, guest["node"]), self.without_devices(guest, config)
        return right, also(*others, self.without_networks(guest, config)) or None

    def next_start(self, guest, config):
        """The settings that this guest starts with, which has these now."""
        if not guest["visible"] or guest.get("status") == "deleted" or not config:
            return config
        return config if resumes(config) else self.later(guest, config)

    def wait_for_disks(self, guest, config, mine, ways):
        """Add these conditions to the ways that read the disks or start the guest."""
        # A reset touches no storage, but the machine then starts from this disk.
        disk, runs = system_disk(config or {}), guest.get("status") == "running"
        first = self.without_disks(guest, {disk: config[disk]} if disk else config)
        boots = f"restart it and {BOOT_SHELL}", f"reset it and {BOOT_SHELL}", ATTACHED_CD
        reads = {"VM.PowerMgmt", "VM.Migrate", "VM.Backup", "VM.Snapshot", "VM.Snapshot.Rollback"}
        for step in ways:
            how, only, needs = step["how"], step.get("only", ""), step["needs"]
            goes_on = runs and reads.isdisjoint(needs) and LATER not in only
            goes_on = goes_on and not step.get("copy")
            # Backups and snapshots have their own settings, see sources and rollback_ways.
            others = RESTORE, "restore it", "go back to", "clone its snapshot"
            own = any(words in how for words in others)
            if goes_on or own or how.endswith(GIVES_ITSELF):
                continue
            its, moves = [step.get("boot", config)], "migrate it" in how or "moving it" in how
            starts = not (step.get("copy") or how.startswith("reset it"))
            if "boot" not in step and starts and "with a snapshot" not in how:
                its = [self.next_start(guest, config)]
                if moves or "withdraw its" in how or "with a backup" in how:
                    its.append(config)
            if NO_CUSTOM in how:
                its = [{**each, "cicustom": ""} for each in its if each]
            blocks = also(*(self.without_disks(guest, each, moves=moves) for each in its)) or None
            if how.startswith("reset it"):
                blocks = first
            if not starts:
                if blocks:
                    step["only"] = also(only, blocks)
                continue
            files = also(*(self.without_files(guest, each) for each in its)) or None
            current = "boot" not in step or step["boot"] == config
            if runs and current and how.endswith(boots) and (files or blocks and blocks != first):
                if not any("VM.Config." in need for need in needs):  # no change waits for a start
                    step["how"] = f"reset it and {how}" if how == ATTACHED_CD else how.replace(
                        "restart it", "reset it")
                    blocks, files = first, None
            if files and TAKE_OUT not in how:
                takes_out = [self.without_cd(guest, each, mine) for each in its]
                right = next((right for right, _ in takes_out if right), None)
                uses_cd = ATTACHED_CD in how
                if uses_cd or not right:
                    blocks = also(blocks, files)
                elif files not in only:
                    if not OWN_SYSTEM.search(how):  # this way puts another one in its place
                        step["how"] = f"{TAKE_OUT}, {how}"
                        step["needs"] = list(dict.fromkeys([*needs, right]))
                    blocks = also(blocks, *(then for _, then in takes_out))
            if blocks:
                step["only"] = also(only, blocks)

    def has_files(self, files, node):
        """The condition if a node may not have these files, or None if there are none."""
        off = self.broken(files, node)
        files = [file for file in files if file.partition(":")[0] not in off]
        has = f"if node {node} has {' and '.join(files)}" if files else None
        return also(has, *(WORKS.format(name, node) for name in off)) or None

    def lacks_files(self, guest, config, node):
        """The condition if a start with these settings needs files that this node may not have."""
        return self.has_files([f for some in self.absent(guest, config, node) for f in some], node)

    def absent(self, guest, config, node):
        """The files that a start with these settings needs, but that this node may not have.

        First the CD images that are not there, then those that may not be, and then the others.
        """
        used, (images, others) = guest.get("files", ()), files_of(config or {})

        def there(volume):
            """Does the node have it? None if nobody knows, or if the storage does not work."""
            storage = self.storages.get(volume.partition(":")[0], {"nodes": (), "off": ()})
            shared, works = storage.get("shared"), node in storage["nodes"]
            listed = storage.get("images", {}).get(None if shared else node)
            if ":iso/" in volume and "iso" not in storage.get("content", {"iso"}):
                return False
            if works and listed is not None and ":iso/" in volume:
                return volume in listed
            here = node == guest.get("node") and not self.broken([volume], node)
            return True if volume in used and (here or shared and works) else None

        found = {volume: there(volume) for volume in images}
        return (
            [volume for volume in found if found[volume] is False],
            [volume for volume in found if found[volume] is None],
            [volume for volume in others if not there(volume)],
        )

    def media(self, node):
        """What cd_for and image_for return for a node."""
        if node not in self.found_media:
            found = cd_for(self.storages, node), image_for(self.storages, node)
            self.found_media[node] = found
        return self.found_media[node]

    def new_guests(self, node=None):
        """Every place for a new guest."""
        return self.places + self.numbers

    def copy_ways(self, guest, config, sources, places, replace=False, every=False):
        """Copy the guest to one of these places, where the account then opens the copy.

        With replace, this is not a new guest but one that is there already, maybe the guest
        "itself". With every, this returns not only the best way, see older_copies.
        """
        copies = []
        if guest.get("template") or any(left_out(config or {})):
            # To clone a template is easier, and a clone has all disks.
            sources = sorted(sources, key=lambda source: source.restored)
        for source in sources:
            if source.snapshots and not every:
                if min(map(rank, copies), default=(4, 0)) <= (0, 1):
                    continue  # one condition less is not worth reading all of them
            home, kind = guest.get("node"), guest["type"]
            targets = {node: self.target_for(source, node, home, kind) for node in source.nodes}
            if not any(
                target and all(held(place.during, need) for need in place.needs)
                for node, target in targets.items()
                for place in places(node)
            ):
                continue  # so it does not have to read the backup
            storage = self.storages.get(source.storage, {})
            if storage and storage.get("type") != "pbs" and not any(  # see opened in the report
                self.opens(kind, node, place)
                for node, target in targets.items() if target
                for place in places(node)
            ):
                continue
            found = []
            for candidate in self.candidates(guest, source, config):
                found += self.copies_once(guest, candidate, targets, places, replace, every)
                if not every and min(map(rank, found), default=(4, 0)) <= (0, int(kind == "qemu")):
                    # Nothing can be better, so it reads no older backups. Into the copy of a
                    # virtual machine, every way has a condition.
                    return best(found)
            copies += found
        return copies if every else best(copies)

    def opens(self, kind, node, place):
        """Can it get into a restored copy in this place at all, whatever its settings are?"""
        rights = frozenset(place.rights), frozenset(place.during), *place.needs
        key = kind, node, rights, place.name.startswith("it in "), self.versions()
        if key not in self.opened:
            self.opened[key] = any(
                self.open_copy(place, place.needs, config, node, kind, True)
                for config in (None, MOST_OPEN[kind])
            )
        return self.opened[key]

    def candidates(self, guest, source, config):
        """What a copy from this source can have: the source, the settings, if it is a template.

        If it is a storage, this has the backups of the guest, the newest first, up to a limit.
        The others have the settings that the guest has now.
        """
        if source.snapshots:
            for snapshot, saved in self.snapshots_of(guest, source, config):
                yield snapshot, saved, False
            return
        if not source.storage:
            if not guest["visible"]:
                only = also(source.only, NOT_CHANGED, self.where_before(guest))
                source = source._replace(only=only)
            yield source, config, guest.get("template")
            return
        storage, unread, seen = self.storages[source.storage], {}, []
        items, read = self.backups_of(guest, storage), 0
        for item in items[: OLDER + 1]:
            known = self.readers(item, storage)
            if read and not known and self.older >= OLDER_IN_ALL:
                break
            read += 1
            saved, options = self.settings_in(source.storage, item, read > 1), not is_tar(item)
            if saved is None:
                doubt(guest, BACKUP_UNREAD)
            for old, nodes in self.restorers(item, storage, source.nodes).items():
                if saved is None:
                    unread.setdefault((not options, old or ""), set()).update(nodes)
                # One that takes settings can do all that an old one with the same content can.
                elif not {True, options} & {fits for *one, fits in seen if one == [saved, nodes]}:
                    seen.append((saved, nodes, options))
                    how = source.how if item is items[0] else f"{source.how} {item['volid']}"
                    backup = source._replace(how=how, nodes=nodes, options=options)
                    backup = backup._replace(only=also(source.only, old) or None)
                    yield backup, saved, is_on(saved.get("template"))
        done = set()
        for (fixed, old), nodes in sorted(unread.items()):  # those that take settings are first
            if nodes - done:
                only = also(source.only, on_server(storage, SERVER_READS), old)
                only = only or None if config is None else also(only, SAME)
                backup = source._replace(nodes=nodes - done, only=only, options=not fixed)
                yield backup, config, guest.get("template")
                done |= nodes
        if len(items) > read:
            doubt(guest, not_read(len(items) - read, source.storage))

    def copies_once(self, guest, candidate, targets, places, replace, every):
        """What copies returns. Every pool that the guest could move into asks for the same."""
        if places != self.new_guests:
            return self.copies(guest, candidate, targets, places, replace, every)
        if self.copied[0] is not guest:
            self.copied = guest, {}
        (source, config, template), made = candidate, self.copied[1]
        used = [guest.get("node"), *sorted(filter(targets.get, targets))]
        used = [tuple(self.release(node)) for node in used]  # these can be a guess, see versions
        key = repr((source, template, targets, every, used)), id(config)
        if key not in made:  # config stays here, so that no other one gets its id
            copies = self.copies(guest, candidate, targets, places, replace, every)
            made[key] = config, copies
        return [{**step, "needs": [*step["needs"]]} for step in made[key][1]]

    def copies(self, guest, candidate, targets, places, replace, every):
        """The ways to put a copy with these settings somewhere, up to the first sure one.

        With every, this goes on, as the account can have other rights in the next place.
        """
        (how, needs, only, nodes, restored, *_), config, template = candidate
        home, kind, copies = guest.get("node"), guest["type"], []
        missing = list(left_out(config or {}))
        less = bool(restored and missing) and not (replace == "itself" and kind == "lxc")
        needed_now = self.without_files(guest, config)
        needed_now = needed_now and needed_now in (only or "")
        if template and restored and kind == "lxc" and replace:
            return []
        # The node where it runs has the networks that it uses now. The others may not have them.
        older = has_other_networks(guest, config)
        older = older or home in self.here and guest.get("status") != "running"
        new = {node: not guest["visible"] or node != home or older for node in nodes}
        if less and kind == "qemu" and system_disk(config) in missing:
            return []  # nothing starts from what is left

        def order_of(node):
            return bool(self.unlisted(config, node if new[node] else None)), node != home, node

        for node in sorted(filter(targets.get, nodes), key=order_of):
            target, version = targets[node], self.release(node)
            runs = may_run(guest) and node == home and replace != "itself"
            found = self.devices(config or {}, node, runs)
            if found is None or (found[1] and not restored):
                continue
            devices, others, free = found
            sent = None if restored else self.sends(home, node, kind) or None
            extra, last, settings = ["VM.Config.HWType"] if others else [], "open that", others
            turned = template and restored and kind == "qemu"
            if turned:  # the backup of a template becomes a template again, which never runs
                settings = [*others, "template=0"]
            elif template and restored:
                extra, last = ["VM.Clone"], "open a clone of that"
            as_now = replace == "itself" and guest.get("privileged")
            other = replace == "itself" and guest.get("uid") and uid_of(config)
            other = replace is True or bool(other) and other != guest["uid"]
            final_places = places(node)
            split = bool(template and restored and kind == "lxc")
            spots = self.new_guests(node) if split and final_places else final_places
            # In older versions, a privileged one can take the place of another with VM.Allocate.
            fewer = version.has(NEW_ONES_UNPRIVILEGED) is not False or replace and not all(
                held(place.during, "VM.Allocate") for place in spots
            )
            fewer = fewer and not as_now
            asked = list(self.asked_for(config, kind, version, restored, other, fewer))
            settings, users = [*settings, *asked], None
            if settings and not candidate[0].options:
                continue  # the server takes none for a backup in such an old format
            if config is not None and kind == "lxc":  # these can be older than those of now
                users = users_of(config)
                if restored:  # nobody but root restores the lines with users of its own
                    flag = is_on(config.get("unprivileged")) or "unprivileged=1" in asked
                    if flag and has_quota(config):
                        continue
                    users = USERS if flag else ()
            gone, unknown, files = self.absent(guest, config, node)
            if node == home and needed_now:  # the way has this condition already
                gone, unknown, files = [], [], []
            then = {}
            if replace == "itself":  # see machines
                then["then"] = config
                if config is not None and kind == "lxc":
                    then["then"] = without_users(config, unprivileged=int(users == USERS))
            changed = "" if node == home else f" {'on' if restored else 'to'} node {node}"
            changed += f" without {' and '.join(missing)}" if less else ""
            changed += f"{' and' * less} with {' and '.join(settings)}" if settings else ""
            pairs = ((place, clone) for place in spots
                     for clone in (self.seconds(place, final_places) if split else [None]))
            for place, clone in pairs:
                kept_config, step_then = config, dict(then)
                second = clone.name if clone and clone.name != place.name else ""
                turn, since = self.turns_back(kind, version, place.during) if turned else ([], None)
                first = [*place.needs, *extra, *turn, *(["VM.PowerMgmt"] if place.stop else [])]
                at = node if restored else home
                so_far = also(only if node == home else None, place.known, since, sent)
                found = self.open_copy(
                    *(place, first, config, node, kind, restored, new[node], at, so_far),
                    clone=clone,
                )
                if not found:
                    continue
                inside, more, condition = found[:3]
                lacks, out = [*files, *gone, *unknown], ""
                if gone or unknown:
                    # Removing the medium happens after the copy exists. Starting then needs
                    # its real right, even if a restore could have started in the same step.
                    removes = [held(place.rights, name)
                               for name in ("VM.Config.CDROM", "VM.PowerMgmt")]
                    if all(removes):
                        cleared = {
                            key: "none,media=cdrom" if re.fullmatch(DRIVE, key)
                            and is_cd(value) and volume_in(value) in gone + unknown else value
                            for key, value in (config or {}).items()
                        }
                        opened = self.open_copy(
                            *(place, first, cleared, node, kind, restored, new[node], at, so_far),
                            clone=clone,
                        )
                        if opened:
                            found = opened
                            inside, more, condition = found[:3]
                            inside = list(dict.fromkeys([*inside, *removes]))
                            kept_config = cleared
                            if replace == "itself":
                                step_then["then"] = cleared
                            lacks, out = [file for file in lacks if file in files], f", {TAKE_OUT}"
                        elif gone:
                            continue  # the medium it needs cannot be removed
                    elif gone:
                        continue  # it cannot start
                custom = str((kept_config or {}).get("cicustom", ""))
                if "VM.Config.Cloudinit" in inside and "user=" in custom:
                    custom = parts_of(custom).values()  # it deletes this setting
                    lacks = [file for file in lacks if file not in custom]
                own = devices_of(config) if node != home else ()
                own = f"if node {node} has {' and '.join(own)}" if own else None
                has = also(self.has_files(lacks, node), own)
                stops = f"guest {guest['vmid']}" if replace == "itself" else place.name
                free_too = self.taken(config, node, stops)
                free_too = None if free_too and free_too in (only or "") else free_too
                condition = also(place.known, since, free, free_too, sent, has, condition)
                if config is None and UNREAD not in condition:
                    condition = also(condition, UNREAD)
                if replace == "itself" and place.name != "it":  # the rights in its new pool count
                    pool = place.name.replace("it", stops, 1)
                    brings = place.rights - guest["mine"]
                    step_then["after"] = place.rights, {
                        name: f"{name} on {pool}" for name in brings}
                known, needed = also(only, condition), [*needs, target, *devices, *more]
                if never(known if node == home else condition):
                    continue
                final_inside = found[3] if clone else inside
                also_there = [f"{', '.join(final_inside)} on {second}"] if second else []
                if clone and not second:
                    inside = list(dict.fromkeys([*inside, *final_inside]))
                initial = changed
                if found.inline:
                    initial += " and start=1" if settings else " with start=1"
                copies.append(
                    way(
                        f"{how}{initial} {place.words.rstrip(',') if out else place.words}{out}"
                        f" and {last}"
                        f"{f' as {second}' * bool(second)}",
                        *needed,
                        *([f"{', '.join(inside)} on {place.name}"] if inside else []),
                        *also_there,
                        only=known,
                        copy=replace != "itself",
                        **step_then,
                    )
                )
                destination = clone or place
                if held(destination.rights, "VM.Config.Disk") and not replace:
                    made = (
                        "clone of a restored copy" if clone
                        else "restored copy" if restored else "clone"
                    )
                    name = f"a {made} of guest {guest['vmid']}"
                    name += re.sub("^(a|the) new guest(?= |$)", "", destination.name).replace(
                        " ", " with the number ", destination.name.startswith("the ")
                    )
                    name += f" on node {node}" if node != home else ""
                    source = [
                        need if " on " in need else f"{need} on guest {guest['vmid']}"
                        for need in needed
                    ]
                    if clone:
                        source.append(f"{', '.join(inside)} on {place.name}")
                    copies[-1]["machine"] = Machine(
                        *(name, kind, node, [
                            *final_inside, held(destination.rights, "VM.Config.Disk")]),
                        *(source, known, users, destination.rights, kept_config),
                        number=place_number(destination),
                    )
                if "only" not in copies[-1] and not every:
                    return copies[-1:]
        return copies

    @staticmethod
    def turns_back(kind, version, rights):
        """The privileges to turn a template back into a normal guest, and a condition."""
        if "Permissions.Modify" in rights:
            rights = rights | GUEST_RIGHTS
        if kind == "lxc":
            return ["VM.Config.Options"], None
        return version.either(NO_TEMPLATE_AGAIN, "VM.Config.Options", "VM.Allocate", rights)

    @staticmethod
    def asked_for(config, kind, version, restored, other, fewer):
        """Options without which the server can refuse a restore, unless they are not needed.

        other is True if the backup is not of the guest that it replaces, and fewer if a container
        must not get more rights than before.
        """
        if restored and kind == "lxc" and config and not is_on(config.get("unprivileged")):
            # A new privileged one takes Sys.Modify on / in newer versions. In place of one that is
            # not, it takes VM.Allocate in all of them. All versions know this option.
            if fewer:
                yield "unprivileged=1"
        knows = version.has(KNOWS_GUESTS[kind]) if other else False
        if knows is not False:  # an older version does not know this one, and then refuses it
            asks = "" if knows else ", if the server asks for it,"
            yield f"allow-identity-mismatch=1{asks}"

    def open_copy(
        self, place, first, config, node, kind, restored, new=False, asked=None, known=None,
        clone=None,
    ):
        """The privileges on the copy that make and open it, other rights, and a condition.

        If it is new, the guest was not on this node before. asked is the node that makes the copy
        and checks the rights for it, if it is another one: a clone is made where the guest is.
        known is the condition for the copy, which no way into it may contradict.
        With clone, place receives a restored container template and clone receives its
        final runnable clone. The fourth result then holds only the final destination's
        privileges; allocation, cloning and opening are checked in their own stages.
        """
        rights, during, version = (clone or place).rights, place.during, self.release(node)
        if clone and not held(place.rights, "VM.Clone"):
            return None
        every = "Permissions.Modify" in rights
        if every:
            rights = rights | GUEST_RIGHTS
        if "Permissions.Modify" in during:
            during = during | GUEST_RIGHTS
        after = rights
        # In older versions, a restore may start the copy without this right, but not a clone of it.
        rule, restarts = STARTS_WITH_A_RIGHT[kind], "VM.PowerMgmt" in rights
        starts = restored and not {"VM.PowerMgmt", "VM.Clone"} & set(first)
        if version.has(rule) or (restarts and version.has(rule) is None):
            starts = False
        # A restore into a pool can remove its old right to start this guest. The create
        # endpoint checks start=1 before that change and the worker starts it directly.
        initial_right = held(place.during, "VM.PowerMgmt")
        inline = bool(restored and not clone and not restarts
                      and place.name.startswith("it in ") and initial_right
                      and version.has(rule) is not False)
        starts = starts and not inline
        if starts or inline:
            rights = rights | {"VM.PowerMgmt"}
        network = self.reach(config, during, restored, kind, node, new, asked)
        if network is None:
            return None
        more, change, unsure = network
        settings = [need for need in first if not clone or need != "VM.Clone"]
        settings += change  # what it needs while it makes the copy
        if kind == "lxc":
            if has_folder(config or {}):
                settings.append("VM.Config.Disk")  # to leave out the folders of the node
            found, sets = container_ways(rights, config, version), RESTORE_SETS_PASSWORD
            # Older versions ignore the new password silently.
            can_set = restored and version.has(sets) is not False and takes_password(config or {})
            if not found and can_set:
                if "VM.Console" in rights:
                    found = [way("log in", "VM.Console", only=version.since(sets))]
                elif not change and (config is None or on_network(config)):
                    found = [way("log in", only=also(version.since(sets), OVER_SSH))]
        else:
            cd, image = self.media(node)
            # A restore takes no new drive, only settings.
            uses, image = (rights, image) if restarts else (rights - DRIVES, None)
            found = vm_ways(uses, config, cd, version, image=image)
            found = self.over_there(node, rights, found)
            found = [step for step in found if not step.get("reads")]
        if inline:
            # This only starts the restored configuration. A new drive or a setting
            # changed afterwards would still need another start with the new rights.
            found = [step for step in found if not any(
                need.startswith("VM.Config.") for need in step["needs"]
            ) and (step["how"] == "open its console, which is a root shell"
                   or step["how"].endswith(" with the guest agent"))]
        found = [step for step in found if not never(also(known, step.get("only")))]
        if not found:
            return None
        step = min(found, key=rank)
        opens = ["VM.PowerMgmt", *(need for need in step["needs"] if " on " not in need)]
        if starts and DRIVES.isdisjoint(step["needs"]):
            opens = [need for need in opens if need != "VM.PowerMgmt"]
        more = more + [need for need in step["needs"] if " on " in need]
        if not rights.issuperset(opens) or not during.issuperset(settings):
            return None
        if clone:
            # The restore checks its own destination. Cloning later checks VM.Clone
            # there and allocation at a second destination; only that clone must run.
            # Any replacement network chosen at restore time is already permitted on
            # this same node and remains on the clone.
            alloc = clone.during | (GUEST_RIGHTS if "Permissions.Modify" in clone.during else set())
            if not alloc.issuperset(clone.needs):
                return None
            own = place.rights | (GUEST_RIGHTS if "Permissions.Modify" in place.rights else set())
            inside = list(dict.fromkeys([need for need in settings if need in own] + ["VM.Clone"]))
            more += [need for need in settings if need not in own]
            if "Permissions.Modify" in place.rights:
                inside = ["Permissions.Modify"]
            final_inside = list(dict.fromkeys([*clone.needs, *opens]))
            if every and "Permissions.Modify" in clone.during:
                final_inside = ["Permissions.Modify"]
            only = also(unsure, clone.known, step.get("only"))
            return Opening(inside, more, only, final_inside)
        inside = dict.fromkeys([*first, "VM.PowerMgmt", *settings, *opens])
        kept = after if inline else rights
        inside = [need for need in inside if need in kept & {*settings, *opens}]
        more += [need for need in settings if need not in kept]  # it has this only before
        if inline and initial_right not in more:
            more.append(initial_right)
        only = also(unsure, step.get("only"), version.before(rule) if starts else None)
        return Opening(["Permissions.Modify"] if every else inside, more, only, inline=inline)

    @staticmethod
    def prepare_restore(config, mine):
        """Settings after clearing protection, and the privilege for that preceding change."""
        if config is not None and is_on(config.get("protection")):
            right = held(mine, "VM.Config.Options")
            if right:
                return {**config, "protection": 0}, right
        return config, None

    @staticmethod
    def unprotected_ways(ways, right):
        """Keep clearing the old guest's protection before the restore changes its settings."""
        return [
            {**step, "how": "remove its protection, " + step["how"],
             "needs": list(dict.fromkeys([right, *step["needs"]]))}
            for step in ways
        ] if right else ways

    def overwrite_ways(self, guest, config, mine):
        """Restore a container over itself, which sets a new root password or SSH key."""
        config, unprotect = self.prepare_restore(config, mine)
        right = next((name for name in ("VM.Backup", "VM.Allocate") if name in mine), None)
        node = guest.get("node")
        version, sets = self.release(node), RESTORE_SETS_PASSWORD
        if version.has(sets) is False or config is None or is_on(config.get("protection")):
            return []
        disk = storage_for(self.storages, node, "rootdir", "ct-vol")
        if disk is None or not right or "VM.PowerMgmt" not in mine:
            return []
        backups = storages_for(self.storages, node, "backup") if right == "VM.Backup" else ()
        backups = [(right, on_server(storage, SERVER_KEEPS)) for storage, right in backups]
        lost = list(left_out(config))
        if backups:
            backup, only = min(backups, key=lambda entry: entry[1] is not None)
            saves = self.without_disks(guest, self.saves(guest, config))
            only = also(only, saves, self.frees(guest, config))
            source = Source("back it up and restore it", [backup], only, {node}, True)
            chosen = [(source, config, None)]
        else:
            lost.insert(0, "everything newer than the backup")
            sources = [source for source in self.sources(guest, config, mine) if source.storage]
            chosen = [
                found
                for source in self.of_itself(guest, sources)
                if source.nodes
                for found in self.candidates(guest, source, config)
            ]
        console, ways = "VM.Console" in mine, []
        for (how, more, known, *_), saved, _ in chosen:
            needs = [right, "VM.PowerMgmt", *(["VM.Console"] if console else [])]
            if has_folder(saved):
                needs.append("VM.Config.Disk")  # to leave out the folders of the node
            network = self.reach(saved, mine, False, "lxc", node, has_other_networks(guest, saved))
            if network is None or not takes_password(saved) or not mine.issuperset(needs):
                continue
            nets, change, unsure = network
            if not console and (change or not on_network(saved)):
                continue  # nobody can log in over a network that it is not on
            gone = [*lost, *(["its network"] if change else [])]
            gone += ["its snapshots"] if "parent" in config else []
            how += f" over itself with a new {'root password' if console else 'SSH key for root'}"
            # An old backup can be of a time when it was privileged. Making it so again takes more.
            stays = saved is not config and is_on(saved.get("unprivileged"))
            if is_on(config.get("unprivileged")) and not backups and not stays:
                new = version.has(NEW_ONES_UNPRIVILEGED) is not False
                if new and has_quota(saved):
                    continue
                how += " and unprivileged=1" * new
            if guest.get("uid") and uid_of(saved) not in (None, guest["uid"]):
                how += " and allow-identity-mismatch=1"  # it is of another guest with this number
            if gone:
                how += f", which deletes {' and '.join(gone)}"
            only = also(unsure, known, version.since(sets), None if console else OVER_SSH)
            only = also(only, self.lacks_files(guest, saved, node))
            only = also(only, lock_of(guest))
            then = without_users(saved)
            ways.append(way(how, *needs, *change, *more, disk, *nets, only=only, then=then))
        return best(self.unprotected_ways(ways, unprotect))

    def pool_ways(self, guest, config, sources, mine):
        """Restore a backup over the same guest, which puts it into a pool of the account.

        The server asks for a right on the guest, but not on the pool. Older versions also take
        the right to make a guest in this pool. If the guest is in another pool, it is then in
        both, and the first one in the alphabet counts.
        """
        config, unprotect = self.prepare_restore(config, mine)
        home, node, settings = guest.get("pool"), guest.get("node"), config or {}
        version, rule = self.release(node), STRICTER[guest["type"]]
        if guest.get("template") or guest.get("status") == "deleted":
            return []
        right = next((name for name in ("VM.Backup", "VM.Allocate") if name in mine), None)
        if is_on(settings.get("protection")) or (version.has(rule) and not right):
            return []
        before, inside = ([right], []) if right else ([], ["VM.Allocate"])
        known = None if home or self.sees_pools else "if it is in no other pool"
        known = also(known, None if right else version.before(rule), lock_of(guest))
        known = also(known, self.frees(guest, config))
        if guest.get("status") != "stopped":
            if "VM.PowerMgmt" in mine:
                before.append("VM.PowerMgmt")
            else:
                known = also(known, "once somebody stops it")

        def place(title, name, there, pool, needs, known=None):
            """The guest in another pool. During the restore, the rights in the old one count."""
            rights = self.rights.in_pool(there, pool, guest)
            known = also(known, self.old_pool(pool))
            return Place(title, name, rights, needs, known, False, mine | there)

        pools = [
            place(f"the pool {name}", f"it in the pool {name}", there, name, inside)
            for name, there in self.pools.items()
            if not home or name < home
        ]
        first = f" with a name before {home}" if home else ""
        # On version 9, the name of a new pool starts with a letter.
        if self.new_pool and (not home or home > "A" or version < (9,)):
            needs = [held(self.new_pool, "Pool.Allocate"), *inside]
            title = f"a new pool{first}"
            pools.append(place(title, "it in the new pool", self.new_pool, None, needs))
        if self.other_pool:
            title = f"a pool{first}"
            pools.append(
                place(title, "it in that pool", self.other_pool, None, inside, KNOWS_POOL)
            )
        # The others only add conditions to what it can do without them.
        pools = [
            pool for pool in pools
            if any(name.startswith(("VM.", "Permissions.")) for name in pool.during - mine)
        ]
        pools = without_repeats(pools)
        found = []
        for source in self.of_itself(guest, sources):
            end = self.lost_by(guest, settings, source)
            places = [
                pool._replace(words=f"over itself in {pool.words}{end}") for pool in pools
            ]
            source = source._replace(
                needs=[*before, *source.needs], only=also(source.only, known)
            )
            found += self.copy_ways(guest, config, [source], lambda node: places, "itself")
        return best(self.unprotected_ways(found, unprotect))

    def itself_ways(self, guest, config, sources, mine, every=False):
        """Restore the guest over itself, which brings back the settings in the backup.

        Older versions can start it then as well, and do not ask for the right to do that. With
        every, this returns not only the best way, see restored_machines.
        """
        config, unprotect = self.prepare_restore(config, mine)
        right = next((name for name in ("VM.Backup", "VM.Allocate") if name in mine), None)
        settings, status = config or {}, guest.get("status")
        if guest.get("template") or status == "deleted" or is_on(settings.get("protection")):
            return []
        found, stop = [], status != "stopped" and "VM.PowerMgmt" in mine
        wait = "once somebody stops it" if status != "stopped" and not stop else None
        for source in self.of_itself(guest, sources) if right else ():
            words = f"over itself{self.lost_by(guest, settings, source)}"
            place = Place(words, "it", mine, [], None, stop, mine)
            only = also(source.only, wait, lock_of(guest), self.frees(guest, config))
            source = source._replace(needs=[right, *source.needs], only=only)
            places = functools.partial(self.copy_ways, guest, config, [source], lambda _: [place])
            found += places("itself", every)
        found = self.unprotected_ways(found, unprotect)
        return found if every else best(found)

    def as_before(self, guest):
        """The conditions to replace a guest if only a backup says what it is and on which node."""
        if guest["visible"]:
            return None
        name = "container" if guest["type"] == "lxc" else "virtual machine"
        return also(f"if it is still a {name} and not protected", self.where_before(guest))

    def where_before(self, guest):
        """The condition if only a backup says on which node a guest is."""
        return on_one_of([guest["node"]]) if len(self.nodes.names) > 1 else None

    def of_itself(self, guest, sources):
        """Where a backup can come from that goes back over the guest. It stays on its node."""
        node, there = guest.get("node"), self.as_before(guest)
        sees = any(source.storage and node in source.nodes for source in sources)
        # Nobody asks for a right on the backup of the same guest.
        name = KNOWS_OTHER if sees else KNOWS_BACKUP
        kept = [each for each in self.storages.values() if "backup" in each["content"]]
        if kept and all(each["type"] == "pbs" for each in kept):
            name = also(name, SERVER_READS)
        for source in [*sources, Source(RESTORE, [], name, {node}, True)]:
            yield source._replace(only=also(source.only, there), nodes=source.nodes & {node})

    @staticmethod
    def lost_by(guest, settings, source):
        """What a restore of the guest over itself deletes, for the text."""
        lost = [] if source.how != RESTORE else ["everything newer than the backup"]
        if guest["type"] == "lxc":
            lost += left_out(settings)
        if "parent" in settings:
            lost.append("its snapshots")
        return f", which deletes {' and '.join(lost)}," if lost else ""

    def migrate_ways(self, guest, config, mine):
        """Send the guest to another cluster, where the account may do everything."""
        kind, number, version = guest["type"], str(guest["vmid"]), self.release(guest["node"])
        if "VM.Migrate" not in mine or config is None or "parent" in config:
            return []
        if guest.get("template") or guest.get("hastate") or number in (self.replicated or ()):
            return []
        needs, more, only = ["VM.Migrate"], [], None
        for name, value in config.items():
            value = str(value)
            if re.fullmatch(r"(usb|hostpci|virtiofs|serial)\d+", name):
                if parts_of(value, "host").get("host", "").lower() not in ("socket", "spice"):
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
                if re.match(r"/|cdrom$|.*base(vol)?-\d+-[^/]+/", file_of(value)):
                    return []
                if is_cd(value) and file_of(value) != "none":
                    needs.append("VM.Config.CDROM")  # to take out the CD first
        rule = STRICTER[kind]
        if version.has(rule) is not False:
            more = ["VM.Audit", "VM.Config.Disk"]
            if {"cicustom", "cipassword"} & set(config):
                more.append("VM.Config.Cloudinit")
            if not version.has(rule) and not mine.issuperset(more):
                more, only = [], version.before(rule)
        if not mine.issuperset([*needs, *more]):
            return []
        how = "migrate it to a Proxmox VE that you control"
        if may_run(guest):
            how += ", which stops it here,"
        copied = "if it is not replicated to another node" if self.replicated is None else None
        only = also("if the node can connect to that one", only, copied, lock_of(guest))
        return [way(how + " and open it there", *needs, *more, only=only, copy=True)]

    def other_node(self, guest, config):
        """Another node for this container that is not known to lack what it needs, and a condition.

        None twice if there is none.
        """
        stores = set()
        for name, value in (config or {}).items():
            if re.match(r"rootfs|mp\d", name):
                if file_of(value)[:1] == "/" and not is_on(parts_of(value).get("shared")):
                    return None, None  # this folder is only on this node
                stores.add(file_of(value).partition(":")[0])
        used = {name for name, *_ in networks(config or {})}
        stores, others = stores & set(self.storages), set().union(*self.here.values())
        found = []
        for node in self.nodes.names:
            lacks = used & others - self.here.get(node, others)
            # It applies its waiting changes then, for which the other node has to be new enough.
            only = self.sends(guest["node"], node, "lxc")
            if node != guest["node"] and not lacks and only is not False:
                if all(node in self.storages[name]["nodes"] for name in stores):
                    lacks = self.lacks_files(guest, config, node)
                    only = also(f"if node {node} can run it", only, self.off({"node": node}), lacks)
                    found.append((node, only))
        return min(found, key=lambda one: rank({"only": one[1]}), default=(None, None))

    def moves(self, guest, mine):
        """The pools that it can move the guest into. For each different one the words, what it
        takes, a condition, the rights on the guest by then, and those from there with their path.
        """
        right, home = held(mine, "VM.Allocate"), guest.get("pool")
        if not right or guest.get("status") == "deleted":
            return
        needs, only = [right], None
        if home:  # it loses the rights of the pool where it is now
            needs.append(held(self.rights.ask(f"/pool/{home}"), "Pool.Allocate", f"/pool/{home}"))
        elif not self.sees_pools:
            only = "if it is in no other pool"
        pools = [(f"/pool/{name}", name, there) for name, there in self.pools.items()]
        if self.new_pool:
            # What it has in a new pool can come from /pool, or from / past an entry on /pool.
            every = self.new_pool <= self.rights.ask("/pool")
            pools.append(("/pool" if every else "the new pool", None, self.new_pool))
        tried = set()
        for path, name, there in pools:
            needed = [*needs, held(there, "Pool.Allocate", path)]
            if (name and name == home) or None in needed:
                continue
            after = self.rights.in_pool(there, name, guest)
            same = frozenset(after), frozenset(there), self.old_pool(name)
            if same in tried:
                continue  # another pool with the same rights gives the same answer
            tried.add(same)
            words = f"into {f'the pool {name}' if name else 'a new pool'}"
            brings = {name: held(there, name, path) for name in after & there - mine}
            yield words, needed, also(only, self.old_pool(name)), after, brings

    def move_ways(self, guest, config, mine):
        """Move the guest into a pool where the account may do more."""
        moves, pools = [], list(self.moves(guest, mine))
        opens = any(held(there, "VM.Config.Disk") for there in (mine, *(one[3] for one in pools)))
        for words, needed, only, after, brings in pools:
            sure = [step["after"][0] for step in self.stones(moves, mine) if is_sure([step])]
            if any(self.tools(after) <= self.tools(rights) for rights in sure):
                continue  # this one gives it nothing more
            found = self.ways(guest, config, after, mine)
            found = [step for step in found if not step.get("reads")]
            for step in self.also_inside(found, mine | after):
                needs_all = [brings.get(need, need) for need in step["needs"]]
                how = f"move it {words} and {step['how']}"
                kept = {key: step[key] for key in ("copy", "then") if key in step}
                kept["after"] = after, brings
                if brings.keys().isdisjoint(step["needs"]):  # this also works without the move
                    kept["spare"] = True
                known = also(only, step.get("only"))
                moves.append(way(how, *needed, *needs_all, only=known, **kept))
            if not opens and is_sure([step for step in moves if "spare" not in step]):
                break
        return self.also_inside(moves, mine)

    def also_inside(self, ways, mine):
        """The best way, and those after which the guest can open the disks of others."""
        first = best([step for step in ways if "spare" not in step])
        others = [step for step in self.by_tools(ways, mine) if not first or step is not first[0]]
        return first + [{**step, "spare": True} for step in others]

    def ask_agent(self, guest, mine, ways):
        """Ask the agent of a guest what it allows, once, if one of the ways needs it.

        What it says also counts for the ways after a restart, as this does not change it.
        """
        may = {"VM.Monitor", AGENT + "Audit", AGENT + "Unrestricted"} & mine
        if not may or with_answer(ways, None) == ways:
            return ways
        if "agent" not in guest:
            key = guest["node"], guest["vmid"]
            if key not in self.agents:
                self.agents[key] = self.agent_of(guest)
            guest["agent"] = self.agents[key]
        return ways if guest["agent"] is False else with_answer(ways, guest["agent"])

    def agent_of(self, guest):
        """The commands that the agent of a guest allows.

        None if it is not running, and False if nobody knows.
        """
        # The server waits three seconds for an agent that does not answer.
        if self.waited > PATIENCE:
            return False
        start = time.monotonic()
        try:
            path = f"/qemu/{guest['vmid']}/agent/info"
            listed = self.nodes.get(guest["node"], path)["result"]["supported_commands"]
            return {str(c["name"]).removeprefix("guest-") for c in listed if is_on(c["enabled"])}
        except Refused as error:
            return None if "agent is not running" in str(error) else False
        except (NoAnswer, KeyError, TypeError):
            return False
        finally:
            self.waited += time.monotonic() - start

    def direct_ways(self, guest, mine, config, instead=None, ask=False):
        """The ways into a guest with these settings, without a copy of it. ask is if its agent
        can say what it allows, and see restart for instead.
        """
        version = self.release(guest.get("node"))
        if guest["type"] == "lxc":
            return container_ways(mine, config, version, instead)
        cd, image = self.media(guest.get("node"))
        found = vm_ways(mine, config, cd, version, instead, image)
        found = self.ask_agent(guest, mine, found) if ask else found
        # An answer of this agent takes the same privilege on Proxmox VE 8.
        proven = version < (9,) and guest.get("agent", False) is not False
        return self.over_there(guest.get("node"), mine, found, proven)

    def over_there(self, node, rights, ways, proven=False):
        """The same ways into a guest on this node, which may not be the one that it asks.

        Both check the privilege for the guest agent. But that has another name in Proxmox VE 8,
        and each version only shows and counts those that it knows. proven is True if the account
        has it there too.
        """
        old = self.release(node) < (9,)
        if "Permissions.Modify" in rights or old == (self.nodes.release() < (9,)):
            return ways
        only = f"if it also has {self.agent_right(old)} on node {node}"
        if node in self.nodes.releases:
            only += f", which runs Proxmox VE {8 if old else 9}"
        def there(step):
            if not any(need == "VM.Monitor" or need.startswith(AGENT) for need in step["needs"]):
                return step
            if proven:
                return {**step, "needs": [*step["needs"], self.agent_right(old)]}
            return {**step, "only": also(step.get("only"), only)}

        return [there(step) for step in ways]

    @staticmethod
    def agent_right(old):
        """The privilege for everything with the guest agent. old is for Proxmox VE 8."""
        return "VM.Monitor" if old else AGENT + "Unrestricted"

    def only_there(self, guest, config, mine, ways):
        """What to say if a node with another version may show a privilege that opens this guest."""
        node = guest.get("node")
        if not guest["visible"] or guest["type"] != "qemu" or guest.get("template"):
            return None
        there, here = self.release(node), self.nodes.release()
        old = there < (9,)
        if not (there.known and here.known) or old == (here < (9,)):
            return None
        right = self.agent_right(old)
        if is_sure(ways) or right in str(ways) or not self.direct_ways(guest, {right}, config):
            return None
        return (
            f"node {node} runs Proxmox VE {8 if old else 9}, and only there it shows if the "
            f"account has {right} on it. Connect to that node as well"
        )

    def ways(self, guest, config, mine, moved=None):
        """The ways to take over a guest. If it is in another pool by then, moved are the rights
        on it before that.
        """
        ways = []
        if guest.get("status") != "deleted":
            right, only = "Permissions.Modify", None
            if right not in mine:  # maybe it has this right on a path above
                right, only = self.rights.may_get(f"/vms/{guest['vmid']}")
            if right and not (only and moved):
                ways.append(way(GIVES_ITSELF, right, only=only))
        kind, template = guest.get("type"), guest.get("template")
        version = self.release(guest.get("node"))
        if not guest["visible"] and guest.get("status") != "deleted":
            ways += self.unseen_ways(mine)
            if kind is None:
                return ways
        # A backup in the mode "stop" restarts a guest that runs.
        # So does moving a container to another node.
        running, backup, instead = guest.get("status") == "running", None, None
        if running and guest.get("hastate") in (None, "ignored") and "VM.Backup" in mine:
            backup = storage_for(self.storages, guest.get("node"), "backup")
        other = unsure = None
        if running and kind == "lxc" and "VM.Migrate" in mine:
            other, unsure = self.other_node(guest, config)
        if backup:
            instead = ["VM.Backup", backup], "restart it with a backup", None
        elif other:
            how = f"restart it by moving it to node {other}"
            instead = ["VM.Migrate"], how, unsure
        can_ask = running and (config is None or is_on(config.get("agent")))

        def direct(config, instead=instead, ask=can_ask):
            return self.direct_ways(guest, mine, config, instead, ask)

        # A template never runs, but it can be cloned. Of a deleted guest, only backups are left.
        if not template and guest["visible"]:

            def read_later():
                # Without any other right, it does not matter what waits.
                only_looks = all(name.endswith(".Audit") for name in mine)
                return config if config is None or only_looks else self.later(guest, config)

            stopped, power = guest.get("status") == "stopped", restart(mine, instead)
            sets = min((right for right in mine if right.startswith("VM.Config.")), default=None)
            sets = sets if kind == "qemu" else None
            off, asleep = guest.get("status") in ("stopped", "unknown"), resumes(config)

            def to_start(later):
                """What it takes to start it with these settings."""
                name, has = f"guest {guest['vmid']}", pci_devices(config) if again else ()
                busy = self.taken(later, guest["node"], name, has) if off or power[0] else None
                return also(NOTHING_WAITS.format("it") if self.unread(guest) else None, busy)

            again = not off or asleep  # it runs before the start that applies what waits
            found = after_restart(
                *(direct, config, read_later, not stopped or asleep, power, sets),
                lambda later: to_start(later) if again else None,
            )
            busy, now = None, set()
            if off and found:
                busy = self.to_start(guest, config, "it")
            if guest.get("status") == "unknown" and not asleep and read_later() != config:
                now, then = ({step["how"] for step in direct(at)} for at in (config, read_later()))
                now -= then  # a start would end these
            if kind == "lxc" and not found:
                found = self.overwrite_ways(guest, config, mine)
            keys = []
            if may_run(guest) and "VM.PowerMgmt" in mine and (
                blocked(guest, "VM.PowerMgmt") or self.without_disks(guest, config)
            ):
                # This keeps it from a restart, but not from its console.
                keys = self.direct_ways(guest, mine - {"VM.PowerMgmt"}, config)
                keys = [step for step in keys if step["how"].startswith("press Ctrl+Alt+Del")]
                keys = keys if config is not None else []
            for step in keys if off else ():
                step["only"] = also(step.get("only"), "if it runs now")
            for step in found if off else ():
                if step["how"] in now or (
                    step["how"].startswith("reset it and ") and ATTACHED_CD in step["how"]
                ):
                    step["only"] = also(step.get("only"), "if it runs now")
                    continue
                if "VM.PowerMgmt" not in mine and asleep:
                    wait = lock_of(guest) or "once somebody starts it"
                    step["only"] = also(wait, step.get("only"))
                elif "VM.PowerMgmt" not in mine and stopped:
                    only = step.get("only", "").removesuffix(LATER).removesuffix(" and ")
                    step["only"] = also(only, "once somebody starts it")
                elif "VM.PowerMgmt" not in mine:
                    step["only"] = also(step.get("only"), "once it runs")
                elif "VM.PowerMgmt" not in step["needs"]:
                    step["needs"].append("VM.PowerMgmt")
                if busy:
                    step["only"] = also(step.get("only"), busy)
            ways += [unlocked(guest, step, mine) for step in found + keys]
            self.wait_for_disks(guest, config, mine, ways)
            self.wait_for_node(guest, ways)
        # What the backup says, if it cannot see the guest
        saved = config if guest["visible"] else guest.get("saved")
        sources = list(self.sources(guest, saved, mine))
        copies = self.copy_ways(guest, saved, sources, self.new_guests)
        away = self.migrate_ways(guest, config, mine)
        self.wait_for_disks(guest, config, mine, away)
        ways += best(copies + away)

        def others(node):
            """Guests that it controls, which a backup can replace."""
            targets = self.targets.get((kind, node), [])
            return [place for place in targets if place.name != f"guest {guest['vmid']}"]

        restores = [source for source in sources if source.restored]
        def go_back():
            # With an old one, this is only worth it if nothing else is as good.
            if not direct(MOST_OPEN[kind], None, False):
                return []
            known = {conditions_of(step) for step in ways}
            found = self.rollback_ways(guest, config, mine, direct, used=known)
            if min(map(rank, ways), default=(4, 0)) <= (0, int(kind == "qemu")):
                found = [
                    step if is_sure([step]) or LOSES not in step["how"] else {**step, "spare": True}
                    for step in found
                ]
            return found

        tries, spare = [go_back], []
        # A copy is a way too, but only a guest that it gets into itself can open other disks, and
        # only with this right, which can come from a pool.
        pools, own = [moved or ()], mine | (moved or set())
        if not moved and held(mine, "VM.Allocate"):
            pools = [*self.pools.values(), self.new_pool or ()]
        opens = guest["visible"] and not template
        opens = opens and any(held(rights, "VM.Config.Disk") for rights in (mine, *pools))
        gains = opens and any(self.tools(there) - self.tools(mine) for there in pools)
        if not moved:
            tries = [
                lambda: self.move_ways(guest, config, mine),
                *tries,
                lambda: self.pool_ways(guest, saved, restores, mine),
                lambda: self.itself_ways(guest, saved, restores, mine),
                lambda: self.copy_ways(guest, saved, restores, others, True),
                lambda: self.no_template(guest, config, mine, direct),
            ]
        for more in tries:
            least = min(map(rank, ways), default=(4, 0))
            stones = self.stones(ways + spare, own) if opens else ways
            inner = min(map(rank, stones), default=(4, 0))
            if least == inner == (0, 0) and not (gains and not moved and more is tries[0]):
                continue
            # One that is no better can still work where the others do not.
            known = {conditions_of(step) for step in ways}
            for step in more():
                same = rank(step) == least and conditions_of(step) not in known
                if "spare" not in step and (rank(step) < least or same):
                    ways.append(step)
                    least = min(least, rank(step))
                elif opens and (rank(step) < inner or "after" in step or (
                    step.get("then") and rank(step) == inner
                )):
                    # With other settings, it may see a new disk without a restart. And with other
                    # rights, it may change more.
                    spare += [{**step, "spare": True} for step in self.stones([step], own)]
        looks = [name for name in ("Sys.Audit", "Sys.Modify") if name in mine]
        if running and kind == "qemu" and looks and version >= (9,):
            if "Sys.Modify" in self.rights.ask("/"):
                needs, end = [looks[0], "Sys.Modify on /"], "with the monitor of QEMU"
                if not ways:
                    ways.append(way(f"read its memory {end}", *needs, reads=True))
                keys = way(
                    f"reset it and type a root shell into its boot menu {end}",
                    *needs,
                    only=also(has_open_menu(config), UNREAD if config is None else None),
                )
                if "only" in keys and rank(keys) < min(map(rank, ways)):
                    ways.append(keys)
        self.wait_for_disks(guest, config, mine, ways + spare)
        self.wait_for_node(guest, ways + spare)
        return ways + spare

    def unseen_ways(self, mine):
        """The ways into a guest that is there, but that the server does not list.

        Only a backup may say what it is and where, maybe of another one that had the same number
        before. So it can be of any kind and on every node.
        """
        key, names = frozenset(mine), self.nodes.names

        def ways_on(node):
            cd, image = self.media(node)
            for step in vm_ways(mine, None, cd, self.release(node), image=image):
                yield "virtual machine", step
            for step in container_ways(mine, None, self.release(node)):
                yield "container", step

        if key not in self.unseen:
            self.unseen[key] = ways = {}
            for node in names:
                for version, found in self.nodes.each(node, lambda: list(ways_on(node))):
                    for name, step in found:
                        later = "VM.PowerMgmt" in step["needs"] or LATER in step.get("only", "")
                        what = f"a {name} and no template" if later else f"a {name} that runs"
                        only = also(f"if it is {what}", step.get("only"))
                        same = step["how"], tuple(step["needs"]), only, step.get("reads", False)
                        ways.setdefault(same, {}).setdefault(version, []).append(node)
        for (how, needs, only, reads), found in self.unseen[key].items():
            either = [node for node in found.get("9", ()) if node in found.get("8", ())]
            groups = {None: sorted([*found.get(None, ()), *either])}
            for version in ("9", "8"):
                groups[version] = [node for node in found.get(version, ()) if node not in either]
            for version, nodes in groups.items():
                where = None if nodes == names else on_one_of(nodes)
                if version:
                    where = f"{on_one_of(nodes)}, which runs Proxmox VE {version}"
                if nodes:
                    step = way(how, *needs, only=also(only, where))
                    yield {**step, "reads": True} if reads else step

    def fixed(self, volume, kind="qemu"):
        """True for the disk of a template that no guest of this kind can write to."""
        storage = self.storages.get(volume.partition(":")[0], {})
        return is_base(volume) and storage.get("type") not in TEMPLATES_STAY_WRITABLE[kind]

    def no_template(self, guest, config, mine, direct):
        """Turn a template back into a guest that runs.

        In most storages, its disks are read-only, and no guest starts from one of these. A copy
        that the server makes when it moves them is not.
        """
        if not guest.get("template") or not config or guest.get("status") == "deleted":
            return []
        kind, node = guest["type"], guest["node"]
        version = self.release(node)
        (rights, since), one = self.turns_back(kind, version, mine), []
        if rights == ["VM.Allocate"]:  # changing any setting takes one of these as well
            some = {name for name in mine if name.startswith("VM.Config.")}
            some = some & {"VM.Config.Disk"} or some or {"VM.Config.Options"}  # it may need this
            one = [min(some)]
        if not {*rights, *one, "VM.PowerMgmt"} <= mine:
            return []
        if kind == "lxc":  # it starts even if the others are read-only
            disks = [volume_in(config.get("rootfs"))]
        else:
            disks = [disk.volume for disk in disks_in(guest, config) if not disk.idle]
            disks += [volume_in(config.get(name)) for name in ("efidisk0", "tpmstate0")]
        disks = [volume for volume in disks if volume]
        if not disks:
            return []
        doubts, moves, stuck = {}, [], False
        for volume in disks:
            name = volume.partition(":")[0]
            its_type = self.storages.get(name, {}).get("type")
            if not self.fixed(volume, kind):
                continue
            if its_type is None:
                able = "ZFS" if kind == "lxc" else "ZFS or Ceph RBD"
                doubts[f"if the storage {name}, which it may not list, is one with {able}"] = True
            elif kind == "qemu" and its_type in FOLDERS_OF_A_SERVER:
                doubts[f"if the storage {name} lets root write to the disk of a template"] = True
            else:
                stuck = True
            # A virtual machine cannot move one to where it is, but a folder has other formats.
            target = next((
                right
                for storage, right in storages_for(
                    self.storages, node, *(
                        ("rootdir", "ct-vol") if kind == "lxc" else ("images", "vm-vol")
                    )
                )
                if kind == "lxc" or storage["type"] in FOLDERS
                or storage is not self.storages.get(name)
            ), None)
            moves.append(target)
        first, tries = "turn it back into a normal guest", []
        if not stuck:
            tries.append((first, [], doubts))
        if moves and None not in moves and "VM.Config.Disk" in mine:
            if kind == "lxc" and is_on(config.get("protection")):
                first += " without protection"
            first += f", move its disk{'s' * (len(moves) > 1)}"
            tries.append((first, ["VM.Config.Disk", *dict.fromkeys(moves)], ()))
        clones, busy = None, self.taken(config, node, f"guest {guest['vmid']}")
        if kind == "qemu" and version.has(NO_TEMPLATE_AGAIN) is not False:
            clones = "if it has no linked clones"
        ways = []
        for step in best(step for step in direct(config) if not step.get("reads")):
            for how, needs, unsure in tries:
                others = [*needs, "VM.PowerMgmt", *step["needs"]]
                some = [] if any(need.startswith("VM.Config.") for need in others) else one
                needs = dict.fromkeys([*rights, *some, *others])
                only = also(*unsure, clones, since, step.get("only"), lock_of(guest), busy)
                if not never(only):
                    then = re.sub("^restart it and ", "", step["how"])
                    ways.append(way(f"{how}, start it and {then}", *needs, only=only))
        return best(ways)

    def find(self):
        """Every guest that it can see, or has rights on, or has a backup of."""
        listed = {
            int(guest["vmid"]): {**guest, "visible": True}
            for guest in self.api.get("/cluster/resources", type="vm")
        }
        items = [
            {**item, "home": self.home_of(item, storage)}
            for storage in self.storages.values() for item in storage["backups"]
        ]
        former = {}
        for item in sorted(items, key=lambda item: -int(item.get("ctime") or 0)):
            if not item.get("vmid"):
                continue
            number, kind = int(item["vmid"]), backup_kind(item)
            about = {"vmid": number, "type": kind, "node": item["home"], "visible": False}
            if listed.setdefault(number, about)["type"] != kind:
                # Another guest had this number before, and only its backups are left.
                former.setdefault(number, {**about, "status": "deleted"})
        # A right on one guest does not include seeing its name.
        for path in self.rights.entries:
            found = re.fullmatch(r"/vms/(\d+)", path)
            if found:
                listed.setdefault(int(found[1]), {"vmid": int(found[1]), "visible": False})
        return sorted([*listed.values(), *former.values()], key=lambda guest: int(guest["vmid"]))

    def home_of(self, item, storage):
        """The node to assume for the guest of a backup. Every node lists what is in a shared
        storage, so this is one that can restore it, if there is any.
        """
        nodes = [item["node"], *(sorted(storage["nodes"]) if storage["shared"] else ())]
        disks = DISKS_OF[backup_kind(item)]
        fits = (node for node in nodes if storage_for(self.storages, node, *disks))
        return next(fits, item["node"])

    def refusal(self, number):
        """Why no new guest can have this number, or None. Every account may ask that."""
        try:
            self.api.get("/cluster/nextid", vmid=number)
        except (Refused, NoAnswer) as error:
            if error.status != 400:  # this says nothing about the number
                self.unclear.add(int(number))
                note = f"the server did not say which numbers belong to a guest: {error}"
                self.notes += [note] if note not in self.notes else []
            return error.body or str(error)
        return None

    def is_free(self, number):
        """Is there no guest with this number? The cluster may still forbid to use it again."""
        if int(number) < 100:  # only a backup server has any
            return True
        why = self.refusal(number)
        return not why or bool(re.search("was used before|boundary", why))

    def restorers(self, item, storage, nodes):
        """The nodes, out of these, that can restore a backup, by the condition for it, or None.

        New versions refuse those in an old format. One that can read it is not new.
        """
        nodes = nodes if storage["shared"] else nodes & {item["node"]}
        if not is_tar(item):
            return {None: nodes} if nodes else {}
        found = {}
        for node in sorted(nodes):
            release = self.release(node)
            reads = self.read.get((node, item["volid"])) is not None
            if reads or not release.has(NO_TAR_FILES):
                only = None if reads else release.before(NO_TAR_FILES)
                found.setdefault(only, set()).add(node)
        return found

    def backups_of(self, guest, storage):
        """The backups of this guest that some node may restore, the newest first.

        A guest of another kind may have had its number before.
        """
        if "by_number" not in storage:
            storage["by_number"] = numbers = {}
            for item in storage["backups"]:
                numbers.setdefault(str(item.get("vmid")), []).append(item)
        found = storage["by_number"].get(str(guest["vmid"]), [])
        found = [
            item
            for item in found
            if backup_kind(item) == guest["type"]
            and (not is_tar(item) or self.restorers(item, storage, storage["nodes"]))
        ]
        return sorted(found, key=lambda item: -int(item.get("ctime") or 0))

    def settings_in(self, name, item, older):
        """The settings in one backup, or None if it cannot be read.

        older says if it is not the newest one of a guest. Of these, it reads only so many.
        """
        storage, volume = self.storages[name], item["volid"]
        asked = self.readers(item, storage)
        if asked or type_of(item) == OPENVZ:
            found = (self.read[node, volume] for node in asked)
            return next((saved for saved in found if saved is not None), None)
        more = sorted(storage["nodes"] - {item["node"]}) if storage["shared"] else []
        nodes = [node for node in [item["node"], *more] if (node, name) not in self.slow]
        # If one node cannot read it, another one may, but not all of them are asked.
        nodes = [node for node in nodes if node not in self.nodes.silent]
        self.older += older and bool(nodes)
        tried, refused = 0, set()
        for node in nodes:
            if tried == 2:
                break
            if refused and self.is_old(node) in refused:
                continue
            tried += 1
            self.read[node, volume] = None
            try:
                text = self.nodes.get(node, "/vzdump/extractconfig", volume=volume)
                self.read[node, volume], item["opened"] = settings_of(text), True
                return self.read[node, volume]
            except (Refused, NoAnswer) as error:
                if too_late(error):
                    self.slow.add((node, name))
                elif error.status == 403:  # it is the same on every node with this version
                    refused.add(self.is_old(node))
        return None

    def is_old(self, node):
        """Does this node have Proxmox VE 8? None if nobody knows."""
        version = self.release(node)
        return version < (9,) if version.known else None

    def readers(self, item, storage):
        """The nodes that it asked for the settings in this backup."""
        nodes = storage["nodes"] | {item["node"]} if storage["shared"] else {item["node"]}
        return [node for node in sorted(nodes) if (node, item["volid"]) in self.read]

    def later(self, guest, config):
        """The settings of a guest after its next start. config has those that are in force."""
        if "later" not in guest:
            guest["later"], path = None, f"/{guest['type']}/{guest['vmid']}/pending"
            with contextlib.suppress(Refused, NoAnswer):
                changes = self.nodes.get(guest["node"], path)
                gone = {item["key"] for item in changes if item.get("delete")}
                new = {item["key"]: item["pending"] for item in changes if "pending" in item}
                kept = {name: config[name] for name in config if name not in gone}
                guest["later"] = {**kept, **new}
        if self.unread(guest):
            doubt(guest, LATER_UNREAD)
            return config
        return guest["later"]

    @staticmethod
    def unread(guest):
        """True if it asked for the changes that wait for the next start, but got no answer."""
        return "later" in guest and guest["later"] is None

    def newest_settings(self, guest):
        """The settings in the newest backup of a guest that can be read, or None."""
        found = []
        for name, storage in sorted(self.storages.items()):
            items = self.backups_of(guest, storage)
            for older, item in enumerate(items[: OLDER + 1]):
                known = self.readers(item, storage)
                if older and not known and self.older >= OLDER_IN_ALL:
                    doubt(guest, not_read(len(items) - older, name))
                    break
                saved = self.settings_in(name, item, older > 0)
                if saved is not None:
                    found.append((int(item.get("ctime") or 0), saved))
                    break
            else:
                if len(items) > OLDER + 1:
                    doubt(guest, not_read(len(items) - OLDER - 1, name))
        return max(found, key=lambda entry: entry[0])[1] if found else None

    def unseen_backups(self):
        """Say that a backup can be restored without a right on it, if this gets it anywhere."""
        stores = [each["rights"] for each in self.storages.values() if "backup" in each["content"]]

        def lists_all(place):
            """Does it see every backup that could go there?"""
            # A right on a pool does not count for guests that are gone.
            guest = self.places[0] if place in self.places else place
            return stores and all(
                held(mine, "Datastore.Allocate")
                or held(mine, "Datastore.AllocateSpace") and "VM.Backup" in guest.rights
                for mine in stores
            )

        for place in [*self.places, *self.numbers]:
            for node in () if lists_all(place) else self.nodes.names:
                for kind, *disks in (("qemu", "images", "vm-vol"), ("lxc", "rootdir", "ct-vol")):
                    if KNOWS_POOL in str(place.known):
                        continue
                    if not storage_for(self.storages, node, *disks):
                        continue
                    if self.open_copy(place, place.needs, None, node, kind, True):
                        which, rule = "were deleted", STRICTER[kind]
                        if not self.release(node).has(rule) and place in self.places[1:]:
                            known = self.release(node).before(rule)
                            which += (
                                f", or{f', {known},' if known else ''} are off, not protected, and "
                                "in no pool or in one that comes later in the alphabet"
                            )
                        self.notes.append(
                            "the server asks for no right on a backup that goes back to its old "
                            "number. If the account knows the name of the backup, it can restore "
                            f"it {place.words} and open it{f', {place.known}' * bool(place.known)}"
                            f". This works for guests that {which}"
                        )
                        return

    def other_disks(self, guests, configs):
        """The disks that the storages list and that are not in the settings of any guest.

        For every number a list. The number may have belonged to other guests before, so each
        disk has a node and a kind of its own. configs has the settings that it can read. If the
        guest is one of these, it does not use the disk.
        """
        found, used = {}, set()
        for guest, _ in guests:
            if guest["visible"]:
                for setting, value in configs.get(guest["vmid"], {}).items():
                    if re.fullmatch(VOLUME, setting):
                        used.add((volume_in(value), guest["node"]))
        volumes = {volume for volume, _ in used}
        changes = any(held(self.rights.ask(path), "VM.Config.Disk") for path in self.rights.entries)
        for name, storage in sorted(self.storages.items()):
            if not storage["content"] & {"images", "rootdir", "vm-vol", "ct-vol"}:
                continue
            if not held(storage["rights"], "Datastore.Allocate"):
                if not changes or "Datastore.Audit" not in storage["rights"]:
                    continue
            for node in sorted(storage["nodes"])[: 1 if storage["shared"] else None]:
                try:
                    items = self.nodes.get(node, f"/storage/{quote(name)}/content")
                except (Refused, NoAnswer):
                    self.notes.append(
                        f"the disks in storage {name} on {node} could not be listed. It may be "
                        "able to open disks that are not in the settings of a guest that it sees"
                    )
                    continue
                for item in items:
                    number, content = int(item.get("vmid") or 0), item.get("content")
                    volume = item["volid"]
                    if not number or content not in ("images", "rootdir"):
                        continue
                    if volume in volumes if storage["shared"] else (volume, node) in used:
                        continue
                    kind = "lxc" if content == "rootdir" else "qemu"
                    # The memory of a snapshot, or settings for cloud-init
                    other = re.search(r"[:/]vm-\d+-state-", volume) or is_cloud_init(volume)
                    if kind == "qemu" and other:
                        continue
                    small = kind == "qemu" and int(item.get("size") or SMALL + 1) <= SMALL
                    words = re.split("[:/]", volume)[-1]
                    if not storage["shared"] and len(self.nodes.names) > 1:
                        words += f" on node {node}"
                    found.setdefault(number, []).append(
                        Disk(words, volume, node, kind, number in configs, small=small)
                    )
        return {
            number: sorted(disks, key=lambda disk: disk.small) for number, disks in found.items()
        }

    def attach(self, guest, disk, owners=(), to=None):
        """What it takes to attach a disk of this guest to another one, on which nodes, and a
        condition. to is the number of the other one, which may always have a disk of its own.
        """
        name = disk.volume.partition(":")[0]
        storage, path = self.storages.get(name), f"/storage/{name}"
        itself = to is not None and to == owner_of(disk.volume)
        if self.removed(name):
            return None, set(), None
        if storage is None:  # the server does not list it, but the guest has it on its node
            whole = held(self.rights.ask(path), "Datastore.Allocate", path)
            known = self.rights.unsure(path, f"storage {name}")
            needs = [whole] if whole else None
            return ([], {disk.node}, None) if itself else (needs, {disk.node}, known)
        nodes = storage["nodes"] if storage["shared"] else storage["nodes"] & {disk.node}
        if itself:
            return [], nodes, None
        owner = owner_of(disk.volume)
        whole, needs, known = held(storage["rights"], "Datastore.Allocate", path), None, None
        if whole:
            needs = [whole]
        elif owner is not None and "Datastore.Audit" in storage["rights"]:
            other = "" if owner == int(guest["vmid"]) else f" on guest {owner}"
            mine = (owners[owner] if other and owner in owners else guest)["mine"]
            if other and owner not in owners:
                mine = self.rights.ask(f"/vms/{owner}")
            if str(owner) != owner_in_volume(disk.volume):  # no entry is for this path
                other = f" on /vms/{owner_in_volume(disk.volume)}"
                mine = self.rights.below("/vms")
            right = held(mine, "VM.Config.Disk")
            needs = [right + other, f"Datastore.Audit on {path}"] if right else None
            known = self.rights.unsure(f"/vms/{owner}", f"guest {owner}") if other else None
        return needs, nodes, known

    def plug(self, guest, config, step, mine):
        """What it takes until this guest sees a new disk: the words, the rights, a condition, and
        if its storage has to take snapshots. mine are the rights on it when it gets the disk.

        One that runs only sees it at once with hotplug, which can be off.
        """
        number, config = guest["vmid"], step["then"] if "then" in step else config
        after, brings = step.get("after") or (guest["mine"], {})
        plain = {words: name for name, words in brings.items()}
        asks = {plain.get(need, need) for need in step["needs"]}
        # To go back to a new snapshot restarts the guest without the changes that wait for that.
        snapshot = "with a snapshot" in step["how"]
        starts = "restart it" in step["how"] and not snapshot or not may_run(guest)
        if "then" in step:  # the server starts it in the same step
            starts = "once somebody starts it" in step.get("only", "")
        reset = "reset it" in step["how"]
        starts_plain = ("VM.PowerMgmt" in asks or starts) and not (snapshot or reset)
        if guest["type"] == "lxc" or starts_plain:
            return "", (), None, False
        parts = re.split(r"[,;\s]+", str((config or {}).get("hotplug", 1)))
        if config is not None and {"1", "disk"} & {*parts}:
            return "", (), None, False
        if "Permissions.Modify" in asks and not reset:  # it gives itself all others
            return ", restart that guest", (), None, False
        if config is not None and "VM.Config.HWType" in mine and not {"cpu", "memory"} & {*parts}:
            return " with hotplug=disk", ["VM.Config.HWType"], None, False
        if starts:  # it gets the disk before
            return "", (), None, True
        back = only = None
        if "then" not in step:
            back, only = self.stays_open(guest, config, step["how"], after)
        first = f", withdraw the waiting change of {back} there" if back else ""
        if reset and config is not None:
            # Reset keeps the old process and its devices; a new disk without hotplug
            # needs a real start. Recheck what that start reads, after any withdrawal.
            later = dict(self.later(guest, config))
            for name in back.split(" and ") if back else ():
                if name in config:
                    later[name] = config[name]
                else:
                    later.pop(name, None)
            stopped = {**guest, "status": "stopped"}
            if only == NOTHING_WAITS.format(f"guest {number}"):
                only = f"once guest {number} can fully restart without losing this way in"
            # The current CD is still required for this way in, even if a pending eject
            # removes it. Disk rights alone do not allow withdrawing a CD change.
            media = ({key: value for key, value in config.items()
                      if re.fullmatch(DRIVE, key) and is_cd(value)}
                     if ATTACHED_CD in step["how"] else {})
            only = also(only, self.without_disks(stopped, later),
                        self.without_files(stopped, later), self.without_files(stopped, media),
                        self.taken(later, guest["node"], f"guest {number}")) or None
        if "VM.PowerMgmt" in mine | after or reset and "Permissions.Modify" in asks:
            needs = [] if "Permissions.Modify" in asks else ["VM.PowerMgmt"]
            return f"{first}, restart that guest", needs, only, False
        wait = f"once somebody restarts guest {number}"
        if config is None:
            wait, snapshot = f"if guest {number} sees a new disk while it runs", False
        return first, (), also(only, wait), snapshot

    def stays_open(self, guest, config, how, mine):
        """What it takes so that this way into a guest still works after a restart, which applies
        the changes that wait for it: the changes to withdraw, and a condition. mine are the rights
        on the guest, which can be others after a move into a pool.
        """
        only = NOTHING_WAITS.format(f"guest {guest['vmid']}")
        later = config and self.later(guest, config)
        if config is None or self.unread(guest):
            return None, only

        def works(settings):
            found = self.direct_ways(guest, mine, settings, None, "agent" in guest)
            return any(how.endswith(step["how"]) for step in found)

        if later == config or works(later):
            return None, None
        for mixed, back in withdrawn(config, later):
            if works(mixed):  # the right to change its disks is enough for that
                return " and ".join(back), None
        return None, only

    def contents(self, volume):
        """What the storage of a disk is for, or None if nobody knows."""
        return self.storages.get(volume.partition(":")[0], {}).get("content")

    def is_for(self, kind, volume):
        """Is this storage for disks of this kind of guest, as far as the server says? Otherwise,
        no virtual machine starts with one of its disks, and a container does not take it.
        """
        content = self.contents(volume)
        names = {"images", "vm-vol"} if kind == "qemu" else {"rootdir", "ct-vol"}
        return content is None or bool(content & names)

    def takes(self, kind, disk):
        """Can a guest of this kind use this disk?"""
        if kind == "lxc":
            fits = disk.kind == "lxc" and self.is_for(kind, disk.volume)
            return fits and not self.fixed(disk.volume, kind)
        return not FOLDER.search(disk.volume)

    def machines(self, found):
        """The guests that it controls and whose disks it can change, the surest first.

        It has to get into the guest itself. A copy of that does not have the disk. After some
        ways, the guest has other settings than now, for example those of a snapshot.
        """
        # Another guest may have had a number before, and only its backups are left.
        now = [(guest["vmid"], config) for guest, config, _ in self.guests if guest["visible"]]
        machines, configs = [], dict(now)
        for guest, ways in found:
            # A disk booted as a new guest controls that destination, not its source.
            # Keep the condition added by Nodes.either, including an unknown node version.
            for step in ways + guest.get("spare", []):
                if step.get("machine") and STARTS_A_DISK.search(step["how"]):
                    machine = step["machine"]
                    machines.append(machine._replace(only=also(machine.only, step.get("only"))))
            off = self.off(guest)  # this counts for all of them, see wait_for_node
            number, before = guest["vmid"], guest["mine"]
            fits = guest["visible"] and not guest.get("template")
            ways = self.stones(ways + guest.get("spare", []), before) if fits else []
            ways = [without(step, off) for step in ways] if off else ways
            plain = [step for step in ways if "then" not in step]
            first, other = self.by_tools(plain, before), [step for step in ways if "then" in step]
            if any("with a snapshot" in step["how"] for step in first):
                # Not every disk has snapshots.
                rest = [step for step in plain if "with a snapshot" not in step["how"]]
                first += [step for step in self.by_tools(rest, before) if step not in first]
            for step in first + other:
                if trouble(step) > 1:
                    continue
                only = f"if it gets into guest {number}" if "only" in step else None
                if step.get("only") == ENCRYPTED and OWN_SYSTEM.search(step["how"]):
                    only = None  # a system of its own does not need the disk of this guest
                only = also(only, self.rights.unsure(f"/vms/{number}", f"guest {number}"), off)
                if guest.get("lock"):
                    only = also(only, f"once guest {number} is not locked any more")
                more = [need for need in step["needs"] if " on " in need]
                more = [re.sub(" on it(?= in |$)", f" on guest {number}", need) for need in more]
                users, then = guest.get("users"), step.get("then")
                if "then" in step and guest["type"] == "lxc":
                    users = None if then is None else users_of(then)
                after, brings = step.get("after") or (before, {})
                # It can change the disks before a move into a pool, or with other rights after it.
                # If it does that before, it can still start the guest after it. But a snapshot or
                # backup brings its own settings.
                for mine in (after,) if before <= after or "then" in step else (after, before):
                    placed = {
                        name: words for name, words in brings.items()
                        if mine is after or name in {
                            "VM.PowerMgmt", "VM.Config.HWType", "VM.Config.Memory", "VM.Config.CPU",
                        }
                    }
                    right = held(mine, "VM.Config.Disk")
                    if not right:
                        continue
                    rights = [right, *(need for need in step["needs"] if " on " not in need)]
                    if "Permissions.Modify" in rights:  # this is enough for the others
                        rights = ["Permissions.Modify"]
                    machines.append(
                        Machine(
                            *(f"guest {number}", guest["type"], guest["node"], rights, more, only),
                            *(users, mine, then, "then" in step),
                            *(self.plug(guest, configs.get(number), step, mine), step["how"]),
                            *(after, placed), number=int(number),
                        )
                    )
        return sorted(machines, key=lambda one: rank({"only": also(one.only, one.plug[2])}))

    def restored_machines(self, kind, _=None):
        """The guests that it controls and that get other settings back from a snapshot or backup.

        What a guest has now is enough for the ways into it, but maybe not to open the disks of
        others in a container, or for a folder in a virtual machine.
        """
        key = "restored", kind, self.versions()
        if key not in self.made:
            found = []
            for guest, config, mine in self.guests:
                if not (
                    guest["visible"] and guest["type"] == kind and not guest.get("template")
                    and "VM.Config.Disk" in mine and config is not None
                    and self.direct_ways(guest, mine, MOST_OPEN[kind])
                ):
                    continue
                if kind == "lxc" and self.release(guest["node"]).has(KEEPS_OWNERS):
                    continue  # it can say whose files these are
                direct = functools.partial(self.direct_ways, guest, mine)
                sources = [each for each in self.sources(guest, config, mine) if each.restored]
                ways = self.rollback_ways(guest, config, mine, direct, True)
                ways += self.itself_ways(guest, config, sources, mine, True)
                found.append((guest, [step for step in ways if step.get("then")]))
            self.made[key] = self.machines(found)
        return self.made[key]

    @staticmethod
    def inside(ways):
        """The ways into the guest itself, and not into a copy or only to its files."""
        return [step for step in ways if not (step.get("reads") or step.get("copy"))]

    def stones(self, ways, mine):
        """The ways after which the guest can open the disks of others, as it can change its own.

        mine are the rights on it before a move into a pool.
        """
        def changes_disks(step):
            after = step.get("after", (mine,))[0]
            times = (after,) if "then" in step else (after, mine)  # other settings replace its own
            return any(held(privs, "VM.Config.Disk") for privs in times)

        return [step for step in self.inside(ways) if changes_disks(step)]

    @staticmethod
    def tools(rights):
        """Those of these privileges on a guest with which it can change more of it."""
        rights = GUEST_RIGHTS if "Permissions.Modify" in rights else rights
        return {name for name in rights if name.startswith("VM.Config.") or name == "VM.PowerMgmt"}

    def by_tools(self, ways, mine):
        """The best of the ways that stones returns. The account can have other privileges in every
        pool, so this has the best one for all that no better way gives it as well.
        """
        def order(step):
            """If all else is equal, a system of its own is better: it does not need this disk."""
            own = step.get("only") == ENCRYPTED and OWN_SYSTEM.search(step["how"])
            return rank(step), not own

        chosen = []
        for step in sorted(self.stones(ways, mine), key=order):
            has = self.tools(step.get("after", [mine])[0])
            # One that brings other settings, such as a snapshot, is no better than one without.
            if not any(has <= others and ("then" not in one or "then" in step)
                       for others, one in chosen):
                chosen.append((has, step))
        return [step for _, step in chosen]

    @staticmethod
    def through(machine, *rights):
        """What it takes to use this guest, with more rights on it. Some can come from a pool."""
        rights, placed = dict.fromkeys([*machine.rights, *rights]), machine.placed
        named = {f"{name} on {place}" for names, _, place in
                 (need.partition(" on ") for need in machine.more) for name in names.split(", ")}
        added = [placed[need] for need in rights if need in placed and placed[need] not in named]
        more = dict.fromkeys([*machine.more, *added])
        rights = [need for need in rights if need not in placed]
        return [*more, *([f"{', '.join(rights)} on {machine.name}"] if rights else [])]

    def rename_disk(self, disk):
        """Whether this storage can give this volume another owner, and what remains unknown."""
        storage = self.storages.get(disk.volume.partition(":")[0], {})
        kind = storage.get("type")
        if is_base(disk.volume) or kind in NO_NEW_DISKS | {"pbs", "esxi", "cephfs", "zfs"}:
            return False, None
        folder = FOLDER.search(disk.volume)
        files = {"dir", "nfs", "cifs", "btrfs"}
        if folder and kind in files | {"lvm", "lvmthin", "rbd"}:
            return False, None
        if kind in files:
            if not re.search(r"\.(raw|qcow2|vmdk)$", disk.volume):
                return False, None
        elif kind not in {"lvm", "lvmthin", "zfspool", "rbd"}:
            return True, "if the storage supports reassigning this volume"
        chain = kind in files | {"lvm"} and disk.volume.endswith(".qcow2")
        return True, "if the volume has no external snapshot chain" if chain else None

    def reassign_references(self, guest, disk, config):
        """Reject known references, retaining a condition for unread snapshots or path aliases."""
        kind, node, number = guest["type"], guest["node"], guest["vmid"]
        key = "reassign-snapshots", node, number
        if key not in self.made:
            path = f"/{kind}/{number}/snapshot"
            try:
                listed = self.nodes.get(node, path)
                listed = [entry for entry in listed if entry.get("name") != "current"]
            except (Refused, NoAnswer):
                self.made[key] = [], True
            else:
                saved = list(self.saved_in_snapshots(guest)) if listed else []
                self.made[key] = saved, len(saved) < len(listed)
        saved, unread = self.made[key]
        unread = unread or any(settings is None for _, settings, _ in saved)
        settings = [s for _, s, _ in saved if s is not None]
        # QEMU checks other current drive slots too; LXC checks snapshots only.
        if kind == "qemu":
            settings.insert(0, {name: value for name, value in config.items() if name != disk.name})
        alias = False
        for setting in settings:
            for name, value in setting.items():
                slots = rf"{DRIVE}|efidisk0|tpmstate0" if kind == "qemu" else r"rootfs|mp\d+"
                if not re.fullmatch(slots, name) or is_cd(value):
                    continue
                volume = file_of(value) if kind == "qemu" else volume_in(value)
                if volume == disk.volume:
                    return False, None
                # The API resolves absolute paths and storage aliases, which this account
                # may not read. Different names do not prove different backing files.
                if kind == "qemu" and volume:
                    alias |= (volume.startswith("/")
                              or volume.partition(":")[0] != disk.volume.partition(":")[0])
        only = "if no unread snapshot refers to this volume" if unread else None
        if alias:
            only = also(only, "if no other disk or snapshot refers to the same file "
                        "through another path")
        return True, only

    def reassigned_disk(self, guest, disk, config, machine, owners):
        """Read a volume by moving it to an existing guest, removing it from its source.

        This is not a copy or control of the source. Moving it back, restoring boot settings,
        and getting the original guest to run again require a separate sequence of checks.
        """
        if (not guest["visible"] or guest.get("template") or guest.get("status") == "deleted"
                or config is None or volume_in(config.get(disk.name)) != disk.volume):
            return
        source_right = held(guest["mine"], "VM.Config.Disk")
        if not source_right or disk.kind != machine.kind or disk.node != machine.node:
            return
        if disk.kind == "lxc" and disk.name == "rootfs":
            return
        number = getattr(machine, "number", None)
        if number is None:
            named = re.fullmatch(r"guest (\d+)", machine.name)
            number = int(named[1]) if named else None
        if number == int(guest["vmid"]):
            return
        target, target_config = next(((other, saved) for other, saved, _ in self.guests
                                      if int(other["vmid"]) == number), (None, None))
        if (not target or not target["visible"] or target.get("template")
                or target.get("status") == "deleted" or machine.changed):
            return
        if not held(machine.mine, "VM.Config.Disk") or target["node"] != disk.node:
            return
        if self.broken([disk.volume], disk.node) or not self.takes(machine.kind, disk):
            return
        storage_name = disk.volume.partition(":")[0]
        space = held(self.rights.ask(f"/storage/{storage_name}"),
                     "Datastore.AllocateSpace", f"/storage/{storage_name}")
        if not space:
            return
        renames, only = self.rename_disk(disk)
        if not renames:
            return
        version, before, extra, target_extra = self.release(disk.node), "", [], []
        rule = PROTECTED_DISKS_STAY[disk.kind]
        if is_on(config.get("protection")):
            if held(guest["mine"], "VM.Config.Options"):
                before += "remove its protection, "
                extra.append(held(guest["mine"], "VM.Config.Options"))
            elif version.has(rule):
                return
            else:
                only = also(only, version.before(rule))
        if disk.kind == "lxc":
            # Older endpoints check this only after rename, when attaching the volume.
            if target_config is None:
                only = also(only, f"if {machine.name} is not protected")
            elif is_on(target_config.get("protection")):
                if not held(machine.mine, "VM.Config.Options"):
                    return
                before += f"remove the protection of {machine.name}, "
                target_extra.append(held(machine.mine, "VM.Config.Options"))
        if guest.get("status") != "stopped" and not disk.idle:
            power = held(guest["mine"], "VM.PowerMgmt")
            if power:
                before += "stop it, "
                extra.append(power)
                later = self.later(guest, config)
                if self.unread(guest) or volume_in((later or {}).get(disk.name)) != disk.volume:
                    only = also(only, "if the same volume is still in this disk slot "
                                "after stopping it")
            else:
                only = also(only, "once somebody stops it with this volume still in its disk slot")
        refs, known = self.reassign_references(guest, disk, config)
        if not refs:
            return
        source_lock = lock_of({**guest, "lock": config.get("lock", guest.get("lock"))})
        target_lock = (target_config or {}).get("lock", target.get("lock"))
        target_lock = (f"once {machine.name} is not locked any more ({target_lock})"
                       if target_lock else None)
        only = also(only, known, source_lock, target_lock)
        storage_kind = self.storages.get(storage_name, {}).get("type")
        if str(number) in (self.replicated or ()) and storage_kind != "zfspool":
            if storage_kind in {"dir", "nfs", "cifs", "btrfs", "lvm", "lvmthin", "rbd"}:
                return
            only = also(only, "if the storage supports replication of this volume")
        if self.replicated is None and storage_kind != "zfspool":
            only = also(only, f"if {machine.name} is not replicated")
        source_name = re.match(r"[a-z]+", disk.name)[0]
        bus = "mp" if disk.kind == "lxc" else "scsi" if disk.idle else source_name
        limit = {"mp": 256, "scsi": 31, "virtio": 16, "sata": 6, "ide": 4}.get(bus)
        if not limit:
            return
        slot = next((f"{bus}{i}" for i in range(limit)
                     if target_config is None or f"{bus}{i}" not in target_config), None)
        if slot is None:
            return
        if target_config is None:
            only = also(only, f"if {machine.name} has a free {bus} slot")
        able, mapped, whose = self.owns(machine, guest, disk)
        if not able:
            return
        attach = ""
        if disk.kind == "lxc":
            # Moving to unused drops the old mount options. Then attach the volume, now
            # owned by the destination, with its own mount path and file-owner mapping.
            unused = next((f"unused{i}" for i in range(256)
                           if target_config is None or f"unused{i}" not in target_config), None)
            if unused is None:
                return
            attach = f" as {unused}, attach it there as {slot} at a free mount path"
        else:
            attach = f" as {slot}"
        plugged, asks, until, snapshots = machine.plug
        if snapshots:
            only = also(only, "if its disk attachment survives the way into the destination")
        if disk.kind == "qemu" and bus in {"ide", "sata"} and target.get("status") != "stopped":
            only = also(only, f"once {machine.name} sees the newly assigned disk")
        how = (f"{before}reassign its disk {disk.name} to {machine.name}{attach}{mapped}{plugged} "
               "and open it there, removing the disk from this guest")
        yield way(how, source_right, *extra, space,
                  *self.through(machine, *target_extra, *asks), reads=True,
                  only=also(only, whose, machine.only, until,
                            ENCRYPTED if disk.kind == "qemu" else None))

    def disk_ways(self, guest, disks, machines, config, owners):
        """Open the disks of a guest in another one that it controls, or start them as a new one.

        A disk can belong to another guest than the one that uses it. owners has all that it sees.
        This only reads files if the account cannot stop and start the guest afterwards.
        """
        # Known gap: this does not check everything that can be done with a disk.
        ways, rest = [], []
        status, gone = guest.get("status"), guest.get("status") == "deleted"
        stop, off = held(guest["mine"], "VM.PowerMgmt"), gone or status == "stopped"
        stop = None if gone else stop
        wait = "once somebody stops it" if status else "once it is off"
        machines = [other for other in machines if other.name != f"guest {guest['vmid']}"]
        saved = config or {}
        extra = ["VM.Config.Disk"] + ["VM.Config.Options"] * (saved.get("bios") == "ovmf")
        for disk in disks:
            # Without the settings, it does not know which one it starts from.
            main = not disk.idle and disk is disks[0]
            boots = disk.kind == "qemu" and (config is None or main or disk.idle)
            boots = boots and not disk.small
            named = not main
            if config is None and not disk.small:
                named = len([other for other in disks if not other.small]) > 1
            words = "its disk" + (f" {disk.name}" if named else "")
            system = "if a system is on it" if named else None
            # A template never runs, and it does not matter for a disk that is not in use.
            fixed = self.fixed(disk.volume)
            still = disk.idle or fixed or guest.get("template")
            free, found = off or still, rest if disk.idle else ways
            first = "" if free or not stop else "stop it, "
            power = [stop] if stop and not still else []
            locked = lock_of(guest) if power and blocked(guest, stop) else None
            locked = also(locked, self.off(guest) if power and not free else None) or None
            needs, nodes, denied = self.attach(guest, disk, owners)
            shared = self.storages.get(disk.volume.partition(":")[0], {}).get("shared")
            at = disk.node if guest["visible"] or not shared else None  # where it is in use
            secret = ENCRYPTED if disk.kind == "qemu" else None  # a node has to read the others
            secret = also(secret, FIRMWARE if disk.small else None) or None
            attached = needs
            if fixed or not self.is_for("qemu", disk.volume):
                needs = None  # no system starts from that
            # It takes no right on the storage to copy a disk, but one on its owner, or on the path
            # of an owner that does not exist any more.
            spaces, there, owner = {}, None, owner_of(disk.volume)
            other = owner != int(guest["vmid"])
            hidden = self.rights.unsure(f"/vms/{owner}", f"guest {owner}") if other else None
            source = owners.get(owner) if other else guest
            left = gone if not other else owner and not source and self.is_free(owner)
            clone, on = source["mine"] if source else (), f" on guest {owner}" if other else ""
            if left and other:
                clone = self.rights.ask(f"/vms/{owner}")
            if (source or left) and str(owner) != owner_in_volume(disk.volume):
                # No entry is for this path.
                clone, on = self.rights.below("/vms"), f" on /vms/{owner_in_volume(disk.volume)}"
            clone = held(clone, "VM.Clone")
            clone = None if self.broken([disk.volume], disk.node) else clone
            if clone and disk.kind == "qemu" and self.takes("qemu", disk):
                clone += on
                where = nodes if left or not source["visible"] else nodes & {source["node"]}
                contents = "images", "vm-vol"
                spaces = {node: storage_for(self.storages, node, *contents) for node in where}
                if not left and not source["visible"] and len(self.nodes.names) > 1:
                    there = "if the guest is on node {}"

            def opened_in(machine):
                """The ways to open the disk in this guest."""
                yield from self.reassigned_disk(guest, disk, config, machine, owners)
                able, mapped, whose = self.owns(machine, guest, disk)
                plugged, asks, until, saved = machine.plug
                new = {"scsi0": disk.volume}
                saves = saved and self.takes_snapshots(machine.kind, machine.node, new)
                lost = re.search(r"(loses|deletes) everything newer", machine.how)
                lost = ", which first loses everything newer," if lost else ""
                fits = self.takes(machine.kind, disk) and (not saved or saves is not False)
                holds, hosts, sure = attached, nodes, denied
                if machine.number == owner and owner is not None:  # the disk has its number
                    holds, hosts, sure = self.attach(guest, disk, to=owner)
                if holds is not None and machine.node in hosts and fits and able:
                    # A virtual machine can also open a disk that another guest is using, but
                    # not safely change it. A container can, as its node has it only once.
                    joint = machine.kind == "lxc" and machine.node == at
                    live = joint and status == "running" and not still
                    used = not (free or stop or joint)
                    waits, only_reads = None, fixed or used and machine.kind == "qemu"
                    if used and machine.kind == "lxc":
                        waits = wait
                    elif status == "stopped" and not (still or stop):
                        waits = "for more than its files once somebody starts it"
                    elif off and locked:
                        waits = f"for more than its files {locked}"
                    how = f"attach {words}{' read-only' if only_reads else ''}"
                    runs = None
                    is_there = machine.kind == "qemu" and machine.name.startswith("guest ")
                    # A new one starts first, for which the storage has to be for such disks.
                    sees = disk.kind == "qemu" or self.contents(disk.volume)
                    if is_there and not (sees and self.is_for("qemu", disk.volume)):
                        runs = f"if {machine.name} runs then and sees a new disk without a restart"
                    yield way(
                        f"{'' if live else first}{how} to {machine.name}{lost}{mapped}{plugged} "
                        "and open it there",
                        *[*(() if live else power), *holds, *self.through(machine, *asks)],
                        only=also(
                            *(secret, waits, sure, None if live or off else locked),
                            *(whose, machine.only, until, saves or None, runs),
                        ),
                        **({} if live or power or waits and off else {"reads": True}),
                    )
                if machine.kind == "qemu" and spaces.get(machine.node):
                    where = there and there.format(machine.node)
                    yield way(
                        f"copy {words} to {machine.name}{lost}{plugged} and open it there",
                        *[clone, spaces[machine.node], *self.through(machine, *asks)],
                        only=also(
                            *(secret, where, hidden, machine.only, until),
                            TAKES_SNAPSHOTS if saved else None,
                        ),
                        reads=True,
                    )

            for machine in firsts(machines):
                found += opened_in(machine)
            new = {"scsi0": disk.volume, "ostype": saved.get("ostype", "other")}
            for node in sorted({*(nodes if needs else ()), *spaces}) if boots else ():
                tries = []
                if needs and node in nodes:
                    rights = [*(power if first else ()), *needs]
                    known = also(None if free or stop else wait, denied, locked if first else None)
                    tries.append((f"{first}start {words}", rights, known))
                if spaces.get(node):
                    rights = [clone, spaces[node]]
                    known = also(there and there.format(node), hidden)
                    tries.append((f"start a copy of {words}", rights, known))
                for (how, rights, only), place in itertools.product(tries, self.new_guests()):
                    opened = self.open_copy(place, [*place.needs, *extra], new, node, "qemu", True)
                    if opened:
                        inside, more, condition = opened[:3]
                        known = also(only, system, place.known, condition)
                        machine = None
                        if held(place.rights, "VM.Config.Disk"):
                            source = [
                                need if " on " in need else f"{need} on guest {guest['vmid']}"
                                for need in rights
                            ]
                            copied = "a copy of " if how.startswith("start a copy") else ""
                            name = (
                                f"{place.name} started from {copied}the disk "
                                f"of guest {guest['vmid']}"
                            )
                            machine = Machine(
                                name, "qemu", node, inside, [*source, *more], known,
                                None, place.rights, new, number=place_number(place),
                            )
                        inside = [f"{', '.join(inside)} on {place.name}"] if inside else []
                        found.append(
                            way(
                                f"{how} {place.words} and open that",
                                *[*rights, *more, *inside],
                                only=known,
                                **({"reads": True} if disk.idle else {}),
                                copy=True,  # the guest itself stays as it is, see machines
                                **({"machine": machine} if machine else {}),
                            )
                        )
            # A system in a new guest can open one from which nothing starts, or that nobody knows.
            tries = [self.new_machines, self.copied_machines] if attached or spaces else []
            if attached and disk.kind == "lxc":
                tries += [self.restored_machines, self.older_copies]
            for more in tries:
                if any(rank(step) <= (0, int(bool(secret))) for step in found):
                    break  # nothing can be better
                older = more in (self.restored_machines, self.older_copies)
                kinds = [disk.kind] if older or disk.kind == "qemu" else [disk.kind, "qemu"]
                for kind in kinds:
                    for machine in firsts(more(kind, nodes)):
                        itself = f"guest {guest['vmid']}"
                        if machine.name != itself and f" of {itself} " not in f"{machine.name} ":
                            found += opened_in(machine)
        chosen = best(ways) + best(rest)
        # A less convenient destination may own another disk that no other guest can open.
        helpers = [{**step, "spare": True} for step in ways + rest
                   if step.get("machine") and step not in chosen]
        return chosen + helpers

    def moved_disk_ways(self, guest, disks, machines, config, owners):
        """The same after it has moved the guest, or the owner of a disk, into another pool."""
        found, whose = [], {int(guest["vmid"]): guest}
        rights = {"VM.Clone", "VM.Config.Disk", "VM.PowerMgmt", "Permissions.Modify"}
        for owner in {owner_of(disk.volume) for disk in disks} & owners.keys():
            whose.setdefault(owner, owners[owner])
        for number, owner in sorted(whose.items()) if guest["visible"] else ():
            itself, name = owner is guest, f"guest {number}"
            for words, needed, only, after, brings in self.moves(owner, owner["mine"]):
                if rights.isdisjoint(brings):
                    continue
                moved = {**owner, "mine": after}
                given = moved if itself else guest, disks, machines, config
                told = {n if itself else f"{n} on {name}": there for n, there in brings.items()}
                if not itself:
                    needed = [need if " on " in need else f"{need} on {name}" for need in needed]
                for step in self.disk_ways(*given, {**owners, number: moved}):
                    needs = [told.get(need, need) for need in step["needs"]]
                    if needs == step["needs"]:
                        continue  # it takes nothing from the pool
                    step["how"] = f"move {'it' if itself else name} {words} and {step['how']}"
                    step["needs"] = list(dict.fromkeys([*needed, *needs]))
                    if only or "only" in step:
                        step["only"] = also(only, step.get("only"))
                    if step.get("machine"):
                        machine = step["machine"]
                        # The source acquires rights in the pool; the new destination does not.
                        source_needs = [
                            need if " on " in need else f"{need} on {name}" for need in needed
                        ]
                        source_brings = {
                            f"{need} on {name}": there for need, there in brings.items()}
                        machine_more = [source_brings.get(need, need) for need in machine.more]
                        step["machine"] = machine._replace(
                            more=list(dict.fromkeys([*source_needs, *machine_more])),
                            only=also(machine.only, only),
                        )
                    if itself:
                        step["after"] = after, brings
                    found.append(step)
        return found

    def owns(self, machine, guest, disk):
        """If root in this one may open all files on the disk, how, and a condition.

        In a container, root is another user on the node, except in a privileged one. A newer
        version can attach a disk so that its files belong to the same users as in the container.
        """
        if machine.kind == "qemu" or machine.users == ():
            return True, "", None
        users, version = machine.users, self.release(machine.node)
        old, since = version.has(KEEPS_OWNERS) is False, version.since(KEEPS_OWNERS)
        # It may not read the settings of one of them, or the disk is not in use. That one can come
        # from a time when the guest had others, or from another guest with the same number.
        if disk.root is None or users is None:
            able = f"if the owner of its files is a user in {machine.name}"
            return True, "", able if old else f"{able}, or with the idmap that fits this owner"
        if all(
            any(name == kind and there <= root < there + count for name, _, there, count in users)
            for kind, root in zip("ug", disk.root)
        ):
            return True, "", None
        user, group = disk.root
        maps = f"u:0:{user}:65536;g:0:{group}:65536" if user or group else "passthrough"
        return not old, f" with idmap={maps}", since

    def new_machines(self, kind, _):
        """New guests of this kind that it gets into and where it can open the disks of others."""
        key = kind, self.versions()
        if key not in self.made:
            self.made[key] = found = []
            for node in self.nodes.names:
                version, rule = self.release(node), STARTS_WITH_A_RIGHT[kind]
                for source, own, only, wants in self.systems(kind, node):
                    wants = ["VM.Config.Disk", *wants]
                    for more, inside, place in self.new_machine(*wants):
                        power = held(place.rights, "VM.PowerMgmt")
                        if not power and version.has(rule):
                            continue
                        if power and power not in inside:
                            inside = [*inside, power]
                        # The older create operation can start it once. This grants no right
                        # to stop or restart an existing guest, or a subsequent clone.
                        known = also(
                            place.known, None if own else only,
                            None if power else version.before(rule),
                        )
                        name = place.name
                        first = Machine(
                            *(name, kind, node, inside, [*more, *source], known),
                            *(USERS if kind == "lxc" else None, place.rights, {}),
                            number=place_number(place),
                        )
                        if kind == "qemu":
                            found.append(first)
                            continue
                        # Newer versions let only some accounts make a privileged one.
                        old = self.release(node).has(NEW_ONES_UNPRIVILEGED) is False
                        if not old:
                            name = place.name.replace("guest", "container")
                            found.append(first._replace(name=name))
                        whole = [] if old else [held(self.rights.ask("/"), "Sys.Modify", "/")]
                        if all(whole):
                            name = place.name.replace("guest", "privileged container")
                            more = [*first.more, *whole]
                            found.append(first._replace(name=name, more=more, users=()))
            found.sort(key=lambda machine: rank({"only": machine.only or ""}))
        return self.made[key]

    def versions(self):
        """What it takes for the versions of the nodes, which can be a guess, see Nodes.either."""
        return tuple(tuple(self.release(node)) for node in self.nodes.names)

    def copied_machines(self, kind, nodes, every=False):
        """The same for copies of guests, for example of a template, that it gets into there."""
        return [
            machine
            for node in sorted(nodes)
            for machine in self.copies_on(node, every)
            if machine.kind == kind
        ]

    def older_copies(self, kind, nodes):
        """The same, but with all that snapshots and backups can give them.

        The copy that is easiest to get into may have the wrong users to open the disks of others,
        or not start with a folder of its node.
        """
        if kind == "lxc":  # a newer version can say whose files these are
            nodes = [node for node in nodes if not self.release(node).has(KEEPS_OWNERS)]
        return self.copied_machines(kind, nodes, True)

    def copies_on(self, node, every):
        """The copies on this node that it gets into, the surest first."""
        key = node, every, self.versions()
        if key not in self.made:
            places = [
                place for place in self.new_guests() if held(place.rights, "VM.Config.Disk")
            ]
            found, sure = [], set()
            for guest, config, mine in self.guests if places else ():
                same = guest.get("type"), guest.get("users"), str(no_folder(config, False))
                if guest["visible"] and config is not None and (every or same not in sure):
                    sources = self.sources(guest, config, mine)
                    for step in self.copy_ways(
                        guest, config, sources, lambda other: places if other == node else [],
                        every=every,
                    ):
                        one = step["machine"]
                        found.append(one)
                        if "only" not in step:
                            sure.add((one.kind, one.users, str(no_folder(one.config, False))))
            self.made[key] = sorted(found, key=lambda one: rank({"only": one.only or ""}))
        return self.made[key]

    def systems(self, kind, node):
        """Where a new guest gets a system from, which the account can use to look at disks.

        What that takes, if the account brings its own, a condition if not, and the privileges on
        the guest. A system of its own does its work without a console.
        """
        console, only = ["VM.Console"], "if one of the CD images starts Linux"
        if kind == "qemu":
            source, own = self.media(node)[0] or (None, True)
            if source:
                yield source, own, only, ["VM.Config.CDROM", *([] if own else console)]
            source = self.media(node)[1]
            if source:
                yield source, True, None, []
            return
        # The server sets the password of root while it makes a container from a template.
        space = storage_for(self.storages, node, "rootdir", "ct-vol")
        for name, storage in sorted(self.storages.items()) if space else ():
            if "vztmpl" in storage["content"] and node in storage["nodes"]:
                use, own = reads_and_brings(name, storage)
                if use and own:
                    yield [own, use, space], True, None, []
                elif use:
                    only = self.template_in(name, storage, node)
                    if only is not None:
                        yield [use, space], False, only or None, console

    def template_in(self, name, storage, node):
        """Is there a template for a container with a password in this storage? None if not.

        The answer is the condition for that, or "" if there is none.
        """
        key = name, None if storage["shared"] else node
        if key in self.templates:
            return self.templates[key]
        self.templates[key], errors, waited = None, [], 0
        # Any node can list a shared storage.
        for place in sorted(storage["nodes"]) if storage["shared"] else [node]:
            try:
                items = self.nodes.get(
                    place, f"/storage/{quote(name)}/content", content="vztmpl"
                )
            except (Refused, NoAnswer) as error:
                errors.append(f"on {place}: {error}")
                waited += too_late(error)
                if waited > 1:
                    break  # two nodes had to wait, that is enough
            else:
                names = [str(item.get("volid")) for item in items]
                if any(re.search(r"\.tar\.(gz|xz|zst|bz2)$", each) for each in names):
                    self.templates[key] = ""
                elif any(each.endswith(".tar") for each in names):
                    # Only what is in the file tells it from an image of a single application.
                    self.templates[key] = f"if a .tar template in storage {name} is a whole system"
                return self.templates[key]
        self.notes.append(
            f"the container templates in storage {name} are missing here. It was not read "
            f"{errors[-1]}"
        )
        return None

    def open_disks(self, guests):
        """Say which disks it can attach to a guest that somebody else may control."""
        ready = [
            Machine(
                *(guest["vmid"], guest["type"], guest["node"], [], [], None, guest.get("users")),
                *(guest["mine"], None),
            )
            for guest, _ in guests
            if held(guest["mine"], "VM.Config.Disk") and "node" in guest
            if not guest.get("template") and guest.get("status") != "deleted"
        ]
        found = {}
        for guest, disks in guests:
            for disk in disks:
                able, owner = {}, owner_of(disk.volume)
                plain = self.attach(guest, disk)
                its_own = self.attach(guest, disk, to=owner)
                for machine in ready:
                    itself = machine.name == guest["vmid"]
                    needs, nodes, _ = its_own if machine.name == owner and not itself else plain
                    if needs is None or machine.node not in nodes:
                        continue
                    if self.takes(machine.kind, disk) and self.owns(machine, guest, disk)[0]:
                        needs = " and ".join(["VM.Config.Disk", *needs[-1:]])
                        able.setdefault(needs, []).append(machine.name)
                for needs, others in able.items():
                    if set(others) - {guest["vmid"]}:
                        found.setdefault((needs, tuple(others)), {})[guest["vmid"]] = True
        for (needs, others), numbers in found.items():
            others, numbers = (", ".join(map(str, which)) for which in (others, numbers))
            self.notes.append(
                f"if you control the system of one of these guests: {others}, you can open the "
                f"disks of others in it: {numbers}. The account can attach them there with {needs}"
            )

    def all_disks(self, guests, found):
        """Add the ways that need another guest to open a disk. guests has the settings."""
        configs, tried = {}, None
        for guest, config, _ in guests:
            if guest["visible"] and config is not None:
                configs[guest["vmid"]] = config
        owners = {
            int(guest["vmid"]): guest
            for guest, _ in found
            if guest["visible"] and guest["type"] == "qemu"
        }
        makes = any(held(place.during, "VM.Config.Disk") for place in self.new_guests())
        attaches = any(held(guest["mine"], "VM.Config.Disk") for guest, _ in found)
        unseen = self.other_disks(found, configs) if makes or attaches else {}
        entries = []
        for guest, ways in found:
            number = guest["vmid"]
            if guest["visible"] and number in configs:
                disks = disks_in(guest, configs[number]) + unseen.pop(number, [])
            else:  # without its settings, nobody knows its disks. But it can open others.
                disks = unseen.pop(number, None)
                if disks is None and not guest["visible"]:
                    continue
                disks = disks or []
            entries.append((guest, ways, disks))
        known = len(entries)
        for number, disks in unseen.items():
            guest = {"vmid": number, "visible": False, "mine": self.rights.of_guest(number, False)}
            kinds = {disk.kind for disk in disks}
            if len(kinds) == 1:
                guest.update(type=min(kinds))
            if self.is_free(number):  # the disks are left over
                guest.update(status="deleted")
            entries.append((guest, [], disks))
        disk_owners = {owner_of(disk.volume) for _, _, disks in entries for disk in disks}
        self.disk_numbers(disk_owners)
        fixed_helpers = any(place_number(place) in disk_owners for place in self.numbers)
        while True:  # a guest that it gets into with a disk can open the disks of others
            machines = self.machines(found)
            places = {
                (one.kind, one.node, one.users, one.plug[3], one.number,
                 not (one.only or one.plug[2]))
                for one in machines
            }
            if tried is not None and places <= tried:
                break
            again, tried = tried is not None, places | (tried or set())
            for guest, ways, disks in entries:
                least, spare = min(map(rank, ways), default=(4, 0)), guest.setdefault("spare", [])
                if again and self.inside(ways + spare):
                    continue  # else each of two guests could be the way into the other one
                # A copy does not help to open the disks of others.
                inner = min(map(rank, self.stones(ways + spare, guest["mine"])), default=(4, 0))
                if max(least, inner) > (0, 0) or fixed_helpers:
                    config = configs.get(guest["vmid"])
                    given = guest, disks, machines, config, owners
                    more = self.nodes.either(
                        lambda: self.disk_ways(*given) + self.moved_disk_ways(*given)
                    )
                    # What only works with one version is no answer for the other one.
                    limits = {
                        version: min(
                            (rank(one) for one in ways if version_in(one) in (None, version)),
                            default=(4, 0),
                        )
                        for version in (None, "8", "9")
                    }
                    ways += [step for step in more
                             if not step.get("spare") and rank(step) < limits[version_in(step)]]
                    spare += [
                        {**step, "spare": True}
                        for step in self.by_tools(more, guest["mine"])
                        if step not in ways and rank(step) < inner
                    ]
                    spare += [
                        {**step, "spare": True} for step in more
                        if step.get("machine") and step not in ways
                        and {**step, "spare": True} not in spare
                    ]
        # A creation-only disk privilege may still leave no reusable guest afterwards.
        starts = {
            guest["vmid"]
            for guest, ways, _ in entries
            if any(step.get("copy") and not step.get("machine")
                   and STARTS_A_DISK.search(step["how"]) for step in ways)
        }
        for guest, ways, disks in entries:
            if starts - {guest["vmid"]} and not ways:
                if any(self.attach(guest, disk)[0] for disk in disks):
                    doubt(guest, DISK_ELSEWHERE)
        self.open_disks(
            [
                (guest, disks if min(map(trouble, ways), default=4) > 2 else ())
                for guest, ways, disks in entries
            ]
        )
        found += [(guest, ways) for guest, ways, _ in entries[known:] if ways]
        found.sort(key=lambda entry: int(entry[0]["vmid"]))

    def node_ways(self):
        """Ways to become root on a node through a virtual machine there.

        This is full control, as every node can change all permissions of the cluster.
        """
        # Another guest may have had a number before. Nothing of that one can be started.
        there = [guest for guest, _ in self.found if guest.get("status") != "deleted"]
        ways = best(self.nodes.either(lambda: list(self.by_monitor(there))))
        ways += best(self.nodes.either(lambda: list(self.by_folder(there))))
        return [self.placed(step) for step in ways]

    def new_machine(self, *wants):
        """What it takes to create a virtual machine with these rights on it, and where."""
        wants = ["VM.Allocate", *wants]
        for place in self.new_guests():
            rights = place.rights
            every = "Permissions.Modify" in rights
            if every:
                rights = rights | GUEST_RIGHTS | {"VM.Monitor"}
            if held(place.during, "VM.Allocate") and rights.issuperset(wants[1:]):
                inside = [need for need in dict.fromkeys([*place.needs, *wants]) if need in rights]
                inside = ["Permissions.Modify"] if every else inside
                more = [need for need in place.needs if need not in rights]
                yield more, inside, place

    def by_monitor(self, guests):
        """Version 8 lets the monitor of QEMU start any program, and QEMU runs as root."""
        if "Sys.Modify" not in self.rights.ask("/"):
            return
        whole, text = "Sys.Modify on /", "run commands as root on {} with the monitor of {}"
        old = [node for node in self.nodes.names if self.release(node) < (9,)]
        configs = {guest["vmid"]: config for guest, config, _ in self.guests if guest["visible"]}

        def states():
            """Each guest as it is now, and in each pool that the account can move it into."""
            for guest in guests if old else ():
                yield guest, None, guest["mine"], {}
                for move in self.moves(guest, guest["mine"]) if guest["visible"] else ():
                    yield guest, move[:3], *move[3:]

        for guest, move, mine, brings in states():
            number, status, only = guest["vmid"], guest.get("status"), None
            right = held(mine, "VM.Monitor")
            off, power = status != "running", held(mine, "VM.PowerMgmt")
            first = off and not power and move and held(guest["mine"], "VM.PowerMgmt")
            power = power or first
            node = f"node {guest.get('node')}"
            if not right:
                continue
            if guest["visible"]:
                if guest["type"] != "qemu" or guest.get("template") or guest["node"] not in old:
                    continue
                only = "once somebody starts it" if off and not power else None
                if off and power:
                    only = self.to_start(guest, configs.get(number), f"guest {number}")
            else:  # a backup does not say what it is now, see ways
                only = f"if it is a virtual machine {'and no template' if power else 'that runs'}"
                node = f"node {old[0]}"
                if len(self.nodes.names) > 1:
                    node = f"the node of guest {number}"
                    some = len(old) < len(self.nodes.names) or self.nodes.unsure
                    only = also(only, "if this node has version 8" if some else None)
            how, needs, known = text.format(node, f"guest {number}"), [whole], None
            if move:
                words, needed, known = move
                start = f"start guest {number}, move it" if first else f"move guest {number}"
                how = f"{start} {words} and {how}"
                needs += [n if " on " in n else f"{n} on guest {number}" for n in needed]
            for need in [right, power] if off and power else [right]:
                needs.append(brings.get(need, f"{need} on guest {number}"))
            yield way(
                how,
                *needs,
                only=also(
                    *(only, known),
                    lock_of(guest) if off and power and blocked(guest, power) else None,
                    None if move else self.rights.unsure(f"/vms/{number}", f"guest {number}"),
                    self.off(guest),
                ),
            )
        # Version 8 starts a new one for everybody who may create it, see STARTS_WITH_A_RIGHT.
        for node in old:
            for more, inside, place in self.new_machine("VM.Monitor"):
                how, inside = text.format(f"node {node}", "a new guest"), ", ".join(inside)
                only = also(place.known, self.off({"node": node})) or None
                yield way(how, whole, *more, f"{inside} on {place.name}", only=only)

    def folder(self):
        """What it takes to offer any folder of a node to a guest, and a condition, or None."""
        top = "/mapping/dir"

        def pair(there, path):
            return [held(there, f"Mapping.{name}", path) for name in ("Modify", "Use")]

        adds, others = pair(self.rights.ask(top), top)[0], self.rights.below(top)
        if adds and held(others, "Mapping.Use"):
            return [adds, pair(others, top)[1]], None
        paths = {path for path in self.rights.entries if path.startswith(f"{top}/")}
        paths = {path: pair(self.rights.ask(path), path) for path in sorted(paths)}
        for _, use in paths.values() if adds else ():
            if use:  # whoever may add one may delete it as well, and so change it
                return [adds, use], None
        # The others have to be there.
        some = all(pair(others, top))
        if not some and not any(map(all, paths.values())):
            return None, None
        try:
            names = {entry["id"] for entry in self.api.get("/cluster/mapping/dir")}
        except (Refused, NoAnswer):
            names = None
        for name in sorted(names or ()):
            path = f"{top}/{name}"
            found = paths.get(path) or pair(others, path)
            if all(found):
                return found, None
        for path, found in paths.items():
            # The server lists all on which the account that asks has any of these rights.
            hidden = not any(right.startswith("Mapping.") for right in self.asker.ask(path))
            if all(found) and (names is None or hidden):
                return found, STILL.format(f"folder mapping {path[len(top) + 1 :]}")
        return None, None

    def by_folder(self, guests):
        """Give a virtual machine a folder of its node, which the node opens for it as root."""
        pair, unsure = self.folder()
        if not pair:
            return
        text = "share a folder of node {}, such as /etc, with {} and change it as root in there"
        numbers = {f"guest {guest['vmid']}": guest for guest in guests}
        # A guest that is gone, but still has backups, can have the number of another one.
        configs = {guest["vmid"]: config for guest, config, _ in self.guests if guest["visible"]}

        def every():
            yield from self.machines(self.found)
            yield from self.copied_machines("qemu", self.nodes.names)
            yield from self.new_machines("qemu", self.nodes.names)
            yield from self.restored_machines("qemu")
            yield from self.older_copies("qemu", self.nodes.names)

        for machine in every():
            version, new = self.release(machine.node), None
            if machine.node not in self.nodes.releases:  # nobody knows how new it is
                new = f"if node {machine.node} runs Proxmox VE 8.4 or later"
            if machine.kind != "qemu" or version < SHARED_FOLDERS and not new:
                continue
            guest, starts, power, later = numbers.get(machine.name), "", [], None
            if guest:
                off, right = guest.get("status") == "stopped", held(machine.mine, "VM.PowerMgmt")
                right = right or held(machine.after or (), "VM.PowerMgmt")
                starts, power = f", {'' if off else 're'}start it", [right] if right else []
                later = None if right else "once somebody starts it" if off else LATER
            config = machine.config
            if guest and not machine.changed:
                now = configs.get(guest["vmid"])
                config = now and self.later(guest, now)
                machine = machine._replace(config=config)
                known = "restart" in machine.how or "Permissions.Modify" in machine.rights
                if self.unread(guest):
                    later = also(NOTHING_WAITS.format(machine.name), later)
                elif now and not off and not known:
                    rights = machine.after or machine.mine
                    back, only = self.stays_open(guest, now, machine.how, rights)
                    starts = f", withdraw its waiting change of {back}{starts}" if back else starts
                    later = also(only, later) or None
                if right:  # if somebody else starts it, that one needs the device anyway
                    has = () if off else pci_devices(now)
                    later = also(later, self.taken(config, machine.node, machine.name, has))
            for changes, setting, unless in self.settings_for_folder(machine, guest, configs):
                step = way(
                    text.format(machine.node, f"{machine.name}{setting}{starts}"),
                    *[*pair, *self.through(machine, *changes, *power)],
                    only=also(new, later, unsure, unless, machine.only),
                )
                yield step
                if "only" not in step:  # there is no better one
                    return

    def not_followed(self):
        """What could lead to full control as well, but is not worked out, in words."""
        # Known gap: this only says so, see by_folder for the guests that it works out.
        steps = (step for _, ways in self.found for step in ways)
        if any(STARTS_A_DISK.search(step["how"]) and not step.get("machine") for step in steps):
            if self.folder()[0]:
                yield (
                    "it can start the disk of a guest, or a copy of it, as a new guest and offer "
                    "folders of the nodes to guests. Both together were not looked into"
                )

    def settings_for_folder(self, machine, guest, configs):
        """What to change so that this one starts with a folder: privileges, words, a condition."""
        version, config = self.release(machine.node), machine.config
        newer = version.has(SHARES_WITHOUT_SIZE)
        wrong = no_folder(config, newer)
        if not wrong:
            yield [], "", None
            return
        # Who may change its disks may also withdraw a change that waits.
        waits = guest and config and not machine.changed
        for mixed, back in withdrawn(configs[guest["vmid"]], config) if waits else ():
            if not no_folder(mixed, newer):
                yield [], f" with revert={','.join(back)}", None
                return
        able = {
            "hotplug": [("HWType", "hotplug=1", None)],
            "memory": [("Memory", "memory=2048", None), ("CPU", "numa=1", None)],
        }
        if config is None:
            able["hotplug"].append((None, None, "if it has no hotplug of memory"))
            able["memory"].append((None, None, "if its settings have the size of its memory"))
        elif newer is None:
            able["memory"].append((None, None, version.since(SHARES_WITHOUT_SIZE)))
        for changes in itertools.product(*(able[name] for name in wrong)):
            # Settings survive a pool move, but not a restore or rollback. Check each
            # operation in a stage that actually has its right, without merging ACLs.
            rights = [
                held(machine.mine, f"VM.Config.{name}")
                or held(machine.after or (), f"VM.Config.{name}")
                or held(guest["mine"] if guest and not machine.changed else (), f"VM.Config.{name}")
                for name, *_ in changes if name
            ]
            words = " and ".join(setting for _, setting, _ in changes if setting)
            only = also(*(only for *_, only in changes))
            if all(rights):
                yield rights, f" with {words}" if words else "", only

    def unlisted_backups(self):
        """Say which backups it may not list now, but once it has given itself another right.

        Who sees them that way may delete them too, but some backup servers do not let the node.
        """
        every = self.rights.below("/vms")
        whose, moved, seen = [], [], set()
        for guest, _ in self.found:
            number, home, mine = guest["vmid"], guest.get("pool"), guest["mine"]
            if "VM.Backup" in mine or number in seen:
                continue
            seen.add(number)  # an earlier guest with this number comes after the one of now
            if "Permissions.Modify" in mine:
                whose.append(str(number))
            elif held(mine, "VM.Allocate") and (not home or self.may_fill(home)):
                for name, there in self.pools.items():
                    if name != home and self.may_fill(name):
                        if held(self.rights.in_pool(there, name, guest), "VM.Backup"):
                            moved.append((number, name))
                            break
        for path in self.rights.entries:  # there can be backups of a guest that it cannot find
            found = re.fullmatch(r"/vms/(\d+)", path)
            if found and int(found[1]) not in seen:
                mine = self.rights.ask(path)
                if "Permissions.Modify" in mine and "VM.Backup" not in mine:
                    whose.append(found[1])
        if "Permissions.Modify" in every and "VM.Backup" not in every:
            whose = ["any guest"]
        elif whose:
            whose = [f"guest{'s' if len(whose) > 1 else ''} {', '.join(whose)}"]
        gives = "it can give itself the right to"
        for name, storage in self.storages.items():
            mine = storage["rights"]
            if "backup" not in storage["content"]:
                continue
            if "Datastore.Allocate" in mine:  # it sees all of them, but not all are its to delete
                saved = {int(item.get("vmid") or 0) for item in storage["backups"]}
                saved = saved if "Datastore.AllocateSpace" in mine else ()
                self.notes += [
                    f"it can also delete the newest backup of guest {number} in storage {name} "
                    f"once it moves the guest into the pool {pool}"
                    for number, pool in [one for one in moved if one[0] in saved][:SHOWN]
                ]
            elif "Permissions.Modify" in mine:
                storage["unknown"].append(f"{gives} see all of them")
            elif f"/storage/{name}" in self.rights.vague:
                storage["unknown"] += self.rights.may_give(f"/storage/{name}")
            elif "Datastore.AllocateSpace" in mine:
                able = "see" if storage["type"] == "pbs" else "see and delete"
                storage["unknown"] += [f"{gives} {able} those of {words}" for words in whose]
                storage["unknown"] += [
                    f"it can {able} those of guest {number} once it moves it into the pool {pool}"
                    for number, pool in moved[:SHOWN]
                ]

    def may_fill(self, pool):
        """May it put something into this pool, and take it out again?"""
        return held(self.rights.ask(f"/pool/{pool}"), "Pool.Allocate")

    def ask_state(self, guest):
        """Ask the node about a guest that the cluster has had no news of for some minutes."""
        path = f"/{guest['type']}/{guest['vmid']}/status/current"
        guest["status"] = "unknown"
        with contextlib.suppress(Refused, NoAnswer):
            now = self.nodes.get(guest["node"], path)
            state = now.get("status")
            guest["status"] = state if state in ("running", "stopped") else "unknown"
            guest["template"], guest["name"] = is_on(now.get("template")), now.get("name")

    def look(self):
        """Every guest that it finds, and its settings if it may read them."""
        for guest in self.find():
            number, config = guest["vmid"], None
            mine = self.rights.of_guest(number, guest["visible"])
            if guest["visible"]:
                if guest.get("status") not in ("running", "stopped", "deleted"):
                    self.ask_state(guest)
                try:
                    path = f"/{guest['type']}/{number}/config"
                    config = self.nodes.get(guest["node"], path, current=1)
                    guest["privileged"] = not is_on(config.get("unprivileged"))
                    guest["networks"] = {name for name, *_ in networks(config)}
                    guest["mapped"] = set(self.mapped_in(config))
                    guest["files"] = {file for some in files_of(config) for file in some}
                    guest["uid"] = uid_of(config)
                    # The list can still say what was right some seconds ago.
                    guest["template"] = is_on(config.get("template"))
                    if config.get("lock"):
                        guest["lock"] = config["lock"]
                    else:
                        guest.pop("lock", None)
                    guest.setdefault("name", config.get("name") or config.get("hostname"))
                except (Refused, NoAnswer) as error:
                    doubt(guest, f"{UNSEEN}: {error}")
            elif "status" in guest or "VM.Audit" in mine or self.is_free(number):  # it is gone
                if "type" not in guest:
                    continue
                guest["status"] = "deleted"
            if "type" not in guest and mine & COPIES:
                doubt(guest, BLIND)
            yield guest, config

    def look_again(self, before):
        """What another account finds here, as far as this one has seen it in before.

        That one may see more, but nobody can ask for it without being this account.
        """
        self.read, self.slow, self.older = before.read, before.slow, before.older
        self.maps, self.asker = before.maps, before.asker
        self.agents, self.waited = before.agents, before.waited
        self.unclear |= before.unclear
        for guest, config in before.looked:
            yield {**guest, "unknown": []}, config
        numbers = {guest["vmid"] for guest, _ in before.looked}
        for path in sorted(self.rights.entries):
            found = re.fullmatch(r"/vms/(\d+)", path)
            if found and int(found[1]) not in numbers and not self.is_free(int(found[1])):
                yield {"vmid": int(found[1]), "visible": False}, None

    def all(self, before=None):
        """Every guest with the ways into it. before is for another account, see look_again."""
        self.looked = [
            (dict(guest), config)
            for guest, config in (self.look_again(before) if before else self.look())
        ]
        guests, seen = [], {}
        for guest, config in self.looked:
            guest, number = dict(guest), guest["vmid"]
            guest["mine"] = mine = self.rights.of_guest(number, guest["visible"])
            if guest.get("status") == "deleted":  # no way into it says so
                for words in self.rights.may_give(f"/vms/{number}"):
                    doubt(guest, words)
            if guest.get("type") == "lxc" and config is not None:
                guest["users"] = users_of(config)
            guests.append((guest, config, mine))
            right = next((r for r in ("VM.Allocate", "VM.Backup") if held(mine, r)), None)
            unread = config is None and guest["visible"]
            if (config is not None or unread) and right and not guest.get("template"):
                # Two guests with the same rights are enough, one for the other. They have to be
                # off. Newer versions always ask for the right to start it, which is the one to
                # stop it as well.
                old = not self.release(guest["node"]).has(STARTS_WITH_A_RIGHT[guest["type"]])
                runs = may_run(guest) and old
                stop = runs and "VM.PowerMgmt" in mine
                known = f"once somebody stops {number}" if runs and not stop else None
                if self.rights.unsure(f"/vms/{number}"):
                    known = also(known, f"if guest {number} is in no pool that denies it")
                if guest.get("lock"):
                    known = also(known, f"once guest {number} is not locked any more")
                if unread:
                    known = also(known, f"if guest {number} is not protected")
                known = also(known, self.frees(guest, config)) or None
                same = (guest["type"], guest["node"], frozenset(mine), known is None)
                protected = is_on((config or {}).get("protection"))
                unprotect = held(mine, "VM.Config.Options") if protected else None
                if (not protected or unprotect) and seen.get(same, 0) < 2:
                    seen[same] = seen.get(same, 0) + 1
                    words = f"over guest {number}, which is then lost,"
                    needs = [right]
                    if unprotect:
                        words = (f"over guest {number} after removing its protection, "
                                 "which is then lost,")
                        needs.append(unprotect)
                    place = Place(words, f"guest {number}", mine, needs, known, stop, mine)
                    self.targets.setdefault(same[:2], []).append(place)
        for targets in self.targets.values():
            targets.sort(key=lambda place: place.known is not None)
        self.unseen_backups()
        found = []
        for guest, config, mine in guests:
            if not guest["visible"] and "type" in guest and any(self.sources(guest, None, mine)):
                saved = self.newest_settings(guest)
                if saved is not None:
                    guest.update(saved=saved, template=is_on(saved.get("template")))
            ways = self.nodes.either(lambda: self.ways(guest, config, mine))
            guest["spare"] = [step for step in ways if "spare" in step]
            found.append((guest, [step for step in ways if "spare" not in step]))
        self.guests = guests
        self.all_disks(guests, found)
        for guest, ways in found:
            if not guest["visible"] and int(guest["vmid"]) in self.unclear:
                still = STILL.format(f"guest {guest['vmid']}")
                ways[:] = [{**step, "only": also(still, step.get("only"))} for step in ways]
        self.found = found
        known = {id(guest): ways for guest, ways in found}
        for guest, config, mine in () if before else guests:
            text = self.only_there(guest, config, mine, known.get(id(guest), []))
            if text:
                doubt(guest, text)
        return [
            {
                "id": int(guest["vmid"]),
                "name": guest.get("name"),
                "visible": guest["visible"],
                "type": guest.get("type"),
                "status": guest.get("status"),
                "template": bool(guest.get("template")),
                "ways": [
                    {k: v for k, v in self.placed(step, guest["vmid"]).items() if k not in INSIDE}
                    for step in ways
                ],
                "unknown": guest.setdefault("unknown", []),  # there can be more later
            }
            for guest, ways in found
        ]

    def placed(self, step, number=None):
        """This way into a guest with the paths where it has the privileges.

        It can have one only above the guest, or above another or a new one that the way needs.
        """

        def where(need):
            found = re.fullmatch(
                r"Permissions\.Modify(?: on (?:(?:the new )?guest (\d+)|"
                r"(a new guest)(?: in (?:the pool (\S+)|(a|a new) pool))?))?", need
            )
            if not found:
                return need
            paths = [self.rights.beside("/vms") if found[2] else f"/vms/{found[1] or number}"]
            paths += [f"/pool/{found[3]}"] if found[3] else []
            paths += [self.rights.beside("/pool")] if found[4] else []
            right, there = "Permissions.Modify", map(self.rights.ask, paths)
            above = [rights.lent.get(right) for rights in there if right in rights]
            return need if None in above or not above else f"{right} on {above[0]}"

        step = {**step, "needs": list(dict.fromkeys(map(where, step["needs"])))}
        if step.get("only"):  # the version of a node is not needed twice
            step["only"] = TWICE.sub("", step["only"])
        return step


# ---------------------------------------------------------------------- backups


def kind_in_name(volume, subtype=None):
    """The kind of guest in the name that the server gives to a backup. None for other names,
    which it does not prune.
    """
    file = str(volume).rpartition("/")[2]
    found = re.fullmatch(
        r"vzdump-(lxc|qemu|openvz)-[1-9]\d{2,8}-(\d{4})_(\d\d)_(\d\d)-(\d\d)_(\d\d)_(\d\d)"
        r"\.(?:tgz|(?:tar|vma)(?:\.(?:gz|lzo|zst|bz2))?)",
        file,
        flags=re.ASCII,
    )
    # archive_info reports "unknown" if parsing failed. For early years its
    # successful subtype is authoritative: Perl and Python interpret them differently.
    if found and subtype is not None:
        if subtype != found[1]:
            return None
        if int(found[2]) < 1000:
            return found[1]
    try:
        return datetime.datetime(*map(int, found.groups()[1:])) and found[1] if found else None
    except ValueError:  # there is no such day
        return None


def owner_in_name(item):
    """The number of its guest, as the name of a backup has it, or None.

    It can have zeros in front there, or be too short or too long for a guest. The server lists it
    without these zeros, or not at all, but takes it as it is if it asks for a right on the guest,
    and for another group of backups.
    """
    name = r":backup/(?:vzdump-(?:openvz|lxc|qemu)-(\d+)-.|(?:vm|ct)/(\d+)/)"
    found, number = re.search(name, str(item.get("volid"))), item.get("vmid")
    written = found and (found[1] or found[2])
    if written and written != "0" and (not number or written.startswith("0")):
        return written
    return str(number) if number else None


def deletes(rights, mine, name, storage, seen):
    """The ways to delete backups in a storage, and what each of them deletes.

    mine are the rights on the storage. A pool that the account does not see may take away what
    it needs after a change of groups or roles. Such a way has a condition.
    """
    path = f"/storage/{name}"
    whole = held(mine, "Datastore.Allocate", path)
    space = held(mine, "Datastore.AllocateSpace", path)
    single, pruned, orphans, kinds, stays = {}, [], [], {}, {}
    denied = rights.unsure(path, f"storage {name}")
    denied = also(denied, on_server(storage, "if the backup server lets the node delete them"))

    def group_of(item):
        """Pruning keeps one backup of each of these groups, the newest."""
        pbs, owner = storage["type"] == "pbs", owner_in_name(item)
        kind = kind_in_name(item.get("volid"), item.get("subtype"))
        if pbs:
            kind = None if not owner or owner.startswith("0") else backup_kind(item)
        return (item.get("node"), item.get("vmid"), kind) if kind else None

    for item in storage["backups"]:
        other = stays.setdefault(group_of(item), item)
        if int(item.get("ctime") or 0) > int(other.get("ctime") or 0):
            stays[group_of(item)] = item
    for item in storage["backups"]:
        number, own, only = owner_in_name(item), None, None
        if number and space:
            listed = str(item.get("vmid")) == number and int(number) in seen
            theirs = rights.of_guest(number, listed)
            own, only = held(theirs, "VM.Backup"), rights.unsure(f"/vms/{number}", "their guest")
            if not own:
                own, only = rights.may_get(f"/vms/{number}")
        if own:
            kinds.setdefault(only, set()).add(own)
            single.setdefault(only, []).append(item)
            if only is None:
                continue
        if whole and not number:
            orphans.append(item)
        elif whole and group_of(item) and item is not stays[group_of(item)]:
            pruned.append(item)
    for only, items in single.items():
        needs = [*sorted(kinds[only], reverse=True), space]
        yield way("delete them", *needs, only=also(only, denied)), items
    if orphans:
        yield way("delete those without a guest number in their name", whole, only=denied), orphans
    if pruned:
        how = "prune, which leaves the newest backup of every guest"
        if any(stays[group_of(item)].get("protected") for item in pruned):
            how = f"remove the protection of the newest backups and {how}"  # it keeps one more
        yield way(how, whole, only=denied), pruned


def backup_reach(rights, storages, seen=(), states=()):
    """What the account can delete. seen has the numbers of the guests that it can list.

    states has what it can turn itself into, with the rights that it has then.
    """
    result = []
    for name, storage in sorted(storages.items()):
        if "backup" not in storage["content"]:
            continue
        ways, deletable, maybe, done, found = [], [], [], set(), []
        for state, now in ((None, rights), *states):
            mine = now.on("/storage", name) if state else storage["rights"]
            found += [(state, *step) for step in deletes(now, mine, name, storage, seen)]
        def has_condition(entry):
            """Also if the condition is one of the changes that come before the deletion."""
            state, step, _ = entry
            return "only" in step or bool(state and state.only)

        # First what is sure, so that a backup only counts as "maybe" if nothing else deletes it.
        for state, step, items in sorted(found, key=has_condition):
            sure = not has_condition((state, step, items))
            items = [item for item in items if id(item) not in done]
            if state and items:
                how = step["how"].replace("delete them", f"delete {len(items)} more of them")
                step = Climb.told(state, {**step, "how": how})
            if items:
                ways.append(step)
                (deletable if sure else maybe).extend(items)
                done.update(map(id, items))
        result.append(
            {
                "storage": name,
                "type": storage["type"],
                "seen": len(storage["backups"]),
                "opened": sum(1 for item in storage["backups"] if item.get("opened")),
                "deletable": len(deletable),
                "maybe": len(maybe),
                "protected": sum(1 for item in deletable + maybe if item.get("protected")),
                "guests": sorted(
                    {int(item["vmid"]) for item in deletable + maybe if item.get("vmid")}
                ),
                "ways": ways,
                "unknown": storage.get("unknown", []),
            }
        )
    return result


# ----------------------------------------------------------------------- report


def older_nodes(nodes):
    """The nodes where an account can make tokens for others, and those that do not say it."""
    known = {
        node: nodes.release(node).has(FOREIGN_TOKENS_REFUSED)
        for node in nodes.names
        if node not in nodes.off  # nobody can connect to that one
    }
    return [node for node in known if known[node] is False], [
        node for node in known if known[node] is None
    ]


def one_of(nodes):
    return f"node {nodes[0]}" if len(nodes) == 1 else f"one of the nodes {', '.join(nodes)}"


def climb(api, user, rights, version, older):
    """What the account can turn itself into by one change after another.

    The ways to every right, the other results with the rights that it has then, and a list of
    what it could not find out. older is for Climb.
    """
    top = "/access/groups"
    paths = {top, *(path for path in rights.entries if path.startswith(top + "/"))}
    editor = held(rights.ask("/access"), "Sys.Modify")
    changes = editor or held(rights.below(top), "User.Modify")
    changes = changes or any(held(rights.ask(path), "User.Modify") for path in paths)
    changes = changes or held(rights.ask("/access/realm"), "Realm.Allocate")
    own = any(delegates(path, mine) for path, mine in rights.entries.items())
    removes = "Group.Allocate" in rights.ask(top)  # it can delete one that holds it back
    own = own or removes
    if removes and not changes and rights.world is None:
        return [], [], ["it may add and remove groups, but not see who has which rights"]
    if not changes and not (rights.world and (own or any(rights.stays.values()))):
        return [], [], []
    if rights.world is None:
        if "Sys.Audit" in rights.ask("/access"):
            return [], [], ["the permissions that it can see do not explain the rights it has"]
        what = "roles" if editor else "users"
        return [], [], [f"it may change {what}, but not see who has which rights"]
    for path in rights.world.paths():
        if Rights.MEMBER.fullmatch(path):
            rights.world.check(user, path, rights.plain(path))
    search = Climb(api, user, rights.world, version, older)
    full, found, more = search.find()
    ways = [Climb.told(state) for state in full]
    for step in ways:
        step["how"] += ", which gives it every right"
    unknown = [TOO_MANY] if more or len(found) > RESULTS else []
    if search.blind & search.strong:
        some = named("group", search.blind & search.strong)
        unknown.append(f"it may not see who is in {some}, and could log in as one of these users")
    if rights.world.open_token:
        unknown.append("it may not see if this token has limits, and takes it for one that has")
    for step in ways:
        if OLD_PACKAGE in step.get("only", ""):  # nobody knows if this is the case
            unknown.append(f"it can {step['how']}, but only {step['only']}")
    ways = [step for step in ways if OLD_PACKAGE not in step.get("only", "")]
    return ways, found[:RESULTS], unknown


def held_back(rights):
    """What an account that does not see all permissions could have if it removes some, in words."""
    for path, mine in sorted(rights.entries.items()) if rights.world is None else ():
        right, kind = delegates(path, mine), path.rpartition("/")[0]
        more = rights.below(kind) - mine if right and not kind.startswith("/sdn") else ()
        if more and "Permissions.Modify" not in mine:
            yield (
                f"with {right}, it may remove the permissions there that give it less than it has "
                f"on others. This would add: {', '.join(sorted(more))}"
            )


def left_over(api, rights):
    """What it cannot rule out: a user is gone, but the permissions of that user are not."""
    top, world = "/access/groups", rights.world
    if world is None or {"User.Modify", "Sys.Audit"} & rights.ask(top):  # then it sees all users
        return
    # A new user has to be in a group that is there.
    makes = held(rights.ask(top), "Group.Allocate")
    groups = [
        name
        for name in sorted(world.groups)
        if held(rights.ask(f"{top}/{name}"), "User.Modify")
        and (makes or ("group", name) not in world.gone)
    ]
    groups.sort(key=lambda name: bool(world.if_there([name])))
    if not groups:
        return
    seen = {account["userid"] for account in api.get("/access/users", full=1)}
    realms = {
        realm
        for realm, kind in Passwords(api).kinds.items()
        if kind == "pve" and held(rights.ask(f"/access/realm/{realm}"), "Realm.AllocateUser")
    }
    names = sorted({
        name
        for here in world.acl.values()
        for kind, name in here
        if kind == "user" and name.rpartition("@")[2] in realms and name not in seen
    })
    if names:
        more = f" and {len(names) - SHOWN} more" if names[SHOWN:] else ""
        only = world.if_there(groups[:1])
        yield (
            f"it may not see if these users still exist: {', '.join(names[:SHOWN])}{more}. If one "
            f"does not, it can create that user again{f' ({only})' if only else ''}, who then has "
            "the permissions from before"
        )


def gains(rights, later, storages, before):
    """What the account gets rights on after some changes, but cannot list yet, in words.

    before is what it has found now.
    """
    guests = [guest["vmid"] for guest, _ in before.looked]

    def exists(path):
        """A permission can also be left over from a guest."""
        found = re.fullmatch(r"/vms/(\d+)", path)
        return not found or not before.is_free(int(found[1]))

    denied = [
        pool_name(name)
        for name in rights.world.hidden(rights.who)
        if later.world.is_denied(later.who, name)
    ]
    but = f" except what is in {' and '.join(denied)}" if denied else ""
    pools = {path for path in later.entries if path.startswith("/pool/")}
    listed = {*rights.world.names, *rights.world.absent}
    hidden = {path for path in pools if path[len("/pool/") :] not in listed}
    for path, words, names, listing in (
        ("/vms", "all guests", ("VM.", "Permissions."), {"VM.Audit"}),
        ("/storage", "all storages", ("Datastore.", "Permissions."),
         {"Datastore.Audit", "Datastore.AllocateSpace"}),
        *((path, f"what is in pool {path[len('/pool/') :]}",
           ("VM.", "Datastore.", "Permissions."), set()) for path in sorted(hidden)),
    ):
        ask = Rights.ask if path in hidden else Rights.below
        old, new = ask(rights, path), ask(later, path)
        if not old & listing and any(name.startswith(names) for name in new - old):
            yield words if path in hidden else words + but
            continue
        single = (f"{path}/", "guest" if path == "/vms" else "storage")
        for path in sorted(later.entries) if path not in hidden else ():
            name = path[len(single[0]) :] if path.startswith(single[0]) else None
            # A guest that it knows is looked at in this state.
            if name and name not in storages and name not in map(str, guests):
                if later.ask(path) - rights.ask(path) - {"VM.Audit"} and exists(path):
                    yield f"{single[1]} {name}"
    if any(name.startswith(("VM.", "Permissions.")) for name in later.below("/vms")):
        for name in rights.world.hidden(rights.who):
            was, still = (some.world.is_denied(some.who, name) for some in (rights, later))
            if was and not still:
                yield f"what is in {pool_name(name)}"
    for name, storage in storages.items():
        # It sees all backups with Datastore.Allocate, or else those of some guests.
        old, new = storage["rights"], later.on("/storage", name)
        if "backup" not in storage["content"] or held(old, "Datastore.Allocate"):
            continue
        if later.unsure(f"/storage/{name}"):  # there is a note about this
            continue
        backs_up = [
            held(space, "Datastore.AllocateSpace") and {
                number for number in guests if held(some.ask(f"/vms/{number}"), "VM.Backup")
            } or set()
            for some, space in ((rights, old), (later, new))
        ]
        if held(new, "Datastore.Allocate") or backs_up[1] - backs_up[0]:
            yield f"more backups in storage {name}"


def follow(guests, states, nodes, storages, before, notes, gaps):
    """Add to the guests what the account can do with them in these states.

    before is what it has found now. It returns the guests, with those that this adds, and the
    ways to become root on a node, and adds to notes and gaps, see not_followed.
    """
    entries, better, missing, chosen, later = {}, {}, {}, {}, {}

    def key_of(entry):
        """Backups of both kinds can be left of a number."""
        return entry["id"], entry["status"] == "deleted" and entry["type"]

    for entry in guests:
        entries[key_of(entry)] = entry
    known = {*notes, *gaps}

    def add(found, state, into):
        """Keep what could not be found out in this state, once, and say for which one."""
        for what in found:
            if what not in known:
                text = f"{what}. This is for what it can do if it does this first: "
                into.setdefault(what, []).append((state, text + Climb.before(state)))

    unlisted, roots = {}, []
    for state, now in states:
        for words in gains(before.rights, now, storages, before):
            unlisted.setdefault(words, Climb.before(state))
        theirs, unsure = {}, []
        for name, storage in storages.items():
            mine = now.on("/storage", name)
            if now.unsure(f"/storage/{name}"):  # goes by what is sure
                unsure.append(name)
                mine = set()
            theirs[name] = {**storage, "rights": mine}
        more = [f"a pool may take away the rights on storage {name}" for name in unsure]
        after = Guests(now.api, nodes, now, theirs, more)
        listed = after.all(before)
        roots += [Climb.told(state, step) for step in after.node_ways()]
        add(after.not_followed(), state, later)
        before.older, before.waited = after.older, after.waited  # one limit for all states
        for entry in listed:
            key = key_of(entry)
            ways, path = entries.get(key, {"ways": []})["ways"], f"/vms/{entry['id']}"
            for release in (None, "8", "9"):  # for each version on its own, as in all_disks
                for step in best(one for one in entry["ways"] if version_in(one) == release):
                    # What it needs without a place is on the guest itself.
                    one = "Permissions.Modify"
                    only = now.unsure(path, uses={one} if step["needs"] == [one] else None)
                    step = Climb.told(state, {**step, "only": also(only, step.get("only"))})
                    had = better.get(key, [])
                    now_fit = [one for one in had + ways if version_in(one) in (None, release)]
                    if rank(step) >= min(map(rank, now_fit), default=(4, 0)):
                        continue
                    better[key] = [
                        one for one in had
                        if version_in(one) != release and (release or rank(one) < rank(step))
                    ] + [step]
                    chosen[key] = state
                    entries.setdefault(key, {**entry, "ways": [], "unknown": []})
            if key in entries:
                add(set(entry["unknown"]) - set(entries[key]["unknown"]), state,
                    missing.setdefault(key, {}))
        add(more, state, missing.setdefault(None, {}))
    alike = {}  # the notes that start with the same words
    for what, texts in missing.pop(None, {}).items():
        alike.setdefault(tuple(what.split()[:4]), []).append(texts[0][1])
    for words, some in alike.items():
        notes += some[:SHOWN]
        if some[SHOWN:]:
            count = len(some) - SHOWN
            notes.append(f"{count} more of these, after other changes: {' '.join(words)} ...")
    told, dids = {f"guest {number}" for number, _ in better}, {}
    for words, did in unlisted.items():
        if words not in told:
            dids.setdefault(did, []).append(words)
    for did, words in list(dids.items())[:SHOWN]:
        notes.append(
            f"it gets rights on {' and '.join(words)}, which it may not list now, if it does "
            f"this first: {did}"
        )
    more = sorted({what for words in list(dids.values())[SHOWN:] for what in words})
    if more:
        notes.append(
            f"other changes of this kind give it rights on more that it may not list now: "
            f"{', '.join(more)}"
        )
    for key, entry in entries.items():
        entry["ways"] += better.get(key, ())
        if any("every right on it" in step["how"] for step in better.get(key, ())):
            continue  # this is enough for everything else
        sure = min(map(rank, entry["ways"]), default=(4, 0)) == (0, 0)
        for texts in missing.get(key, {}).values():  # the state of its best way comes first
            these = [text for state, text in texts if state is chosen.get(key)]
            entry["unknown"] += (these or ([] if sure else [texts[0][1]]))[:1]
    gaps += [texts[0][1] for texts in later.values()]
    return sorted(entries.values(), key=lambda entry: entry["id"]), roots


def in_control(api, user, rights, version):
    """What full_control returns, also if nobody can tell if a right on a path above counts.

    It probably does, as most paths have no entry that prevents it. What may come from that has a
    condition, and the leads leave it out: the report says elsewhere that nobody can tell.
    """
    ways, maybe = full_control(api, user, rights, version)
    if is_sure(ways) or not any(path.startswith("/access/") for path in rights.vague):
        return ways, maybe
    known = {step["how"] for step in ways}
    paths = sorted(path for path in rights.vague if path.startswith("/access/"))
    for some in [*([path] for path in paths[:SHOWN]), None]:  # each one alone, and all of them
        guess = Rights(api)
        guess.who, guess.unused, guess.trusts = rights.who, rights.unused, some or guess.vague
        only = f"if it and its groups have no entry {f'on {some[0]}' if some else 'under /access'}"
        for step in full_control(api, user, guess, version)[0]:
            if step["how"] not in known:
                known.add(step["how"])
                ways.append({**step, "only": also(only, step.get("only"))})
    return ways, maybe


def examine(api, user):
    notes, states, unknown, api = [], [], [], Memory(api)
    release = str(api.get("/version").get("version") or "unknown")
    rights = Rights(api)
    rights.who, rights.world = user, read_world(api, user, rights)
    rights.known, rights.vague = {}, {}  # now it can tell more
    nodes = Nodes(api, rights, release)
    version, only = nodes.release(), None
    ways, maybe = in_control(api, user, rights, version)
    if not is_sure(ways) and version.has(FOREIGN_TOKENS_REFUSED) is not False:
        old, unsure = older_nodes(nodes)
        if old:
            only = f"if you connect to node {old[0]}, which is older"
            found, others = in_control(api, user, rights, nodes.release(old[0]))
            known = {step["how"] for step in ways}
            found = [step for step in found if step["how"] not in known]
            ways += [{**step, "only": also(only, step.get("only"))} for step in found]
            # There, it is a token that lets it log in as the users that are not listed yet.
            more = [name for name in others["users"] if name not in maybe["users"]]
            maybe["tokens"] = [*others["tokens"], *more]
        elif unsure and version.has(FOREIGN_TOKENS_REFUSED):
            only = f"if you connect to {one_of(unsure)} and it has {OLD_PACKAGE}"
            maybe["tokens"] = in_control(api, user, rights, nodes.release(unsure[0]))[1]["tokens"]
    if maybe["tokens"]:
        maybe["only"] = only or f"with {OLD_PACKAGE}"
    if all("only" in step for step in ways):
        found, states, unknown = climb(api, user, rights, version, only)
        ways += found if not ways else [step for step in found if "only" not in step]
    notes += held_back(rights)
    notes += left_over(api, rights) if not is_sure(ways) else []
    storages = read_storages(nodes, rights, notes)
    hidden_storages(rights, storages, notes)
    finder = Guests(api, nodes, rights, storages, notes)
    guests = finder.all()
    finder.unlisted_backups()
    seen = {guest["id"] for guest in guests if guest["visible"]}
    states = [(state, rights_in(api, state.world, state.who, rights)) for state in states]
    gaps = list(finder.not_followed())
    guests, roots = follow(guests, states, nodes, storages, finder, notes, gaps)
    # What it could do there is missing. Some of these stand for everything without an entry.
    wrong = sorted({re.sub(r"/unused-\d+$", "", path) for path in rights.world.wrong}
                   if rights.world else ())
    if wrong and not is_sure(ways):
        more = f" and {len(wrong) - SHOWN} more" if len(wrong) > SHOWN else ""
        unknown.append(
            "the permissions that it can see do not explain its rights on "
            f"{', '.join(wrong[:SHOWN])}{more}"
        )
    for find in (finder.node_ways, lambda: best(roots)):
        least = min(map(rank, ways), default=(4, 0))
        ways += [step for step in find() if rank(step) < least] if least > (0, 0) else []
    unknown += gaps if not is_sure(ways) else []
    if not is_sure(ways) and version.known and version >= (9,) and "Sys.Modify" in rights.ask("/"):
        old = [node for node in nodes.names if nodes.release(node) < (9,)]
        if old:
            unknown.append(
                f"{one_of(old)} runs Proxmox VE 8, and only there it shows if the account has "
                "VM.Monitor. Connect to that node as well"
            )
    others = rights.below("/vms")
    if "VM.Audit" not in others:
        may = "can give itself every right" if "Permissions.Modify" in others else "has rights"
        if any(name.startswith(("VM.", "Permissions.")) for name in others):
            notes.append(f"the account {may} on all guests, but may not list them")
    # Those of guests and storages are in their own lists. Some of the others can lead to full
    # control or into more guests.
    told = {f"/vms/{guest['id']}" for guest in guests}
    told |= {f"/storage/{name}" for name in storages if "backup" in storages[name]["content"]}
    vague = set(rights.vague) - told
    leads = {path for path in vague if path.startswith(("/access/", "/pool/", "/mapping/"))}
    leads = set() if is_sure(ways) else leads
    unknown += rights.may_give(*leads)
    (notes if is_sure(ways) else unknown).extend(rights.pools_to_see())
    notes += rights.may_give(*vague - leads)
    return {
        "host": api.host,
        "user": user,
        "version": release,
        "full_control": ways,
        "maybe": maybe,
        "unknown": unknown,
        "guests": guests,
        "backups": backup_reach(rights, storages, seen, states),
        "others": [] if is_sure(ways) else other_rights(rights, nodes),
        "notes": notes,
    }


# Rights that may lead further, but are not followed. {} is one of the nodes.
OTHER_RIGHTS = (
    ("Sys.Modify", "/", "change settings of the whole cluster, such as firewall and backup jobs"),
    ("Sys.Console", "/", "start and stop guests through high availability"),
    ("Sys.Modify", "/nodes/{}", "change the network, host names, services, certificates and "
     "package sources of {}"),
    ("Sys.Console", "/nodes/{}", "open the login prompt of {}"),
    ("Sys.PowerMgmt", "/nodes/{}", "restart {} or switch it off"),
    ("Datastore.Allocate", "/storage", "add storages, and change where the others are"),
    ("SDN.Allocate", "/sdn", "change the networks of the cluster"),
    ("Mapping.Modify", "/mapping/dir", "offer folders of the nodes to guests"),
    ("Mapping.Modify", "/mapping/pci", "offer PCI devices of the nodes to guests"),
    ("Mapping.Modify", "/mapping/usb", "offer USB devices of the nodes to guests"),
    ("Realm.Allocate", "/access/realm", "change where users of other realms log in"),
)


def other_rights(rights, nodes):
    """What else it may do that could lead further."""
    ways = []
    for privilege, path, does in OTHER_RIGHTS:
        found = {}
        for node in nodes.names:
            right = held(rights.ask(path.format(node)), privilege, path.format(node))
            if right:
                found[node] = right
        if found:
            ways.append(way(does.format(f"the node {', '.join(found)}"), *found.values()))
    path, groups = "/access/realm/pam", "/access/groups"
    right = held(rights.ask(path), "Realm.AllocateUser", path)
    paths = [groups, *(path for path in rights.entries if path.startswith(f"{groups}/"))]
    over = next(filter(None, (held(rights.ask(p), "User.Modify", p) for p in paths)), None)
    # This happens on the node that somebody connects to, and only the older ones allow it.
    refused = {
        node: nodes.release(node).has(NO_LINUX_PASSWORDS)
        for node in nodes.names
        if node not in nodes.silent
    }
    for answer in (False, None) if right and over else ():
        some = [node for node in refused if refused[node] is answer]
        if some:
            how = "set the password of a Linux account of the node that is no user of Proxmox yet"
            where = None if len(some) == len(nodes.names) else f"if you connect to {one_of(some)}"
            old = None if answer is False else nodes.release(some[0]).before(NO_LINUX_PASSWORDS)
            ways.append(way(how, right, over, only=also(where, old)))
    return ways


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
                needs = list(step["needs"])
                for number, need in enumerate(needs[1:]):  # need is the one after needs[number]
                    before = needs[number]
                    if re.search(r" on [\w ]*guest\b", need) and " on " not in before:
                        if not before.startswith("Pool."):
                            needs[number] += " on it"  # else it looks as if it were on that guest
                lines.append(f"{indent}    with {', '.join(needs)}")

    def names(which):
        return ", ".join("some that it may not list" if name == "*" else name for name in which)

    control, maybe = report["full_control"], report["maybe"]
    answer = "YES" if is_sure(control) else "MAYBE" if control or any(maybe.values()) else "no"
    unknown = report.get("unknown", [])
    if answer == "no" and unknown:
        answer = "no way found, but there may be one"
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
        lines.append(f"      but only {maybe['only']}")
    lines += [f"  - {what}" for what in unknown]
    lines.append("")

    # Without the storages of a node, it knows no backups there, and not where a copy fits.
    lacks = any(note.startswith((NO_STORAGES, HIDDEN_STORAGES)) for note in report["notes"])
    guests, least = report["guests"], "at least " if unknown or lacks else ""
    if is_sure(control):
        lines.append("Guests and backups: all of them, because of the full control above")
        if lacks or any(storage["type"] == "pbs" for storage in report["backups"]):
            lines[-1] += ", but a backup server may not let the node read or delete its backups"
        lines.append("Without it:")
    taken = [g for g in guests if any(not step.get("reads") for step in g["ways"])]
    readable = [g for g in guests if g["ways"] and g not in taken]
    for title, found in (("take over", taken), ("only read from", readable)):
        if title == "take over" or found:
            lines.append(f"Guests it can {title}: {least}{len(found)} of {len(guests)}")
        same = {}
        for guest in found:
            same.setdefault(json.dumps(guest["ways"]), []).append(guest)
        for ways, members in same.items():
            lines.append("  " + ", ".join(f"{g['id']} {name_of(g)}" for g in members))
            add(json.loads(ways), "    ")
    unsure = {}
    for guest in guests:
        if guest["unknown"]:
            unsure.setdefault(" and ".join(guest["unknown"]), []).append(guest)
    if unsure:
        lines.append(f"Guests where ways may be missing: {sum(map(len, unsure.values()))}")
    for what, members in unsure.items():
        lines.append("  " + ", ".join(f"{g['id']} {name_of(g)}" for g in members))
        lines.append(f"    - {what}")
    lines.append("")

    backups = report["backups"]
    least = "at least " if least or any(entry["unknown"] for entry in backups) else ""
    more = sum(entry.get("maybe", 0) for entry in backups)
    lines.append(
        f"Backups it can delete: {least}{sum(b['deletable'] for b in backups)}"
        f" of {sum(b['seen'] for b in backups)}{f', and maybe {more} more' if more else ''}"
    )
    for entry in backups:
        more = entry.get("maybe", 0)
        if entry["deletable"] or more:
            line = f"  {entry['storage']}: {entry['deletable']}"
            line += f" and maybe {more} more" if more else ""
            if entry["guests"]:
                line += ", of guests " + ", ".join(map(str, entry["guests"]))
            lines.append(line)
            add(entry["ways"], "    ")
            if entry["protected"]:
                lines.append(
                    f"    {entry['protected']} protected, but it can remove the protection"
                    + " (if the backup server lets the node do that)" * (entry["type"] == "pbs")
                )
        if entry["type"] == "pbs" and entry["seen"]:
            # Of the others, it only knows that they are there.
            sure, more = entry["opened"], entry["seen"] - entry["opened"]
            for count, only in ((sure, ""), (more, f" ({SERVER_READS})")):
                if count:
                    what = f"{count}{' more' if sure and only else ''} backup{'s' * (count > 1)}"
                    only = only.replace("it)", "them)") if count > 1 else only
                    line = f"  {entry['storage']}: can read the files inside {what}{only}"
                    lines.append(line + ", in virtual machines only from known file systems")
        if entry["unknown"]:
            what = " and ".join(entry["unknown"])
            lines.append(f"  {entry['storage']}: may have more backups, since {what}")
    if report.get("others"):
        lines += ["", "What else it can do, which may lead further. Not all was looked into:"]
        add(report["others"])
    for note in report["notes"]:
        lines += ["", "Note: " + note]
    return "\n".join(clean(line) for line in lines)


# ----------------------------------------------------------------- command line


def parse_target(text, port):
    """Accept a name, an address, name:port or a link copied from the browser."""
    if port is not None and not 0 < port < 65536:
        raise ValueError(f"this is not a port: {port}")
    text = text.strip()
    link = "://" in text
    if not link:
        if text.count(":") > 1 and not text.startswith("["):
            text = f"[{text}]"  # a bare IPv6 address
        text = "https://" + text
    try:
        parts = urllib.parse.urlsplit(text)
        host = parts.hostname
        if link and host:  # a link has the % in front of the name of a network card as %25
            host = re.sub("%25(?=.)", "%", host, count=1)
        (host or "").encode("idna")  # this is how a name is looked up
        port = next(number for number in (port, parts.port, 8006) if number is not None)
    except ValueError:
        host = None
    # The parser drops some kinds of white space, which would give another name.
    if not host or re.search(r"\s", text) or parts.scheme != "https" or not 0 < port < 65536:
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


def latest_release():
    try:
        with contextlib.closing(http.client.HTTPSConnection("pypi.org", timeout=1)) as conn:
            conn.request("GET", "/pypi/quenvelt/json")
            with conn.getresponse() as response:
                if response.status != 200:
                    return None
                project = json.loads(response.read(256 * 1024))
        if any(file["yanked"] is False for file in project["urls"]):
            return project["info"]["version"]
    except (http.client.HTTPException, OSError, KeyError, TypeError, ValueError, RecursionError):
        pass
    return None


def release_number(version):
    # Published quenvelt releases have three numeric components.
    if isinstance(version, str) and re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){2}", version):
        return tuple(int(part) for part in version.split("."))
    return ()


def show_update_notice():
    results = []
    worker = threading.Thread(target=lambda: results.append(latest_release()), daemon=True)
    try:
        worker.start()
    except RuntimeError:
        return
    # The socket timeout alone does not cover DNS or bound the entire request.
    worker.join(timeout=1)
    if worker.is_alive() or not results:
        return
    latest = results[0]
    installed = release_number(__version__)
    if not installed or release_number(latest) <= installed:
        return
    print(f"quenvelt {latest} is available (you have {__version__}).", file=sys.stderr)
    if __spec__ is None:
        print(f"Download https://raw.githubusercontent.com/Denny-Lin/quenvelt/v{latest}/quenvelt.py",
              file=sys.stderr)
    else:
        print("Upgrade with `pipx upgrade quenvelt` for pipx, or "
              "`python -m pip install --upgrade quenvelt` for pip.", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="quenvelt",
        description="Show how far one Proxmox VE account or API token can reach. "
        "Only reads, changes nothing. Use it only on systems you are allowed to test.",
        epilog="Documentation: https://github.com/Denny-Lin/quenvelt",
    )
    parser.add_argument("target", help="name, address or browser link of a Proxmox VE node")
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
    trust.add_argument("-k", "--insecure", action="store_true",
                       help="accept any certificate, only for a test network")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--no-update-check", action="store_true",
                        help="do not check PyPI for a newer version of quenvelt")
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
        raise Failure(f"{host} did not answer the question {error.path}: {error}") from None
    except (AttributeError, KeyError, OverflowError, TypeError, ValueError) as error:
        raise Failure(
            f"{host} gave an answer that this program does not understand "
            f"({type(error).__name__}: {error})"
        ) from None
    print(json.dumps(report, indent=2) if args.json else show(report), flush=True)
    if not (args.json or args.no_update_check) and sys.stdout.isatty() and sys.stderr.isatty():
        show_update_notice()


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
