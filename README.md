# quenvelt

**Show how far one Proxmox VE account or API token can reach.** For Proxmox VE 8 and 9.

A backup job, a monitoring script or a helpdesk account on Proxmox VE often has more rights than
its owner thinks. `quenvelt` logs in with one account, reads the permissions and says what
somebody who holds that account could do:

- get full control of Proxmox, and how
- take over guests, which ones and how
- delete backups, also the protected ones

It names the privileges behind every answer, so you know what to use in a report, or what to
take away. It only reads. Apart from the login it sends nothing but GET requests.

```
$ python3 quenvelt.py 10.0.0.5 -u support@pve -k
Password of support@pve:
support@pve on 10.0.0.5 (Proxmox VE 9.3.1)

Full control of Proxmox: no

Guests it can take over: 4 of 5
  100 files, 102 secret
    - write any file as root or SYSTEM with the guest agent (if the agent runs in the guest and allows it)
        with VM.GuestAgent.FileWrite
    - read any file with the guest agent (if the agent runs in the guest and allows it)
        with VM.GuestAgent.FileRead
    - set a new password or SSH key with cloud-init and restart it
        with VM.Config.Cloudinit, VM.PowerMgmt
    - start it from another CD and open its disk (if its disk is not encrypted and one of the CD images starts a system)
        with VM.Config.CDROM, VM.PowerMgmt, VM.Console, Datastore.Audit on /storage/local
    - restart it and start a root shell from its boot menu (if neither its boot menu nor its disk has a password)
        with VM.Console, VM.PowerMgmt
  101 dc01
    - start it from another CD and open its disk (if its disk is not encrypted and one of the CD images starts a system)
        with VM.Config.CDROM, VM.PowerMgmt, VM.Console, Datastore.Audit on /storage/local
    - restart it and start a root shell from its boot menu (if neither its boot menu nor its disk has a password)
        with VM.Console, VM.PowerMgmt
    - add a cloud-init drive, set a new password or SSH key with cloud-init and restart it (if cloud-init is installed in it)
        with VM.Config.Cloudinit, VM.Config.CDROM, VM.PowerMgmt
  201 old
    - back it up and restore it over itself with a new root password
        with VM.Backup, VM.PowerMgmt, VM.Console, Datastore.AllocateSpace on /storage/local, Datastore.AllocateSpace on /storage/disks

Backups it can delete: 5 of 5
  nightly: 4, of guests 100, 101, 200
    - delete them
        with VM.Backup, Datastore.AllocateSpace on /storage/nightly
    1 protected, but it can remove the protection
  vault: 1, of guests 200
    - delete them
        with VM.Backup, Datastore.AllocateSpace on /storage/vault
    the Proxmox Backup Server has its own rules and may refuse
  vault: can read the files inside 1 backup
```

## Status

This is an early version with known gaps. If it finds nothing, that only means that `quenvelt`
did not find a way. It is no proof that the account is harmless.

- **It misses some ways.** Known gaps are in how it judges disks, snapshots, roles and login
  realms. So the real reach of an account can be larger than the report says.
- **It can be slow with many pools.** If the account may manage pools, a server with hundreds of
  guests and about 100 pools can take more than ten minutes.
- **The tests on real servers are not finished.** They ran on single nodes with Proxmox VE 8.4 and
  9.3, not on a cluster. The last run was stopped before its end, and some of its results did not
  match what the tests expect.

See also [what it does not tell you](#what-it-does-not-tell-you).

## Install

You need Python 3.9 or later, and nothing else.

```
git clone https://github.com/Denny-Lin/quenvelt.git
cd quenvelt
python3 quenvelt.py --help
```

It is a single file, so you do not have to install it. If you want the command `quenvelt`, run
`pipx install .` in this folder, or `python3 -m pip install .` in a virtual environment.

## Use

```
quenvelt TARGET -u USER [-p PASSWORD]
```

Without installing it, write `python3 quenvelt.py` instead of `quenvelt`.

`TARGET` is the name or address of any node of the cluster. `USER` is an account with its
realm, such as `bob@pve` or `bob@pam`, or the full name of an API token, such as
`'bob@pve!backup'`. Keep the single quotes: most shells treat `!` as something special.

| Option | Meaning |
|---|---|
| `-p` | password, or secret of the token. If you leave it out, `quenvelt` asks for it. With `-p` it ends up in the history of your shell, and other users of your computer can see it while the program runs |
| `-P` | port, if it is not 8006 |
| `--fingerprint` | accept only the certificate with this SHA-256 fingerprint. Proxmox makes its own certificate, which your computer does not trust. The node shows the fingerprint under System, Certificates |
| `-k` | accept any certificate |
| `--json` | print the result as JSON |

Nothing is sent before the certificate is accepted. If it is not trusted, `quenvelt` stops and
shows the fingerprint that it found.

If the account has a second factor, `quenvelt` asks for the code of the authenticator app. Other
kinds of second factor do not work yet. An account from an OpenID Connect realm has no password
that works here, so use an API token of it.

Exit code: 0 done, 1 error, 2 wrong usage, 130 stopped with Ctrl-C.

Use it only on systems that you own or are allowed to test. The login and the requests show up
in the log of the node.

## What it looks for

**Full control**

| Way | Privileges |
|---|---|
| give itself any role | `Permissions.Modify` on `/` |
| put every right into its own role | `Sys.Modify` on `/access`, and a role on `/` that is not a built-in one. An account with `Sys.Modify` on `/` has both, if it is propagated |
| join a group that can do everything | `User.Modify` on this group and on a group that it is in, or on `/access/groups` |
| create a user in such a group | `User.Modify` on the group and `Realm.AllocateUser` on a realm of the type `pve` |
| set a new password for a user who can do everything | `User.Modify` on a group of the user or on `/access/groups`, and `Realm.AllocateUser` on a realm of the type `pve`. Not with a token |
| make an API token for `root@pam` or another user who can do everything | `User.Modify` on a group of the user or on `/access/groups`, on Proxmox VE 8 and on 9 before libpve-access-control 9.2.1 |

An account that has `Permissions.Modify` on one of these paths can give itself the privileges
that it needs there, so this counts as well. With `Sys.Modify` on `/access`, an account can change
every role that is not a built-in one. So this counts too, if the account, the group or the other
user has such a role there. It is enough if the group or the other user has `Sys.Modify`.

An account needs `Sys.Audit` on `/access` to see what groups and other users may do. Without it
the answer can be `MAYBE`, with the names of the groups and users that it can take over.

**Guests**

| Way | Privileges |
|---|---|
| give itself every right on the guest | `Permissions.Modify` on it or on `/vms` |
| run commands or set a password with the guest agent | `VM.GuestAgent.Unrestricted`, on Proxmox VE 8 `VM.Monitor`. If the agent is off, also `VM.Config.Options`, and `VM.PowerMgmt` to restart the guest, or it works after the next restart |
| write or read files with the guest agent, on Proxmox VE 9 | `VM.GuestAgent.FileWrite` or `VM.GuestAgent.FileRead`, and the same if the agent is off |
| set a new password or SSH key with cloud-init | `VM.Config.Cloudinit`. Before qemu-server 9.2.11, `VM.Config.Network` is enough. If the guest has no cloud-init drive, `VM.Config.CDROM` to add one. `VM.PowerMgmt` to restart the guest, or it works after the next restart |
| start a virtual machine from another CD | `VM.Config.CDROM`, `VM.PowerMgmt`, `VM.Console`, and `Datastore.Audit` or `Datastore.AllocateSpace` on a storage with a CD image. With `Datastore.AllocateTemplate` as well, it can bring its own |
| start a virtual machine from a CD image that works without a console | `VM.Config.CDROM`, `VM.Config.Disk` for the boot order, and `Datastore.AllocateTemplate` with one of the two rights above on a storage for CD images. `VM.PowerMgmt` to restart the guest, or it works after the next restart |
| restart a virtual machine and start a root shell from its boot menu | `VM.Console` and `VM.PowerMgmt`. Works on many Linux guests, because few boot menus have a password. `VM.Console` alone is enough if the guest restarts on Ctrl+Alt+Del |
| turn the console of a container into a root shell | `VM.Console`, `VM.Config.Options` and `VM.PowerMgmt` |
| give a container another start command, which runs as root | `VM.Config.Options` and `VM.PowerMgmt`, on Proxmox VE 9 since pve-container 6.0.15 |
| move the guest into a pool where the account may do more | `VM.Allocate` on the guest, and `Pool.Allocate` on this pool and on the one that the guest is in. With `Pool.Allocate` on `/pool` it can make a new pool for this |
| restore a container over itself with a new root password | `VM.Backup` or `VM.Allocate`, `VM.PowerMgmt` and `VM.Console`, only on Proxmox VE 9. Without `VM.Console` it can set an SSH key instead, if the container keeps its network. This deletes its snapshots and everything that is not in the backup |
| migrate the guest to a Proxmox VE that you control | `VM.Migrate`, and `VM.Config.CDROM` to take out a CD first. On Proxmox VE 9 also `VM.Audit` and `VM.Config.Disk`, since qemu-server 9.2.13 and pve-container 6.1.15, and `VM.Config.Cloudinit` if cloud-init sets a password. Not for templates and their linked clones, and not for guests that have snapshots, replication, high availability, devices or folders of the node, or settings that only root may change, such as `args`, a hook script, or a feature of a container other than nesting |
| copy the guest and open the copy | `VM.Clone`, or `VM.Backup`, on the guest |
| open an existing backup as a new guest, also of a guest that is deleted | `VM.Backup` on the old guest, or `Datastore.Allocate` on the storage with the backup |
| restore a backup over another guest that the account controls, whose data is then lost | the same, and `VM.Allocate` or `VM.Backup` on that guest |
| restore a backup over the same guest, which puts it into a pool where the account may do more | `VM.Backup` or `VM.Allocate` on the guest, on Proxmox VE 8 `VM.Allocate` on the pool is enough. The guest must not be protected, and must be in no pool or in one that comes later in the alphabet. `VM.PowerMgmt` to stop it if it runs. This deletes its snapshots, and all disks of a container that are not in the backup |

Proxmox VE asks for no right on a backup that goes back to its old number, so the name of the
backup is enough. It has the number of the guest and the time of the backup in it, and the log of
the backup job shows it. This also works for guests that are deleted, unless the option `next-id`
of the datacenter forbids using a number again. A note says so if the account can use it.

If the account can only attach the disk of a virtual machine to another one, this is a note too,
because the tool cannot know whether you control the system of that one. Accounts that make the
volumes of Kubernetes often can. This takes `VM.Config.Disk` on the other one, and
`Datastore.Allocate` on the storage of the disk or `Datastore.Audit` there and `VM.Config.Disk` on
the first one.

Some ways work after the next restart of the guest. An account that can make a backup of it does
not have to wait for that, because a backup in the mode `stop` restarts a running guest. The
answer then says so and names `VM.Backup` and the right on the storage instead of
`VM.PowerMgmt`. This does not work if the guest is in high availability. A guest that is off has
to be started for most ways, with `VM.PowerMgmt` or by somebody else.

The last four and a restore of a container over itself also need:

- `Datastore.AllocateSpace` on a storage for the disks. Also on the one with the backup, unless the
  account has `Datastore.Allocate` there or restores the backup to its old number
- for a clone of a running container, `VM.PowerMgmt` to stop it, or `VM.Snapshot`. For a clone of a
  virtual machine, `Datastore.AllocateSpace` on the storage that is set for its memory, and
  `Sys.Console` on `/` if it uses the CD drive of the node
- `SDN.Use` on every network of the guest. With `VM.Config.Network` on the copy, a restore can
  also leave the network out, or on Proxmox VE 8 use another one. For a guest that it restores
  over itself, this right on the old guest is enough
- for a new guest, `VM.Allocate` and whatever opens it, on `/vms` or in a pool. `VM.PowerMgmt` to
  start it, but not for a restore on Proxmox VE 8, unless the copy then needs another CD or a
  cloud-init drive. The backup of a template of a container becomes a template again, so this also
  needs `VM.Clone` and always `VM.PowerMgmt`
- `Mapping.Use` on every mapped device of the guest, and for a clone also on its CPU model if the
  cluster has its own. With `VM.Config.HWType` on the copy, a restore can replace USB devices and
  the random number generator of the node
- `VM.Config.Disk` on the copy of a container that uses folders of the node, to leave them out

`without mp0` after a way means that the backup does not have this disk. Mount points of
containers are left out unless somebody ticked "Backup" for them.

If you try a restore: a container needs `unprivileged=1` if the backup is of one that is not
unprivileged. Over a guest you need `force=1`, and over another one on current versions also
`allow-identity-mismatch=1`. To leave the network out, give the guest a network card without a
bridge, such as `net0=name=eth0` for a container and `net0=virtio` for a virtual machine. A
container does not start with such a card. With `unique=1`, Proxmox VE puts the old card back, so
it starts. Without `unique=1`, or on a node that does not have the old bridge, delete the card first.

A guest that it can only read files from, with `VM.GuestAgent.FileRead`, is in a list of its own.

**Backups**

| Way | Privileges |
|---|---|
| delete a backup | `VM.Backup` on the guest and `Datastore.AllocateSpace` on the storage |
| delete all but the newest backup of every guest, and those that belong to no guest | `Datastore.Allocate` on the storage |

Both also allow it to remove the protection of a protected backup, and to read single files out
of the backups in a Proxmox Backup Server storage.

## JSON

`--json` prints an object with these fields:

| Field | Content |
|---|---|
| `host`, `user`, `version` | what was asked, as which account, and the version of Proxmox VE |
| `full_control` | list of ways to full control. Empty if there is none |
| `maybe` | `groups` that it can put a user into and `users` that it can log in as, if it may not see what they are allowed to do, and users that it can make `tokens` for if libpve-access-control is older than 9.2.1. `*` stands for names that it may not list |
| `guests` | list with `id`, `name`, `type`, `status`, `template` and `ways`. `visible` is false if the server does not list the guest for this account. `status` is `deleted` if only backups are left |
| `backups` | list with one entry for each storage: `storage`, its `type`, how many backups are `seen`, `deletable` and of these `protected`, the numbers of their `guests`, and `ways` |
| `notes` | what else you should know, such as what could not be read, so that something may be missing |

A way has `how`, `needs` (the privileges) and, if something else has to be true, `only`. With
`"reads": true` it only reads files, and the guest does not count as taken over.

## What it does not tell you

`no` means that none of the ways above was found, not that the account is harmless. If there are
several ways to a copy of a guest, it names only one. So after you took away a privilege, run it
again.

- Whether a way works in the end. It reads permissions and settings and does not try them.
  The guest agent may not run, the disk may be encrypted, a user may have a second factor.
  Words in brackets after a way say what else has to be true.
  The agent of Red Hat Enterprise Linux and its relatives allows setting a password, but no
  commands and files, unless somebody changed that.
- What a limited token may do with a new guest in a pool, if it only has some of the rights
  through `/vms` and its user only has them through the pool, or the other way round.
- Holes in old versions of Proxmox VE. It knows the rules of version 8.4 and 9.3. Where a rule
  changed during version 9, it names the package that has to be older or newer, or it goes by the
  stricter rule.
  It takes the version of the node that you name for all nodes of the cluster.
- Changes that wait for the next restart of a guest. It goes by the settings that are in force.
- Older backups of a guest. It goes by the settings in the newest one of each storage. If it
  cannot read this one, it takes the settings that the guest has now, and says so.
- What the backup server allows. It has permissions of its own.
- Rights that a `NoAccess` on `/vms` or on a single VLAN takes away again. Proxmox VE does not say
  so in the permissions, and the rights of a pool then do not count.
- What the account may still do with a guest that has an entry of its own in the permissions, or
  that it gives one, after it moved the guest out of its pool. The way through another pool may
  then be missing.
- All that follows from `Permissions.Modify` on `/vms` or `/access`, or from `Sys.Modify` on
  `/access`, if it is not propagated and the account has other rights further down, such as on a
  guest in a pool. If it has `NoAccess` there, Proxmox VE does not say so, and the answer can be
  wrong.
- What it can do with guests and backups after it changed a role, if it has `Sys.Modify` on
  `/access` but no role on `/` that it can change.
- Several of these ways one after the other, such as moving a guest into another pool and then
  restoring a backup over it, or joining two groups of which one may change the role of the other.
- That a role has the same privileges as a built-in one, but can be changed, if the account has
  no `Sys.Audit` on `/access`.
- That a token has no limits, if it may not read its own settings and has no `Sys.Audit` on
  `/access`. It then takes the token for a limited one.
- That a `NoAccess` of one of its groups hides what another of its groups may do, if it has no
  `Sys.Audit` on `/access`. It could then leave the first group.
- What an account can do with rights on nodes, storages and mappings, such as `Sys.Modify` on
  `/nodes`, `Datastore.Allocate` on all of `/storage`, or `Mapping.Modify`, which can open folders
  of a node to a guest.
- That an account with a `Sys.Modify` on `/` that is not propagated can use the monitor of a virtual
  machine, if it has `Sys.Audit` on the guest, or `VM.Monitor` on Proxmox VE 8.
- That a mapped device of a guest is missing on another node. A copy cannot start there.
- That a template can be turned back into a normal guest and started. It only looks for copies.
- Attaching the disk of a container to another container.
- Copying the disk of a virtual machine into another one. This only takes `VM.Clone` on the first
  one, `VM.Config.Disk` on the second one, and `Datastore.AllocateSpace` on a storage.
- Ways over a realm, such as an LDAP server that the account can change, over the network that a
  guest starts from, and over devices of the node that a guest uses.
- That a restore on Proxmox VE 8 can start a guest which the account may not start. It knows this
  for new guests, and for a restore into a pool of the account.
- What an account could do after it joined a group that is strong, but cannot do everything.
- That an account which may create users in the realm `pam`, but not in one of the type `pve`, can
  give a password to an account of the node itself. This works on Proxmox VE 8, and on 9 before
  libpve-access-control 9.2.4.

## License

Copyright (C) 2026 Hungyu Lin and contributors. GPL-3.0-or-later. See [LICENSE](LICENSE).
