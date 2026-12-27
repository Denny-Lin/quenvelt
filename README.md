# quenvelt

> **Work in progress.** This is an early version that is still being written and tested. It does not
> find everything yet, and the tests on real servers are not finished. See [Status](#status).

**Show how far one Proxmox VE account or API token can reach.** For Proxmox VE 8 and 9.

Proxmox shows which privileges an account has, but not what they add up to. For example, an account
that may back up a virtual machine, and create, start and use new ones, can often restore the backup
as a new one and read everything in it. `quenvelt` works this out. It logs in with one account and
says whether it can:

- get full control of Proxmox
- take over virtual machines and containers: get in as root, or open a copy
- delete backups, including protected ones

## Why use it

- **It answers for every guest.** It puts together the permissions, the storages and the settings of
  each guest, such as whether the guest agent is on. You do not have to look all that up yourself.
- **It names the way, not only the privilege.** Every way says what to do, which privileges it takes
  and what else has to be true.
- **It follows several steps.** If the account can join a group, change a role or log in as somebody
  else, it works out what comes after that. This needs `Sys.Audit` on `/access`.
- **It only reads.** Apart from the login, it sends nothing but GET requests, and it installs nothing
  on the server.
- **No root account needed.** It works with a password or an API token.
- **It goes by the version.** The rules differ between versions, also within 8 and within 9. It looks
  at the version of each node, and names a condition where it cannot tell.
- **One file, no dependencies.** It runs with Python 3.9 or later, and can print JSON for scripts.

## Example

A helpdesk account with two built-in roles, `PVEVMUser` on all guests and `PVEDatastoreUser` on all
storages:

```
$ python3 quenvelt.py 10.0.0.5 -u support@pve -k
Password of support@pve:
support@pve on 10.0.0.5 (Proxmox VE 9.3.1)

Full control of Proxmox: no

Guests it can take over: 4 of 5
  100 files, 102 secret
    - write any file as root or SYSTEM with the guest agent
        with VM.GuestAgent.FileWrite
    - read any file with the guest agent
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

Backups it can delete: 4 of 5, and maybe 1 more
  nightly: 4, of guests 100, 101, 200
    - delete them
        with VM.Backup, Datastore.AllocateSpace on /storage/nightly
    1 protected, but it can remove the protection
  vault: 0 and maybe 1 more, of guests 200
    - delete them (if the backup server lets the node delete them)
        with VM.Backup, Datastore.AllocateSpace on /storage/vault
  vault: can read the files inside 1 backup
```

This is what it printed on a test node with five guests. It took 49 requests and 0.7 seconds.

`-k` accepts any certificate, so it is only for a test network. Elsewhere, use `--fingerprint`, see
[Use](#use).

## Status

This is an early version with known gaps. If it finds nothing, that only means that `quenvelt`
did not find a way. It is no proof that the account is harmless.

- **It misses some ways.** Known gaps are in how it judges disks, snapshots, roles and login
  realms. So the real reach of an account can be larger than the report says.
- **The tests on real servers are not finished.** See [Tested with](#tested-with).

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
| `-u` | the account or API token, see above |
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

## How to read the answer

- **`YES`** or a way without brackets: the permissions and settings allow it, and nothing else is
  needed that `quenvelt` knows of. It does not try it.
- **`(if ...)`** or `(once ...)` after a way: this also has to be true, and `quenvelt` could not
  find out. `MAYBE` means that all ways to full control have such a condition, or that there are
  only leads, such as a group that the account can join without seeing what it may do.
- **`Guests where ways may be missing`**: something could not be read, such as the settings of the
  guest. The line below says what.
- **`What else it can do`**: rights on nodes, storages, networks and realms that may lead further.
  `quenvelt` does not work out what follows from them.
- **`at least`** before a number: there may be more, and the answer says why.
- **`no`** means that none of the ways below was found, not that the account is harmless. If
  something that matters could not be read, it says `no way found, but there may be one`, and why.
- **`unprivileged=1`** or **`allow-identity-mismatch=1`** in a way: newer versions refuse the
  restore without this option. Older ones do not know the second one, so it says `if the server asks
  for it` where the version of the package cannot be read.

A line can have several steps, such as `take bob@pve out of the group "guests" and run commands
...`. The account does them one after the other, and the privileges below belong to all of them.

If you use a way in a test, mind that some are not harmless: they restart a guest, replace a
guest with its backup, or change the password of a real user. The text says so.

## What it looks for

**Full control**

| Way | Privileges |
|---|---|
| give itself any role | `Permissions.Modify` on `/` |
| put every right into its own role | `Sys.Modify` on `/access`, and a role on `/` that is not a built-in one |
| join or fill a group that can do everything | `User.Modify` on the group, and `Realm.AllocateUser` on a realm of the type `pve` to create a user for it |
| make a group or user again that is gone, but whose permissions are still there | the same, and `Group.Allocate` on `/access/groups` for a group |
| log in as a user who can do everything, with a new password | `User.Modify` on a group of the user or on `/access/groups`, and `Realm.AllocateUser` on the realm, which has to be of the type `pve`. This is also enough to remove or replace a second factor. Not with a token |
| the same, with a login server of its own | `Realm.Allocate` on `/access/realm`, for users of LDAP, Active Directory and OpenID Connect |
| log in as a new user in an existing group, with an OpenID Connect provider of its own | `Realm.Allocate` on `/access/realm`, if the name of the group has the form `name-realm`. Since Proxmox VE 8.4 |
| make an API token for `root@pam` or another user | `User.Modify`, on Proxmox VE 8, and on 9 before libpve-access-control 9.2.1. Later versions only allow a limited token, which has no rights until the account gives it some |
| run commands on the node with the monitor of a virtual machine | `Sys.Modify` on `/` and `VM.Monitor`, only on Proxmox VE 8 |
| share a folder of the node, such as `/etc`, with a virtual machine | `Mapping.Modify` and `Mapping.Use` on `/mapping/dir`, `VM.Config.Disk`, and a way into the virtual machine, which can be a new one or a clone. Since Proxmox VE 8.4 |

An account needs `Sys.Audit` on `/access` to see what groups and other users may do. Without it,
the answer has the names of the groups and users that it can take over, and you have to look up
what they may do.

**Guests**

| Way | Privileges |
|---|---|
| give itself every right on the guest | `Permissions.Modify` on it or on `/vms` |
| run commands, set a password, write or read files with the guest agent | `VM.GuestAgent.*`, on Proxmox VE 8 `VM.Monitor`. `quenvelt` asks the agent which commands it allows |
| set a new password or SSH key with cloud-init | `VM.Config.Cloudinit`, and `VM.Config.CDROM` if there is no cloud-init drive |
| start a virtual machine from another CD, or from a CD or disk image of its own | `VM.Config.CDROM` or `VM.Config.Disk`, and a right on a storage with images |
| get a root shell from the boot menu of a virtual machine | `VM.Console` and `VM.PowerMgmt` |
| turn the console of a container into a root shell | `VM.Console` and `VM.Config.Options` |
| give a container another start command | `VM.Config.Options`, since pve-container 6.0.15 |
| restore a container over itself with a new root password | `VM.Backup` or `VM.Allocate`, since pve-container 6.1.16 |
| restore a guest over itself, for the old settings in the backup | `VM.Backup` or `VM.Allocate`. Proxmox VE 8 also starts it then, without `VM.PowerMgmt` |
| go back to a snapshot, for the old settings in it | `VM.Snapshot.Rollback` or `VM.Snapshot`. Proxmox VE 8 also starts it then, without `VM.PowerMgmt` |
| take back a change that waits for the next restart, such as the one that switches the guest agent off | any `VM.Config.*` for a virtual machine, and the right for that setting for a container |
| restart it without `VM.PowerMgmt` | `VM.Backup` and space for a backup, `VM.Snapshot`, or `VM.Migrate` for a container in a cluster |
| copy it and open the copy: clone, also to another node, snapshot, backup, or a backup job of the cluster | `VM.Clone` or `VM.Backup` on the guest, `Datastore.Allocate` on the storage with its backups, or `Sys.Modify` on `/` for a job. And `VM.Allocate` where the copy goes: a pool, a free number, or another guest that the copy replaces |
| attach its disk to another guest and open it there, or copy it into that one. This can also be a new guest or a clone | `Datastore.Allocate` on the storage, or `VM.Config.Disk` on both guests, or `VM.Clone` for a copy |
| move it into a pool where the account may do more, or restore it over itself in there | `VM.Allocate` on the guest, and `Pool.Allocate`. For the restore, `VM.Backup` or `VM.Allocate` |
| remove a permission with which it has less than without it | `VM.Allocate` on the guest, or `Pool.Allocate`, `Datastore.Allocate` or `SDN.Allocate` on a pool, storage or network |
| migrate it to a Proxmox VE that you control | `VM.Migrate`, on a new Proxmox VE 9 also `VM.Audit` and `VM.Config.Disk` |
| turn a template back into a guest | `VM.Config.Options`, for virtual machines from qemu-server 9.2.25 on `VM.Allocate`. In most storages the disks of a template are read-only, and it also has to move them, with `VM.Config.Disk` and space in a storage |
| read the memory of a virtual machine, or reset it and type into its boot menu | `Sys.Audit` or `Sys.Modify` on it, and `Sys.Modify` on `/`, on Proxmox VE 9 |

Most of them need more than this table says, such as `VM.PowerMgmt` for a restart, space for a
copy, or `SDN.Use` for its network. The answer has the full list for every guest.

`quenvelt` also looks at the settings that wait for the next restart, and at the last six backups
in every storage and the last six snapshots of a guest, as these can have other settings than the
guest has now. Of the older ones, it reads about 500 in total, and says so if there are more. In a
cluster, it goes by the version of each node. In a path, `not-listed` stands for a zone that the
account may not list.

A guest that it can only read from, such as with an agent that gives out files or a disk that
another guest is using, is in a list of its own and does not count as taken over. Mount such a disk
read-only, because two systems that write to one disk destroy it.

**Backups**

| Way | Privileges |
|---|---|
| delete a backup | `VM.Backup` on the guest and `Datastore.AllocateSpace` on the storage |
| delete all but the newest backup of every guest, and those that belong to no guest | `Datastore.Allocate` on the storage. A file that somebody renamed stays, unless it belongs to no guest |

Both also allow it to remove the protection of a protected backup, and to read single files out
of the backups in a Proxmox Backup Server storage. That server has permissions of its own, so
deleting there always has a condition.

**Rights that come later**

An account that may change users, groups or roles can become stronger step by step. It can join a
group, leave or delete one that holds it back, log in as somebody else, or give rights to another
account. `quenvelt` works out what it may do after each of these changes, without making any, and
adds what it can take over then. This needs `Sys.Audit` on `/access`. It tries up to about 4,000
changes and says so if there are more.

## JSON

`--json` prints an object with these fields:

| Field | Content |
|---|---|
| `host`, `user`, `version` | what was asked, as which account, and the version of Proxmox VE |
| `full_control` | list of ways to full control. Empty if there is none |
| `maybe` | `groups` that it can put a user into, `users` that it can log in as, and users that it can make `tokens` for, if it may not see what they are allowed to do. `*` stands for names that it may not list. `only` is the condition for the tokens, if there are any |
| `unknown` | why there may be a way to full control, or into more guests, that was not found. An empty `full_control` only means `no` if this and the lists in `maybe` are empty too |
| `guests` | list with `id`, `name`, `type`, `status`, `template` and `ways`. `visible` is false if the server does not list the guest for this account. `status` is `deleted` if only backups or disks are left. If it is not listed, the `type` comes from a backup or a disk, or is empty. `unknown` says why ways may be missing |
| `backups` | list with one entry for each storage: `storage`, its `type`, how many backups are `seen`, `deletable`, `maybe` deletable under a condition, and of these `protected`, the numbers of their `guests`, `ways`, and `unknown` |
| `others` | rights that may lead further |
| `notes` | what else you should know, such as what could not be read |

A way has `how`, `needs` (the privileges) and, if something else has to be true, `only`. With
`"reads": true` it only reads.

## Tested with

Many of the ways in the tables were carried out on test nodes with Proxmox VE 8.4.21 and 9.3.1, but
not all of them. The last run was stopped before its end. In that run, 12 checks failed: for going
back to a snapshot, restarting a guest with a snapshot and taking back a waiting change. As far as
the logs show, the tests were set up wrongly. They are corrected now, but have not run again yet.

What a single node cannot show has only been tested without a server and follows the source code of
Proxmox VE: a cluster, a clone to another node, disks on Ceph, and networks of a zone that nobody
has applied yet.

It knows the rules of these versions. Where a rule changed in between, it goes by the version of
the package on the node, or names it in a condition. A later release can change more of them, so
trust a `no` less there.

## What it does not tell you

- Whether the disk of a guest is encrypted, a CD image starts a system, or a password is enough to
  log in there. These are the conditions in brackets.
- Everything that can be done with a disk, a snapshot, a role or a login realm. See
  [Status](#status).
- Holes in old versions of Proxmox VE. It only looks at permissions and settings.
- What follows from the rights under `What else it can do`, from the network that a guest starts
  from, and from USB and PCI devices of the node.
- What it cannot see. Without `Sys.Audit` on `/access`, an account does not know every pool or
  every `NoAccess`, and after a change of groups or roles it may see more guests and storages than
  now. The answer has a condition or a note where this matters. It asks for single VLANs of a
  network card only up to 500, and has a condition for more.
- An ordinary bridge such as `vmbr0` can have the same name as a network in a zone that the
  account may not list. `quenvelt` takes it for the bridge.
- A guest that a backup starts again after you pressed a key in its boot menu.
- What several accounts can do together. It looks at one at a time, also after a step that gives it
  another account.
- Snapshots that something else than Proxmox VE made on ZFS, such as sanoid. The server does not
  list them, but they can keep it from going back to one of its own.

It does not list every way. If one is sure, it may leave out others, and of the ways to a copy of a
guest it names the best one. So after you took away a privilege, run it again.

## Contributing

Bug reports, results from other Proxmox VE versions and pull requests are welcome, see
[CONTRIBUTING.md](CONTRIBUTING.md). Contributors agree to a short [license agreement](CLA.md)
before their first pull request can be merged.

## License

Copyright (C) 2026 Hungyu Lin and contributors. GPL-3.0-or-later. See [LICENSE](LICENSE).
