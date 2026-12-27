# The ways quenvelt looks for

In the tables below, `Permissions.Modify` on a path can replace every other privilege on that path.
This is also true for the paths below it, unless the account or one of its groups has a permission
there. On `/pool`, it is also true for the guests and storages in the pools.

## Full control

| Way | Privileges |
|---|---|
| give itself any role | `Permissions.Modify` on `/` |
| put every right into its own role | `Sys.Modify` on `/access`, and a role on `/` that is not a built-in one |
| join or fill a group that can do everything | `User.Modify` on `/access/groups`. Or `User.Modify` on this group and one more right: `User.Modify` on a group that the account is in already, or `Realm.AllocateUser` on a realm of the type `pve`, to create a user for the group |
| make a group or user again that is gone, but whose permissions are still there | for a group, what the row above says, and `Group.Allocate` on `/access/groups`. For a user, `Realm.AllocateUser` on the realm, of the type `pve`, and `User.Modify` on a group or on `/access/groups`. Or `Realm.Allocate` on `/access/realm`, for users of an LDAP, Active Directory or OpenID Connect realm, and for groups with a name of the form `name-realm` (since libpve-access-control 8.2.1) |
| log in as a user who can do everything, with a new password | `User.Modify` on a group of the user or on `/access/groups`, and `Realm.AllocateUser` on the realm, which has to be of the type `pve`. This is also enough to remove or replace a second factor. Not with a token |
| log in as a user of another realm who can do everything, with a login server of its own for that realm | `Realm.Allocate` on `/access/realm`, for users of LDAP, Active Directory and OpenID Connect. Also with a token |
| log in as a new user in a group, with an OpenID Connect provider of its own | `Realm.Allocate` on `/access/realm`, if the name of the group has the form `name-realm`. Since libpve-access-control 8.2.1 |
| make an API token for `root@pam` or another user | `User.Modify` on a group of the user or on `/access/groups`, on Proxmox VE 8, and on 9 before libpve-access-control 9.2.1. Later versions only allow a limited token, which has no rights until the account gives it some. `quenvelt` leaves out those for `root@pam` |
| run commands on the node with the monitor of a virtual machine | `Sys.Modify` on `/` and `VM.Monitor`, only on Proxmox VE 8 |
| share a folder of the node, such as `/etc`, with a virtual machine | `Mapping.Modify` and `Mapping.Use` on `/mapping/dir` or on one folder mapping in it, `VM.Config.Disk`, and a way into the virtual machine, which can be a new one or a clone. Since Proxmox VE 8.4 |

An account needs `Sys.Audit` on `/access` to see what groups and other users may do. Without it,
the answer has the names of the groups and users that it can take over, and you have to look up
what they may do.

## Guests

Most ways need more than this table says, such as `VM.PowerMgmt` for a restart, space for a copy, or
`SDN.Use` for its network. The answer has the full list for every guest.

| Way | Privileges |
|---|---|
| give itself every right on the guest | `Permissions.Modify` on it or on `/vms` |
| run commands, set a password, write or read files with the guest agent | `VM.GuestAgent.Unrestricted` for all of it, `VM.GuestAgent.FileWrite` or `VM.GuestAgent.FileRead` for files. On Proxmox VE 8, `VM.Monitor` for all of it. With `VM.GuestAgent.Audit`, `VM.GuestAgent.Unrestricted` or, on Proxmox VE 8, `VM.Monitor`, `quenvelt` asks the agent which commands it allows. Without one of these, the way has a condition |
| set a new password or SSH key with cloud-init | `VM.Config.Cloudinit`, and `VM.Config.CDROM` if there is no cloud-init drive. Before qemu-server 9.2.11, `VM.Config.Network` is enough if there is one |
| start a virtual machine from another CD, or from a CD or disk image of its own | `VM.Config.CDROM` or `VM.Config.Disk`, and a right on a storage with images |
| get a root shell from the boot menu of a virtual machine | `VM.Console`, and `VM.PowerMgmt` to restart or reset it, unless Ctrl+Alt+Del restarts it |
| turn the console of a container into a root shell | `VM.Console` and `VM.Config.Options`. If it is one already, `VM.Console` is enough |
| give a container another start command | `VM.Config.Options`, since pve-container 6.0.15 |
| restore a container over itself with a new root password or SSH key | `VM.Backup` or `VM.Allocate`, since pve-container 6.1.16 |
| restore a guest over itself, for the old settings in the backup | `VM.Backup` or `VM.Allocate`, see [Starts](#starts) |
| go back to a snapshot, for the old settings in it | `VM.Snapshot.Rollback` or `VM.Snapshot`, see [Starts](#starts) |
| revert a pending change of a virtual machine, such as one that switches the guest agent off | any `VM.Config.*`, but not for drives, networks and devices |
| restart it without `VM.PowerMgmt` | `VM.Backup` and space for a backup, `VM.Snapshot` in some versions, see [Starts](#starts), or `VM.Migrate` for a container in a cluster |
| copy it and open the copy: clone, also to another node, snapshot, backup, or a backup job of the cluster | one to make the copy and one to place it, see [Copies](#copies) |
| attach its disk to another guest and open it there, or copy it into that one. This can also be a new guest or a clone | `VM.Config.Disk` on the guest that gets the disk, and one of these: `Datastore.Allocate` on the storage; `VM.Config.Disk` on the guest that the disk belongs to and `Datastore.Audit` on the storage; for a copy, `VM.Clone` on that guest |
| move it into a pool where the account may do more, or restore it over itself into such a pool | To move it: `VM.Allocate` on the guest and `Pool.Allocate` on the new pool, and also on the pool where it is now. To restore it: `VM.Backup` or `VM.Allocate` on the guest or, before qemu-server 9.2.13 and pve-container 6.1.15, `VM.Allocate` on the pool. This takes `Pool.Allocate` only if the account makes the pool first |
| remove an entry in the permissions, if the account has more rights without it | `VM.Allocate` on the guest, or `Pool.Allocate` on a pool, `Datastore.Allocate` on a storage, or `SDN.Allocate` on a network since libpve-access-control 9.2.3 |
| migrate it to a Proxmox VE that you control | `VM.Migrate`. Since qemu-server 9.2.13 and pve-container 6.1.15, also `VM.Audit` and `VM.Config.Disk` |
| turn a template back into a guest | `VM.Config.Options`. For virtual machines since qemu-server 9.2.25, `VM.Allocate` and any `VM.Config.*` instead. In most storages the disks of a template are read-only, and it also has to move them, with `VM.Config.Disk` and space in a storage |
| read the memory of a virtual machine, or reset it and type into its boot menu | `Sys.Audit` or `Sys.Modify` on it, and `Sys.Modify` on `/`, on Proxmox VE 9 |

### Starts

- Before qemu-server 9.1.10 and pve-container 6.1.12, going back to a snapshot or restoring a guest
  over itself also starts it without `VM.PowerMgmt`.
- Since qemu-server 9.2.16 and pve-container 6.1.21, going back to a snapshot again restarts a guest
  that runs without `VM.PowerMgmt`.

### Copies

- To make a copy: `VM.Clone` or `VM.Backup` on the guest, or `Datastore.Allocate` on the storage
  with its backups. A backup job takes `Datastore.Allocate` on the storage and `Sys.Modify` on `/`.
- To place it: `VM.Allocate` on a pool or a free number. Or `VM.Allocate` or `VM.Backup` on another
  guest that a restored backup replaces.
- Proxmox does not ask for a right on a backup that is restored to its old number. But it does not
  list this backup either, so the account has to know its name. Then there is only a note or a
  condition.
- Since qemu-server 9.2.25, old backups of virtual machines in the tar format cannot be restored.

### What it reads

`quenvelt` also looks at the settings that wait for the next restart, and at the last six snapshots
of a guest and its last six backups in every storage, as these can have other settings than the
guest has now. It reads them only where they can matter: then always the newest one, and about 500
older ones of all guests together. If there are more, it says so.

In a cluster, the nodes can have different versions, and `quenvelt` uses the rules of each. But a
node only shows the privileges that its own version knows. If you have nodes with Proxmox VE 8 and
with 9, run it once on each kind.

### Only reading

Guests that the account can only read from are in a list of their own and do not count as taken
over. Examples are an agent that only gives out files, a disk that another guest is using, or one
that a deleted guest left behind. Mount a disk that is in use read-only, because two systems that
write to one disk destroy the data on it.

## Backups

| Way | Privileges |
|---|---|
| delete a backup | `VM.Backup` on the guest and `Datastore.AllocateSpace` on the storage |
| delete all but the newest backup of every guest, and those that belong to no guest | `Datastore.Allocate` on the storage. A renamed backup stays if its name still has the number of a guest |

Each of the two rows is also enough to remove the protection of a backup, and to read single files
out of the backups in a Proxmox Backup Server storage.

A Proxmox Backup Server has permissions of its own for the node. So deleting a backup there, or
making one to restore it, always has a condition. Reading one has a condition too, unless `quenvelt`
could read its settings.

## Rights that come later

An account that may change users, groups or roles can become stronger step by step. It can join a
group, leave or delete one that holds it back, log in as somebody else, or give rights to another
account. `quenvelt` works out what it may do after each of these changes, without making any, and
adds what it can take over then. This needs `Sys.Audit` on `/access`. It tries up to about 4,000
changes, looks at the guests and backups after up to 200 of them, and says so if there are more.

## Tested with

Many of the ways in the tables were carried out on test nodes with Proxmox VE 8.4.21 and 9.3.1, but
not all of them. The current version has not been tested completely on real servers yet.

These parts have only been tested without a server, and follow the source code of Proxmox VE: a
cluster, a clone to another node, disks on Ceph, and networks of a zone that nobody has applied yet.

It knows the rules of Proxmox VE 8.4.21 and 9.3.1, and of package updates until December 2026. Where
a rule changed, it goes by the version of the package on the node, which it sees with `Sys.Audit` on
that node, or names it in a condition. A later release can change more of them, so a `no` means less
there.

## What it does not tell you

- Whether the disk of a guest is encrypted, a CD image starts a system, or a password is enough to
  log in there. These are the conditions in brackets.
- What else can be done with a disk, a snapshot, a role or a login realm than the ways above. There
  are [known gaps](https://github.com/Denny-Lin/quenvelt/issues/1), so the real reach of an account
  can be larger than the answer says.
- Known vulnerabilities in old versions of Proxmox VE. It only looks at permissions and settings.
- What follows from most of the rights under `What else it can do`, from network boot, and from USB
  and PCI devices of the node. It only says if a guest cannot start while another one uses its PCI
  device.
- What it cannot see. Without `Pool.Audit`, an account does not see every pool. Without `Sys.Audit`
  on `/access`, it does not see who has which permission. It also may not see every `NoAccess`, the
  role that takes rights away. After a change of groups or roles, it may see more guests and
  storages than now. The answer has a condition or a note where this matters.
- Whether a name such as `vmbr0` is an ordinary bridge, or a network in a zone that the account may
  not list. `quenvelt` takes it for the bridge if the node lists one. If not, the way has a
  condition.
- Whether you can get into the boot menu when a backup restarts the guest. `quenvelt` assumes that
  you cannot. The only exception is a guest that gets its screen with this restart.
- What several accounts can do together. It looks at one at a time, also after a step that gives it
  another account.
- Snapshots on ZFS that another program made, such as sanoid. The server does not list them, but
  they can keep it from going back to one of its own.

It does not list every way. If one way is certain, it may leave out others. If there are several
ways to copy a guest, it names only the best one. So run it again after you take away a privilege.
