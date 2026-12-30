# The ways quenvelt looks for

In the tables below, `Permissions.Modify` on a path can replace every other privilege on that path.
This is also true for the paths below it, unless the account or one of its groups has a permission
there. On `/pool` or on one pool, it is also true for the guests and storages in it, and for
networks since libpve-access-control 9.2.0.

Most ways need more than the tables say, such as `VM.PowerMgmt` for a restart, space for a copy, or
`SDN.Use` for a network. The answer lists these too, with few exceptions.

Where a version matters, `qemu-server` is the package for virtual machines and `pve-container` the
one for containers. If a row names both, only the one for this kind of guest counts.

## Full control

| Way | Privileges |
|---|---|
| give itself any role | `Permissions.Modify` on `/` |
| put every right into its own role | `Sys.Modify` on `/access`, and a role on `/` that is not a built-in one. If it only has such a role on `/access`, this is the first step of other ways |
| join a group that can do everything, or create a user in it | `User.Modify` on `/access/groups`. Or `User.Modify` on this group and one more right: `User.Modify` on a group that the account is in already, or `Realm.AllocateUser` on a realm of the type `pve`, to create a user for the group |
| make a group or user again that is gone, but whose permissions are still there | for a group, `Group.Allocate` on `/access/groups` and what the row above says, to join it. For a user, `Realm.AllocateUser` on the realm, of the type `pve`, and `User.Modify` on a group or on `/access/groups`. Or `Realm.Allocate` on `/access/realm`, for users of an LDAP, Active Directory or OpenID Connect realm, and for groups with a name of the form `name-realm` (since libpve-access-control 8.2.1) |
| log in as a user who can do everything, with a new password | `User.Modify` on a group of the user or on `/access/groups`, and `Realm.AllocateUser` on the realm, which has to be of the type `pve`. This is also enough to remove or replace a second factor. Not with a token |
| log in as a user of another realm who can do everything, by sending the logins of that realm to a login server that the account controls | `Realm.Allocate` on `/access/realm`, for users of LDAP, Active Directory and OpenID Connect. Also with a token |
| log in as a new user in a group, with an OpenID Connect provider that the account controls | `Realm.Allocate` on `/access/realm`, if the name of the group has the form `name-realm`. Since libpve-access-control 8.2.1 |
| make an API token for `root@pam` or another user | `User.Modify` on a group of the user or on `/access/groups`, on Proxmox VE 8, and on 9 before libpve-access-control 9.2.1. Later versions only allow a token with privilege separation (`a limited API token` in the answer), which has no rights until the account gives it some. `quenvelt` does not list such limited tokens for `root@pam` |
| run commands on the node with the monitor of a virtual machine | `Sys.Modify` on `/` and `VM.Monitor`, only on Proxmox VE 8. This can also be a new virtual machine, with `VM.Allocate`, or one that the account first moves into a pool where it has `VM.Monitor` |
| share a folder of the node, such as `/etc`, with a virtual machine | `Mapping.Modify` and `Mapping.Use` on `/mapping/dir` or on one folder mapping in it, `VM.Config.Disk`, and a way into the virtual machine, which can be a new one or a clone. Since Proxmox VE 8.4 |

An Administrator grant on `/` does not remove deeper permission entries. The tool checks
whether those entries still prevent the account from changing permissions. If it cannot read
the complete ACL, the root-grant way has a condition. Changing one role also leaves other
roles in place: a way that needs several role changes names them. The search may instead find
a way through a different user, whose permissions do not have the same overrides.

The account can also create a virtual machine from another guest's disk, or a copy of that disk.
If it can get into this new guest and change its disks, it can use it to open other disks.
With the folder mapping rights above, it can also share a folder of the node with this new guest.
The answer names the new guest separately. It checks the rights and memory settings that this
new guest needs. A fixed destination keeps its own guest number when opening another disk.
If that disk belongs to this number, the storage ownership check takes no storage audit right.
Other destinations are kept as candidates even if they have the same privileges.

The search also considers granting a pool role to another account, including rights inherited
by a subpool. A direct `NoAccess` for the donor does not apply to a new helper. The donor still
needs the privilege that permits the ACL change and all privileges in the delegated role.
A role can be granted with propagation only when those privileges allow propagation there.

Before moving a guest into a pool, the account may be able to prepare its folder and memory
settings with its current rights. After the move, the new pool may give it the remaining rights.
A restore or snapshot rollback replaces the guest's settings. In those cases, the account needs
the rights to set up the shared folder again after the restore or rollback.

An account needs `Sys.Audit` on `/access` to see what groups and other users may do. Without it,
the answer has the names of the groups and users that it can take over, or `some that it may not
list`, and you have to look up what they may do.

Where Proxmox asks for the caller's password before changing another user's password, an
OpenID login cannot supply it. The tool also considers a password-capable LDAP provider
after preparing the helper's groups, using the rights that the helper will then have.

A user with no useful rights yet can still be a helper. With `User.Modify` on one of its current
groups and on a group that grants useful rights, the account can prepare that user first.
It can then use an allowed token or a login at a provider it can configure. A disabled or expired
helper needs reactivation too; a group-scoped update must include an editable group. The answer
keeps these prerequisites and the package rules for tokens.

## Guests

| Way | Privileges |
|---|---|
| give itself every right on the guest | `Permissions.Modify` on it or on `/vms` |
| run commands, set a password, write or read files with the guest agent | `VM.GuestAgent.Unrestricted` for all of it, `VM.GuestAgent.FileWrite` or `VM.GuestAgent.FileRead` for files. On Proxmox VE 8, `VM.Monitor` for all of it. With `VM.GuestAgent.Audit`, `VM.GuestAgent.Unrestricted` or, on Proxmox VE 8, `VM.Monitor`, `quenvelt` asks the agent which commands it allows. Without one of these, the way has a condition. If you connect to a node with one version and the guest is on a node with the other, it takes the privileges of both |
| set a new password or SSH key with cloud-init | `VM.Config.Cloudinit`, and `VM.Config.CDROM` if there is no cloud-init drive. Before qemu-server 9.2.11, `VM.Config.Network` is enough if there is one. It only works if cloud-init is installed in the guest, or Cloudbase-Init in Windows |
| give Linux cloud-init settings through an ordinary data CD | `VM.Config.CDROM`, `Datastore.AllocateTemplate` and a right to read ISO images on a storage. The guest must accept NoCloud settings from that CD and still boot its installed system. `VM.Config.Disk` can select that system disk if the boot order excludes it |
| start a virtual machine from a CD already attached to it, another CD, or a CD or disk image that the account uploads | an attached CD: `VM.Console` and `VM.PowerMgmt`. Another medium: `VM.Config.CDROM` or `VM.Config.Disk`, and a right on a storage with images |
| start a virtual machine from another disk already attached to it and open its other disks | `VM.Config.Disk` and `VM.Console`. The selected disk must boot a system whose administrator login the account can use, and the other disks must not be encrypted. This needs no right to upload another image |
| get a root shell from the boot menu of a virtual machine | `VM.Console`, and `VM.PowerMgmt` to restart or reset it, unless Ctrl+Alt+Del restarts it |
| turn the console of a container into a root shell | `VM.Console` and `VM.Config.Options`. If it is one already, `VM.Console` is enough |
| give a container another start command | `VM.Config.Options`, since pve-container 6.0.15 |
| restore a container with a new root password or SSH key, then log in with it | over itself: `VM.Backup` or `VM.Allocate`, since pve-container 6.1.16. As a new guest, see [Copies](#copies) |
| restore a guest over itself, if the settings in the backup let the account in, for example because the guest agent is on | `VM.Backup` or `VM.Allocate`, see [Starts](#starts) |
| go back to a snapshot, if the settings in it let the account in | `VM.Snapshot.Rollback` or `VM.Snapshot`, see [Starts](#starts) |
| withdraw a waiting change of a virtual machine, such as one that switches the guest agent off (Revert in the web interface) | any `VM.Config.*`, but not for drives, networks and devices |
| restart it without `VM.PowerMgmt` | `VM.Backup` and space for a backup, `VM.Snapshot` in some versions, see [Starts](#starts), or `VM.Migrate` for a container in a cluster |
| copy it and open the copy: clone, also to another node, snapshot, backup, or a backup job of the cluster | one to make the copy and one to place it, see [Copies](#copies) |
| attach its disk to another guest and open it there, or copy it into that one. This can also be a new guest or a clone | `VM.Config.Disk` on the guest that gets the disk, and one of these: `Datastore.Allocate` on the storage; `VM.Config.Disk` on the guest that the disk belongs to and `Datastore.Audit` on the storage; for a copy, `VM.Clone` on the guest that the disk belongs to. If the name of the disk has the number of the guest that gets it, `VM.Config.Disk` on that guest is enough |
| reassign its disk to another existing guest and read it there, removing the disk from its source | `VM.Config.Disk` on both guests and `Datastore.AllocateSpace` on the storage. Both guests must be of the same kind and on the same node. The storage must support reassignment; referenced snapshots and protection can prevent it. For containers this excludes `rootfs` |
| move it into a pool where the account may do more, or restore it over itself into such a pool | To move it: `VM.Allocate` on the guest and `Pool.Allocate` on the new pool, and also on the pool where it is now. To restore it: `VM.Backup` or `VM.Allocate` on the guest or, before qemu-server 9.2.13 and pve-container 6.1.15, `VM.Allocate` on the pool. A restore takes `Pool.Allocate` only if the account makes the pool first |
| remove an entry in the permissions, if the account has more rights without it | the privileges in the role of this entry, which cannot be `NoAccess`, and `VM.Allocate` on the guest, or `Pool.Allocate` on a pool, `Datastore.Allocate` on a storage, or `SDN.Allocate` on a network since libpve-access-control 9.2.3 |
| migrate it to a Proxmox VE that you control | `VM.Migrate`. Since qemu-server 9.2.13 and pve-container 6.1.15, also `VM.Audit` and `VM.Config.Disk`, and `VM.Config.Cloudinit` for a virtual machine that has a password for cloud-init or the setting `cicustom` |
| turn a template back into a guest | `VM.Config.Options`. For virtual machines since qemu-server 9.2.25, `VM.Allocate` and any `VM.Config.*` instead. In most storages the disks of a template are read-only, and it also has to move them, with `VM.Config.Disk` and space in a storage |
| read the memory of a virtual machine, or reset it and type into its boot menu | `Sys.Audit` or `Sys.Modify` on it, and `Sys.Modify` on `/`, on Proxmox VE 9 |

Restoring over a protected guest first requires removing its protection, with
`VM.Config.Options` on that guest. The answer includes that preceding change when the account
can make it. For a restore into another pool, these are the rights before the pool changes.
For a restore over another existing guest, this right must be on that destination.

When current guest settings can be read, their lock replaces the cluster's cached lock.
The answer includes waiting for a lock to be removed where the operation needs that.
If those settings cannot be read, the cached lock still applies. An existing guest-agent
connection or running root console does not need an unlock just to use it.

Attaching a CD or adding a managed cloud-init drive needs a free drive slot or an ordinary CD
drive to replace. If all of those slots hold hard disks, replacing a secondary disk drive
requires `VM.Config.Disk`, and the guest must be able to spare that drive.

A missing cloud-init drive can be added to a Windows guest too, with
`VM.Config.Cloudinit` and `VM.Config.CDROM`. The result remains conditional on
Cloudbase-Init being installed in that guest; the drive alone does not establish this.

An ordinary NoCloud seed is a data CD, not a bootable rescue system. It needs a free CD slot or
an ordinary CD drive whose medium the account can replace. This method does not replace an
existing managed cloud-init drive: changing that drive also needs `VM.Config.Cloudinit`.
The guest must accept the supplied settings; an installed cloud-init package alone is not proof.
This route is currently considered for Linux, including guests whose operating system is unknown.
See the [NoCloud datasource documentation](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html)
for the seed format and guest requirements.

An attached CD does not require permission to replace its medium or use another image from a
storage. Its system must be bootable and the firmware must allow choosing it. The report keeps
that condition. A reset keeps the current medium when a change is waiting to eject it; a restart
applies the change. Removing a missing CD cannot make the method through that same CD work.

### Starts

- Before qemu-server 9.1.10 and pve-container 6.1.12, an account that goes back to a snapshot or
  restores a guest over itself can have the guest started in the same step, without `VM.PowerMgmt`.
  A restore only works while the guest is stopped.
- From these versions on, a start in the same step needs `VM.PowerMgmt`. The main exception:
  since qemu-server 9.2.16 and pve-container 6.1.21, going back to a snapshot does not need it if
  the guest is running, so this restarts the guest.
- If a snapshot has the memory of a virtual machine, the machine goes on from that moment and does
  not boot. Before qemu-server 9.2.16, going back to it never needs `VM.PowerMgmt`, even if the
  machine is stopped. Since then, it needs `VM.PowerMgmt` if the machine is stopped.
- With `VM.Snapshot`, the account can also take a new snapshot and go back to it at once. If going
  back takes no `VM.PowerMgmt` (see the first two points), this works like a restart. It drops the
  changes that wait for the next restart. All disks of the guest have to be able to have snapshots.
  In a folder, for example, only qcow2 files can.

Creating a guest can also start it in the same step without `VM.PowerMgmt` before
qemu-server 9.1.10 or pve-container 6.1.12. This counts when a new guest opens disks
or a folder. It does not grant permission to restart that guest later or start a
clone. If the package version cannot be read, the report states the version it needs.

A restore into another pool can change the rights on an existing guest. On versions that require
`VM.PowerMgmt`, a request with `start=1` checks it before changing the pool membership.
The resulting pool can give access to
the guest agent or a container's root-shell console even if it gives no right to start or stop it.
The report keeps that initial start separate from a restart after the restore. A later setting
change cannot use the earlier start to put that change into effect.
It recognizes this for an already enabled guest agent or a console that is already a root shell.

### Copies

- To make a copy: `VM.Clone` or `VM.Backup` on the guest, or `Datastore.Allocate` on the storage
  with its backups. A backup job takes `Datastore.Allocate` on the storage and `Sys.Modify` on `/`.
- To place it: `VM.Allocate` on a pool, on `/vms`, or on the number of a guest that does not exist
  yet, such as `/vms/300`. Or `VM.Allocate` or `VM.Backup` on another guest that a restored backup
  replaces.
- If a backup goes back to its old number, Proxmox asks for no right on the backup. But an account
  without a right on it does not see it in the list, so it has to know its name. `quenvelt` then
  prints a note, or a condition such as `if it knows the name of a backup`.
- Since qemu-server 9.2.25, old backups of virtual machines in the tar format cannot be restored.

If a copy needs a CD image that is missing, the account can take out its CD before starting it.
This needs `VM.Config.CDROM` and `VM.PowerMgmt` on the copy, and another way into it without that CD.
The older right to start during a restore does not replace the right to start after this change.

The account can restore a container template, then clone it and start the clone. This needs one
free guest number for the restored template and a second for the clone. It needs `VM.Allocate` to restore
the template and `VM.Clone` on that template to make the clone. At the second number, it needs
`VM.Allocate` and the rights to start and open the clone. If it must change settings while it
restores the template, it needs those rights then. Rights on the final clone alone are not enough.

### What it reads

`quenvelt` also looks at the settings that wait for the next restart, and at the last six snapshots
of a guest and its last six backups in every storage, as these can have other settings than the
guest has now. It reads them only where they can matter: then always the newest one, and about 500
older ones of all guests together. If there are more, it says so.

In a cluster, the nodes can have different versions, and `quenvelt` uses the rules of each. But a
node only shows the privileges that its own version knows, so ways that need another one can be
missing. If you have nodes with Proxmox VE 8 and with 9, run it once on each kind.

### Only reading

Guests that the account can only read from are in a list of their own and do not count as taken
over. Examples are an agent that only gives out files, a disk that its own guest is still using, or
one that a deleted guest left behind. If a disk is in use, mount it read-only. Two systems that
write to one disk destroy the data on it.

Reassigning a disk transfers the existing volume to another guest. Its source loses the disk,
and a virtual machine also loses that disk from its boot order. This report counts access to
the files, even when the account can stop and start the source. It does not assume the disk can
be moved back or that the original guest can then be controlled. Moving a container volume
through an unused slot and attaching it at a free mount path avoids reusing its old mount path.

## Backups

| Way | Privileges |
|---|---|
| delete a backup | `VM.Backup` on the guest and `Datastore.AllocateSpace` on the storage |
| delete all but the newest backup of every guest, also of deleted ones, and backups without a guest number in their name. Not those that somebody has renamed and that still have the number | `Datastore.Allocate` on the storage |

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

The account can pass on a role it holds where it may change those permissions. This can combine
rights with another account on the same guest. It can also set another user's password, delete
a group that holds that user back, and then log in. Each group deletion still needs
`Group.Allocate` on `/access/groups` from the account making that change.

## Tested with

Many of the ways in the tables were carried out on test nodes with Proxmox VE 8.4.21 and 9.3.1, but
not all of them. Version 0.1.0 passed these tests on both.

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
  device, or if a node perhaps does not have a device that the guest needs.
- What it cannot see. Without `Pool.Audit`, an account does not see every pool. Without `Sys.Audit`
  on `/access`, it does not see who has which permission. Perhaps it does not see every `NoAccess`,
  the role that takes rights away. After a change of groups or roles, perhaps it sees more guests
  and storages than now. The answer has a condition or a note where this matters. One can be
  missing after several steps, if a token does not see that its user is in a group which has fewer
  rights on a guest.
- Whether a name such as `vmbr0` is an ordinary bridge, or a network in a zone that the account
  cannot list. `quenvelt` usually takes it for the bridge if the node lists one. Otherwise, the way
  has a condition.
- Whether you can get into the boot menu when a backup restarts the guest. `quenvelt` assumes that
  you cannot. The only exception is a virtual machine without a screen, if the account can add one
  that the restart puts into effect.
- What several accounts can do together. It looks at one at a time, also after a step that gives it
  another account.
- Snapshots on ZFS that another program made, such as sanoid. The server does not list them, but a
  newer one can prevent going back to a snapshot that the server lists.

It does not list every way. If it finds one way, it may leave out others, such as one that only
reads. If there are several ways to copy a guest, it usually names only the best one. So run it
again after you take away a privilege.
