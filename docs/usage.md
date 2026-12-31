# Using quenvelt

The ways it looks for, and what it does not tell you, are in [ways.md](ways.md).

## Example

A helpdesk account with two built-in roles, `PVEVMUser` on all guests and `PVEDatastoreUser` on all
storages:

```
$ quenvelt 10.0.0.5 -u support@pve -k
Password of support@pve:
support@pve on 10.0.0.5 (Proxmox VE 9.3.1)

Full control of Proxmox: no

Guests it can take over: 4 of 5
  100 files, 102 secret
    - write any file as root or SYSTEM with the guest agent
        with VM.GuestAgent.FileWrite
    - read any file with the guest agent
        with VM.GuestAgent.FileRead
    - set a new password or SSH key with cloud-init and restart it (if cloud-init is installed in it)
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
  vault: can read the files inside 1 backup, in virtual machines only from known file systems
```

This is what it printed on a test node with five guests. `100 files` is guest 100 with the name
`files`. The fifth guest, 200, is not in the list because no way was found. `nightly` and `vault`
are storages, `vault` on a Proxmox Backup Server.

## Options

```
quenvelt TARGET -u USER [-p PASSWORD]
```

Without installing it, write `python3 quenvelt.py` instead of `quenvelt`.

`TARGET` is the name or address of any node of the cluster, or the link to it from your browser. If
you use a link without a port, such as `https://pve.example.com/`, add `-P 443`. For a name or
address alone, `quenvelt` uses port 8006.
`USER` is an account with its realm, such as `bob@pve` or `bob@pam`, or the full name of an API
token, such as `'bob@pve!backup'`. Keep the single quotes, because many shells treat `!` as
something special. Only in the Windows Command Prompt, leave them out. For a token, the answer says
what the token can do, which can be less than its user.

| Option | Meaning |
|---|---|
| `-u` | the account or API token, see above |
| `-p` | password, or secret of the token. If you leave it out, `quenvelt` asks for it. With `-p` it ends up in the history of your shell, and other users of your computer can see it while the program runs |
| `-P` | port, if it is not 8006 |
| `--fingerprint` | accept only the certificate with this SHA-256 fingerprint. By default, a node has a certificate that it made itself, which your computer does not trust. To compare the fingerprint, open the node in the web interface, then System, Certificates. Select `pveproxy-ssl.pem`, or `pve-ssl.pem` if there is no such file, and click View Certificate. This takes an account with `Sys.Audit` on the node. `pvenode cert info` in a shell on the node shows it as well. Do this over a connection that you already trust, because somebody in between could also change what the web interface shows |
| `-k` | accept any certificate, only for a test network. Not together with `--fingerprint` |
| `--json` | print the result as JSON |
| `--no-update-check` | skip the check for newer quenvelt releases on PyPI |

Nothing is sent before the certificate is accepted.

If the account has a second factor, `quenvelt` asks for the code of the authenticator app. Other
kinds of second factor do not work yet. An account from an OpenID Connect realm has no password in
Proxmox VE. Use one of its API tokens.

The node logs the login and every request. In a large cluster, that can be more than a thousand, so
somebody who watches the logs can notice it. Nothing is printed until the end.

Exit code: 0 done, whatever it found, 1 error, 2 wrong usage, 130 stopped with Ctrl-C.

## How to read the answer

- **`YES`**, or a way without a condition: the permissions and settings allow it, and `quenvelt`
  knows of nothing else that is needed. It does not try it.
- **`Without it:`** comes after certain full control. The account has all guests and backups then.
  Only a Proxmox Backup Server has permissions of its own, so perhaps it does not let the node read
  or delete the backups there. The lists below show the other ways, with the rights that the account
  has now. Some of these rights can come from the same role as the full control. Ways that take
  another step first, such as joining a group, are missing or not complete. To see what is really
  left, take the full control away and run it again.
- The line that starts with **`with`** below a way lists the privileges that this way needs. If the
  way logs in as another account, the privileges of your account come first, then those of the other
  account. If your account gets `Sys.Modify` on `/access` only by taking over a group or user, the
  line of a way to full control does not always list it.
- **Conditions** are in brackets after a way. `if` is something that `quenvelt` could not find out,
  or that you have to do, such as connecting to another node. `with`, in brackets, is the package
  version that is needed. `once` and `after` are things that have not happened yet, such as somebody
  starting the guest. `somebody` can also be your own account, if it has the privilege for that.
  `it` is mostly the guest. Where the text is about knowing, listing, connecting, getting into
  something, or having an entry or a privilege, it is the account.
- Two texts in brackets are hints, not conditions. `the account is switched off, but it can switch
  it on` is one. The other is `for more than its files once somebody starts it`: the account can
  open the files on the disk now, but it controls the running guest only after somebody starts it.
  The end can also be `once it is not locked any more (backup)`.
- **`if it and its groups have no entry on /vms/100`**: the account may give itself rights on
  `/vms`. They also count for guest 100, unless `/vms/100` has a permission (an entry) for the
  account or one of its groups. `quenvelt` cannot see that. An administrator can look it up under
  Datacenter > Permissions. The same text with `/storage/nightly` is about a storage.
- **`if no pool takes these rights away`**: the account must not have the role `NoAccess` on the
  pool that the guest, storage or network is in. `if no entry on /vms takes its rights away` means
  the same for `/vms`.
- **`if it is not in the pool dark`**, or **`if it is in no pool that takes these rights away`**: in
  that pool, or in some pools, the account would have fewer rights on it, or none. An administrator
  can look up in which pool it is, and what the account may do there. `in a pool below cust` means
  every pool inside the pool `cust`, such as `cust/web`.
- **`MAYBE`**: all ways to full control have a condition, or there are only leads, such as a group
  that the account can join without seeing what the group may do.
- **`Guests it can take over`** counts every guest with at least one way in, even if all its ways
  have a condition. Look for a way without a condition to find the certain ones. Opening a copy of
  the guest or of its disk counts too. The account has the data then, but does not control the guest
  that is running. The number after `of` is how many guests this account can find. Deleted guests
  count too, if a backup is left, or a disk that the account can open. The cluster can have more
  guests.
- **`Guests where ways may be missing`**: `quenvelt` could not check everything for these guests.
  The line below them says why. A guest that is only in this list is not in the number of those that
  the account can take over, but it may be able to.
- **`Guests it can only read from`**: the account can read files or memory of these guests, but
  `quenvelt` found no way to take them over.
- **`Backups it can delete: 4 of 5, and maybe 1 more`**: the account sees 5 backups. It can delete 4
  of them, and one more if a condition holds. There can be backups that it does not see.
- **`What else it can do`**: rights on the cluster, nodes, storages, networks, devices and realms
  that may lead further. `quenvelt` only follows some of them, such as new realms and shared
  folders, and only for the ways in [ways.md](ways.md). It leaves this out if full control is
  certain.
- **`at least`** before a number: there may be more. The answer says why, maybe in another section.
- **`no`** means that none of [the ways it looks for](ways.md) was found, not that the account is
  harmless. If it could not find out everything that matters, it says `no way found, but there may
  be one`, and why.
- **`Note:`** at the end says what could not be read, and what else the account may be able to do
  that is not in the lists and numbers above. Read the notes also after a `no`. If one says that the
  account gets rights on something that it cannot list now, run `quenvelt` again after that step.

These conditions are common:

| Text | Meaning |
|---|---|
| `if its settings, which could not be read, neither prevent it nor need another right` | `quenvelt` could not read the settings of this guest or of its backup, for example because the account has no `VM.Audit` on it or the node did not answer. Ask an administrator for them |
| `if no waiting change of it prevents it` | the changes that wait for its next restart could not be read, or one of them takes this way away. An administrator can look them up in the settings of the guest |
| `if the agent runs in the guest and allows it`, or `is installed` | the QEMU guest agent has to be there, and its own settings must not block the command. `quenvelt` could not find that out |
| `if cloud-init is installed in it` | only cloud-init in the guest makes use of the new password or key. A cloud-init drive does not mean that it is installed, and `quenvelt` cannot look into the guest. In Windows, it is Cloudbase-Init |
| `if it gets into guest 101` | the disk or folder is opened in guest 101. So one of the ways into guest 101 itself has to work, or you need a login there. A way that opens a copy of it, or moves it to another Proxmox VE, does not count |
| `if it is in no other pool` | perhaps the account does not see every pool. If the guest is in another one, a move also takes `Pool.Allocate` there. Restoring it into a pool then leaves it in both, and only the one whose name comes first counts |
| `if ann@ldap is not in the group "hold"` | a permission of this group takes rights away, and the account cannot see who is in the group. An administrator can look it up under Datacenter > Permissions > Groups |
| `if the pool lab is still there` | only a permission names this pool. The account cannot see if there is such a pool |
| `if vmbr1 is a bridge of the node and not a network of a zone` | the account cannot see which of the two this name is. If it is a network of a zone, the account needs `SDN.Use` on that zone. It can also be neither, for example a bridge that somebody deleted. Then the way does not work. An administrator can look up the networks of zones under Datacenter > SDN > VNets, and the bridges under System > Network of the node |
| `if the network web is in the zone green` | `quenvelt` could not see in which zone this network is. An administrator can look it up under Datacenter > SDN > VNets. `in another zone` means one that is in none of the permissions that the account can see, and `in a zone` that no permission names one |
| `if the network web is still in the zone green`, or `is still there` | only a permission names this network. The account cannot see if it is still there |
| `if no change of the network web waits to be applied` | somebody may have moved or deleted the network under SDN without applying that yet. The account cannot see such a change, and it can need another right then |
| `if the network web is about to be deleted`, or `to be moved` | the account does not see this network in the new settings, so perhaps such a change waits. It cannot see which of the two it is, or to which zone the network goes |
| `once the waiting change of the network web is applied` | no node has this network before that |
| `if it knows the name of a backup` | the account can use the backup, but cannot list it |
| `if node two can run it` | `quenvelt` only compares the storages and networks that the account can see. It does not know if the container starts on this node |
| `if node two has local:iso/cd.iso` | the guest has this file in its settings (a CD image, a script or a file for cloud-init), and it does not start on a node where the file is missing, such as a CD image that somebody deleted. `if node two has /dev/ttyUSB0` is the same for a device of the node that the guest names by its path. `if node two has vmbr1` is the same for a network. For a guest that is off, this can also be its own node, if that does not list the network any more |
| `once storage disks works on node one` | a disk, a file or the saved memory that the guest needs is in a storage that is disabled or does not work on this node, or that somebody removed. Before pve-container 6.1.11, it is also needed when a backup replaces a container, as the node deletes the old disks |
| `once storage disks is for disks of virtual machines again` | the settings of this storage do not allow `Disk image` as content now, or `VM Disk` in newer versions. A virtual machine with a disk there does not start |
| `once storage disks is for disks of containers again` | the settings of this storage do not allow `Container` as content now, or `Container Volume` in newer versions. A container with a disk there does not start or move to another node. If the disk is a folder, as on ZFS, it still starts |
| `once node one has the device gpu again` | the virtual machine uses this mapped device or folder. It does not start, because somebody deleted the mapping, or because it has no entry for this node or a wrong one, for example after a change of the hardware |
| `if node one still has the device gpu` | an older snapshot uses this mapped device or folder, a file or a network. The guest does not have it now, and the account cannot see if the node still does |
| `if the device gpu is free` | another guest that may run uses the same PCI device, or this one has it twice. The virtual machine does not start then |
| `if it has no linked clones` | since qemu-server 9.2.25, the template of a virtual machine cannot be turned back while it has linked clones |

These words can also be in the answer:

| Text | Meaning |
|---|---|
| `(name not visible)` | the server does not list this guest for the account, or its node is off and the server does not know the name |
| `(deleted)` | the guest is gone, but a backup or disk of it is left |
| `open that`, `open it there` | get into the guest of this step with one of the ways in [ways.md](ways.md#guests). It is the copy, the other guest, or the same guest after it was restored. The privileges at the end of the line show which one. After a migration to a Proxmox VE of your own, you are its administrator |
| `a CD image that opens the disk by itself`, or `a disk image` | the image has to do its work without any input, for example because the account cannot use the console while the guest starts from it |
| `a new pool with a name before lab` | the name of the new pool has to come before `lab` in the order of the characters, where capital letters come before small ones |
| `prune, which leaves the newest backup of every guest` | the account can delete the older backups, but not the newest one. `remove the protection of the newest backups` comes first if one of those is protected, as the server does not count it and keeps one more then |
| `delete those without a guest number in their name` | backups that somebody has renamed, for example. Those of a deleted guest still have its number |
| `1 protected, but it can remove the protection` | one of the backups in the number above is protected |
| `can read the files inside 1 backup` | only for a Proxmox Backup Server: the account can read single files out of this backup, without restoring it. In the backup of a virtual machine, Proxmox VE only opens the file systems that it knows, and none that is encrypted |
| `This is for what it can do if it does this first` | this line is only about what the account can do after that step, not about now |
| `reset it` | use Reset, not stop and start. The guest goes on with the settings that it runs with. After a stop, perhaps it does not start again, for example because a CD image is missing, or it starts with the changes that wait. If the line has `with the monitor of QEMU`, the reset is a command there too |
| `restart it` | if the guest is off, start it |
| `restart it with a backup` | make a backup in the mode `stop`, which stops the guest and starts it again |
| `restart it with a snapshot` | take a snapshot and go back to it at once, see [Starts](ways.md#starts) |
| `take out its CD` | the CD image in the settings of the guest is not on the node, or `quenvelt` could not see it. The guest does not start with it, so the account empties the drive first. After `clone it` or `restore it`, this is the drive of the copy |
| `withdraw its waiting change of agent`, `with revert=hotplug` | undo a change that waits for the next restart, Revert in the web interface |
| `which applies its waiting changes` | the restart also puts these changes into effect |
| `resume it` | start a virtual machine that is suspended to disk |
| `template=0`, `hotplug=1`, `idmap=...` and others | settings to use in this step |
| `unprivileged=1`, `allow-identity-mismatch=1` | options for the restore. The server can refuse it without them. All versions know `unprivileged`, but older ones do not know `allow-identity-mismatch`. If `quenvelt` cannot read the version, it adds `if the server asks for it` to this one |
| `not-listed` in a path | a zone that the account cannot list |
| `if it also has VM.Monitor on node two` | a privilege on the guest, or on the new one, that only this node knows, as it runs another version. Run `quenvelt` with the address of that node too |

A line can have several steps, such as `take bob@pve out of the group "guests" and run commands
...`. The account does them in this order, and the privileges below are for all of them. Some of
them it only has after an earlier step.

Where the account has these privileges:

- A privilege without a path is one on the guest itself. For backups, it is one on the guests that
  they are of.
- A path, such as `on /storage/disks`, or `on the new pool` is only for the one privilege right
  before it. The same goes for `on the network web`, if the account cannot see in which zone the
  network is. `on guest 101` or `on a new guest` is for all privileges before it, up to the last one
  that has a place of its own. In `VM.Clone, Datastore.AllocateSpace on /storage/disks, VM.Allocate,
  VM.PowerMgmt, VM.Console on a new guest`, `VM.Clone` is on the guest itself, and the last three
  are on the new guest. `on it` is the guest itself. If in doubt, use `--json`, where each entry in
  `needs` is for one place.
- `on it in the pool lab` means the guest itself after it was moved or restored into that pool.
  Privileges just before that in the line can be for the time before it. The JSON output keeps them
  apart: all that is needed after the move or restore is one entry in `needs`.
- `Pool.Allocate` is always on the pool. With `on a new guest in a new pool`, the account makes this
  pool first.
- A privilege such as `VM.Config.Disk on /pool/lab` counts for a guest once the account has moved it
  into this pool.

Be careful if you use a way in a test. Some restart a guest. Some delete data, such as everything
that is newer than a snapshot or backup, or another guest. Some change the password of a real user,
or the login of a whole realm. Some change a group or a permission, or a role, which counts for
everybody who has it. A move into another pool can change what other accounts may do with the guest.
Write down the permissions, groups, roles and settings before you change them. You cannot put back
old passwords, deleted backups, a guest that was overwritten, or data that is newer than a snapshot.

Read the whole line. Expect that a guest stops or restarts if the line speaks of a start, stop,
restart, reset, migration, Ctrl+Alt+Del or a snapshot, or lists `VM.PowerMgmt` for it. With
`VM.PowerMgmt on guest 101`, that is guest 101.

## JSON

`--json` prints an object with these fields:

| Field | Content |
|---|---|
| `host`, `user`, `version` | what was asked, as which account, and the version of Proxmox VE |
| `full_control` | list of ways to full control. Empty if there is none |
| `maybe` | leads that it could not settle: `groups` that it can put a user into and `users` that it can log in as, if it cannot see what they are allowed to do, and users that it can make `tokens` for under the condition in `only`. `only` is only there if `tokens` is not empty. `*` stands for names that it cannot list |
| `unknown` | why there may be a way to full control, or into more guests, that was not found. An empty `full_control` only means `no` if this and the lists in `maybe` are empty too |
| `guests` | list with one entry for each guest, see below |
| `backups` | list with one entry for each storage that can hold backups, see below |
| `others` | rights that may lead further, in the same form as ways. Empty if full control is certain |
| `notes` | what could not be read, and what else the account may be able to do |

If full control is certain, the account has all guests and backups, except that a Proxmox Backup
Server has permissions of its own. The lists then show what it could do without that, but they are
not complete, see `Without it:` above.

An entry in `guests`:

| Field | Content |
|---|---|
| `id`, `name`, `type`, `status`, `template` | what the server says about the guest, or a backup if the server does not list it. If its node is off, `name` can be `null` and `status` is `unknown`. `template` is also false if it is not known |
| `visible` | false if the server does not list the guest for this account. Then `name` is `null`, `status` is `deleted` if only backups or disks are left and `null` if not, and `type` comes from a backup or a disk, or is `null` |
| `ways` | the ways into the guest. Empty if it found none |
| `unknown` | why ways may be missing |

The same `id` can be there twice: once for a virtual machine and once for a container. Then at least
one of them is an earlier guest with this number that still has backups.

An entry in `backups`:

| Field | Content |
|---|---|
| `storage`, `type` | name and type of the storage |
| `seen` | how many backups the account can see there |
| `opened` | how many of them `quenvelt` read the settings of. In a storage of the type `pbs`, the account can read single files out of these, and out of the other ones if the server allows it. `quenvelt` does not try that, and in virtual machines it depends on the file system |
| `deletable`, `maybe` | how many the account can delete, and how many more under a condition |
| `protected` | how many of those in `deletable` and `maybe` are protected |
| `guests` | the numbers of the guests that the backups in `deletable` and `maybe` belong to. A backup without a guest number in its name is not in it |
| `ways` | the ways to delete them |
| `unknown` | why there may be more backups |

A way has `how` and `needs` (the privileges, one entry can hold several on the same guest). `only`
has the text in brackets, if there is one: a condition or a hint, see above. With `"reads": true` it
only reads. A way to full control is certain, which prints `YES`, if it has no `only`, or only the
hint `the account is switched off, but it can switch it on`.
