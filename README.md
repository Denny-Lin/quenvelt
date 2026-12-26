# quenvelt

**Show how far one Proxmox VE account or API token can reach.**

A backup job, a monitoring script or a helpdesk account on Proxmox VE often has more rights than
its owner thinks. `quenvelt` logs in with one account, reads the permissions and says what
somebody who holds that account could do:

- get full control of Proxmox, and how
- take over guests, which ones and how
- delete backups, also the protected ones

It names the privileges behind every answer, so you know what to use in a report, or what to
take away. It only reads. Apart from the login it sends nothing but GET requests.

```
EXAMPLE
```

## Install

You need Python 3.9 or later, and nothing else.

```
git clone https://github.com/Denny-Lin/quenvelt.git
cd quenvelt
python3 -m pip install .
```

You can also run it without installing it: `python3 quenvelt.py` instead of `quenvelt`.

## Use

```
quenvelt TARGET -u USER [-p PASSWORD]
```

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
kinds of second factor do not work yet.

Exit code: 0 done, 1 error, 2 wrong usage, 130 stopped with Ctrl-C.

Use it only on systems that you own or are allowed to test. The login and the requests show up
in the log of the node.

## What it looks for

**Full control**

| Way | Privileges |
|---|---|
| give itself any role | `Permissions.Modify` on `/` |
| join a group that can do everything | `User.Modify` on this group and on a group that it is in, or on `/access/groups` |
| create a user in such a group | `User.Modify` on the group and `Realm.AllocateUser` on a realm of the type `pve` |
| set a new password for a user who can do everything | `User.Modify` on a group of the user or on `/access/groups`, and `Realm.AllocateUser` on the realm. Not with a token |
| make an API token for `root@pam` | `User.Modify` on `/access/groups`, only on Proxmox VE 8 |

An account needs `Sys.Audit` on `/access` to see what groups and other users may do. Without it
the answer can be `MAYBE`, with the names of the groups and users that it can take over.

**Guests**

| Way | Privileges |
|---|---|
| run commands, set a password, write or read files with the guest agent | `VM.GuestAgent.*`, on Proxmox VE 8 `VM.Monitor`. If the agent is off, also `VM.Config.Options` and `VM.PowerMgmt` |
| set a new password or SSH key with cloud-init | `VM.Config.Cloudinit` and `VM.PowerMgmt`. On Proxmox VE 8, `VM.Config.Network` instead of the first is enough |
| start a virtual machine from another CD | `VM.Config.CDROM`, `VM.PowerMgmt`, `VM.Console` and a CD image in a storage |
| turn the console of a container into a root shell | `VM.Console`, `VM.Config.Options` and `VM.PowerMgmt` |
| restore a container over itself with a new root password | `VM.Backup`, `VM.PowerMgmt`, `VM.Console` and `Datastore.AllocateSpace`, only on Proxmox VE 9 |
| copy the guest and open the copy | `VM.Backup` or `VM.Clone`, and `VM.Allocate` and more on a new guest, on `/vms` or in a pool |
| open an existing backup as a new guest | `Datastore.Allocate` on the storage, and the same rights on a new guest |

**Backups**

| Way | Privileges |
|---|---|
| delete a backup | `VM.Backup` on the guest and `Datastore.AllocateSpace` on the storage |
| delete all but the newest backup of every guest | `Datastore.Allocate` on the storage |

Both also allow it to remove the protection of a protected backup, and to read single files out
of the backups in a Proxmox Backup Server storage.

## What it does not tell you

`no` means that none of the ways above was found, not that the account is harmless.

- Whether a way works in the end. It reads permissions and settings and does not try them.
  The guest agent may not run, the disk may be encrypted, a user may have a second factor.
  The agent of Red Hat Enterprise Linux and its relatives allows setting a password, but no
  commands and files, unless somebody changed that.
- Known holes in old versions of Proxmox VE. Keep it up to date.
- What the backup server allows. It has permissions of its own.
- What an account can do with rights on nodes and storages, such as `Sys.Modify` or
  `Datastore.Allocate` on all of `/storage`.
- Ways over a realm, such as an LDAP server that the account can change, over the disk of one
  guest in another guest, and over devices of the node that a guest uses.
- What an account could do after it joined a group that is strong, but cannot do everything.

## License

Copyright (C) 2026 Hungyu Lin and contributors. GPL-3.0-or-later. See [LICENSE](LICENSE).
