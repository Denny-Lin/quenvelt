# latchwend

**Show how far one Proxmox VE account or API token can reach.**

A backup job, a monitoring script or a helpdesk account on Proxmox VE often has more rights than
its owner thinks. `latchwend` logs in with one account, reads the permissions and says what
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
git clone https://github.com/Denny-Lin/latchwend.git
cd latchwend
python3 latchwend.py --help
```

## Use

```
latchwend TARGET -u USER [-p PASSWORD]
```

`TARGET` is the name or address of any node of the cluster. `USER` is an account with its
realm, such as `bob@pve` or `bob@pam`, or the full name of an API token, such as
`'bob@pve!backup'`. Keep the single quotes: most shells treat `!` as something special.

| Option | Meaning |
|---|---|
| `-p` | password, or secret of the token. If you leave it out, `latchwend` asks for it, and it does not end up in your shell history |
| `-P` | port, if it is not 8006 |
| `-k` | accept a certificate that is not trusted. Without it, `latchwend` stops before it sends the password, and shows the fingerprint |
| `--json` | print the result as JSON |

If the account has a second factor, `latchwend` asks for the code of the authenticator app. Other
kinds of second factor do not work yet.

Exit code: 0 done, 1 error, 2 wrong usage, 130 stopped with Ctrl-C.

Use it only on systems that you own or are allowed to test. The login and the requests show up
in the log of the node.

## What it looks for

**Full control**

| Way | Privileges |
|---|---|
| give itself any role | `Permissions.Modify` on `/` |
| join a group that can do everything | `User.Modify` on the group |
| create a user in such a group | `User.Modify` on the group and `Realm.AllocateUser` |
| set a new password for a user who can do everything | `User.Modify` and `Realm.AllocateUser`, not with a token |

An account needs `Sys.Audit` on `/access` to see what groups and other users may do. Without it
the answer can be `MAYBE`, with the names of the groups it can get into.

**Guests**

| Way | Privileges |
|---|---|
| run commands, write or read files with the guest agent | `VM.GuestAgent.*`, on Proxmox VE 8 `VM.Monitor` |
| set a new password or SSH key with cloud-init | `VM.Config.Cloudinit` and `VM.PowerMgmt` |
| start a virtual machine from another CD | `VM.Config.CDROM`, `VM.PowerMgmt`, `VM.Console` and a CD image in a storage |
| turn the console of a container into a root shell | `VM.Console` and `VM.Config.Options` |
| copy the guest and open the copy | `VM.Backup` or `VM.Clone`, and `VM.Allocate` and more on a new guest |

**Backups**

To delete a backup, an account needs `VM.Backup` on the guest and `Datastore.AllocateSpace` on
the storage. The same two are enough to remove the protection of a protected backup. On a
Proxmox Backup Server storage they are also enough to read single files out of the backup.

## What it does not tell you

- Whether the way works in the end. It reads permissions and settings and does not try them.
  The guest agent may not run, the disk may be encrypted, a user may have a second factor.
- Known holes in old versions of Proxmox VE. Keep it up to date.
- What the backup server allows. It has permissions of its own.
- Ways over a realm, such as an LDAP server that the account can change, and ways over the
  disk of one guest in another guest.
- What an account could do after it joined a group that is strong, but cannot do everything.

## License

Copyright (C) 2026 Hungyu Lin and contributors. GPL-3.0-or-later. See [LICENSE](LICENSE).
