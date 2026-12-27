# Using quenvelt

Which ways it looks for, and what it does not tell you, is in [ways.md](ways.md).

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

This is what it printed on a test node with five guests.

## Options

```
quenvelt TARGET -u USER [-p PASSWORD]
```

Without installing it, write `python3 quenvelt.py` instead of `quenvelt`.

`TARGET` is the name or address of any node of the cluster. `USER` is an account with its realm, such
as `bob@pve` or `bob@pam`, or the full name of an API token, such as `'bob@pve!backup'`. Keep the
single quotes: most shells treat `!` as something special.

| Option | Meaning |
|---|---|
| `-u` | the account or API token, see above |
| `-p` | password, or secret of the token. If you leave it out, `quenvelt` asks for it. With `-p` it ends up in the history of your shell, and other users of your computer can see it while the program runs |
| `-P` | port, if it is not 8006 |
| `--fingerprint` | accept only the certificate with this SHA-256 fingerprint. Proxmox makes its own certificate, which your computer does not trust. The node shows the fingerprint under System, Certificates |
| `-k` | accept any certificate, only for a test network |
| `--json` | print the result as JSON |

Nothing is sent before the certificate is accepted. If it is not trusted, `quenvelt` stops and shows
the fingerprint that it found.

If the account has a second factor, `quenvelt` asks for the code of the authenticator app. Other
kinds of second factor do not work yet. An account from an OpenID Connect realm has no password that
works here, so use an API token of it.

The login and the requests show up in the log of the node.

Exit code: 0 done, 1 error, 2 wrong usage, 130 stopped with Ctrl-C.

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
- **`no`** means that none of [the ways it looks for](ways.md) was found, not that the account is harmless. If
  something that matters could not be read, it says `no way found, but there may be one`, and why.
- **`unprivileged=1`** or **`allow-identity-mismatch=1`** in a way: newer versions refuse the
  restore without this option. Older ones do not know the second one, so it says `if the server asks
  for it` where the version of the package cannot be read.

A line can have several steps, such as `take bob@pve out of the group "guests" and run commands
...`. The account does them one after the other, and the privileges below belong to all of them.

If you use a way in a test, mind that some are not harmless: they restart a guest, replace a
guest with its backup, or change the password of a real user. The text says so.

## JSON

`--json` prints an object with these fields:

| Field | Content |
|---|---|
| `host`, `user`, `version` | what was asked, as which account, and the version of Proxmox VE |
| `full_control` | list of ways to full control. Empty if there is none |
| `maybe` | `groups` that it can put a user into, `users` that it can log in as, and users that it can make `tokens` for, if it may not see what they are allowed to do. `*` stands for names that it may not list. `only` is the condition for the tokens, if there are any |
| `unknown` | why there may be a way to full control, or into more guests, that was not found. An empty `full_control` only means `no` if this and the lists in `maybe` are empty too |
| `guests` | list with `id`, `name`, `type`, `status`, `template` and `ways`. `visible` is false if the server does not list the guest for this account. `status` is `deleted` if only backups or disks are left. If it is not listed, the `type` comes from a backup or a disk, or is empty. `unknown` says why ways may be missing |
| `backups` | list with one entry for each storage: `storage`, its `type`, how many backups are `seen`, of how many it read the settings (`opened`), how many are `deletable`, `maybe` deletable under a condition, and of these `protected`, the numbers of their `guests`, `ways`, and `unknown` |
| `others` | rights that may lead further |
| `notes` | what else you should know, such as what could not be read |

A way has `how`, `needs` (the privileges) and, if something else has to be true, `only`. With
`"reads": true` it only reads.
