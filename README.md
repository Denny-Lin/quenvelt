# quenvelt

**Show how far one Proxmox VE account or API token can reach.** For Proxmox VE 8 and 9.

Proxmox shows which privileges an account has, but not what they add up to. `quenvelt` logs in with
one account and works out whether it can:

- get full control of Proxmox
- take over virtual machines and containers: get in as root or administrator, or open a copy
- delete backups, including protected ones

> **First version.** It does not find everything yet (see the
> [known gaps](https://github.com/Denny-Lin/quenvelt/issues/1), help is welcome), so a `no` does not
> prove that an account is harmless. Use it only on systems that you own or are allowed to test.

## Features

- Covers every guest that the account can see or that its permissions name, or that has a backup it
  can see or a disk it can open
- Explains the ways it finds: what to do, the main privileges and what else has to be true
- Follows several steps, such as joining a group first
- Only reads: apart from the login, it sends nothing but GET requests
- Knows which rules changed between versions until December 2026, also within 8 and within 9
- One Python file without dependencies, and JSON output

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
    ...
    - set a new password or SSH key with cloud-init and restart it (if cloud-init is installed in it)
        with VM.Config.Cloudinit, VM.PowerMgmt
    ...
  ...
  201 old
    - back it up and restore it over itself with a new root password
        with VM.Backup, VM.PowerMgmt, VM.Console, Datastore.AllocateSpace on /storage/local, Datastore.AllocateSpace on /storage/disks

Backups it can delete: 4 of 5, and maybe 1 more
  nightly: 4, of guests 100, 101, 200
    - delete them
        with VM.Backup, Datastore.AllocateSpace on /storage/nightly
    1 protected, but it can remove the protection
  ...
```

This is part of what it printed on a test node with five guests. `100 files` is guest 100 with the
name `files`, and `nightly` is a storage. The fourth guest, 101, is left out here: all its ways have
a condition in brackets. See [all of it](https://github.com/Denny-Lin/quenvelt/blob/main/docs/usage.md#example).

## Installation

You need Python 3.9 or later.

```
pipx install quenvelt
quenvelt --help
```

Or download the single file [quenvelt.py](https://raw.githubusercontent.com/Denny-Lin/quenvelt/main/quenvelt.py)
and write `python3 quenvelt.py` instead of `quenvelt`.

After a successful report in a terminal, quenvelt checks PyPI for a newer release and prints
upgrade instructions if one is available. The version check sends no Proxmox account, address,
or report data. Use `--no-update-check` to skip it. JSON and redirected output skip it as well.

## Usage

With an account (it asks for the password):

```
quenvelt 10.0.0.5 -u bob@pve
```

With an API token (it asks for the secret):

```
quenvelt 10.0.0.5 -u 'bob@pve!backup'
```

If your computer does not trust the certificate of the node, `quenvelt` stops and shows its
fingerprint. If this is the fingerprint of your node, run the command again with `--fingerprint` and
this value. Use `-k`, which accepts any certificate, only in a test network.

## Documentation

- [Usage](https://github.com/Denny-Lin/quenvelt/blob/main/docs/usage.md): all options, how to read the answer, and the JSON output
- [Ways](https://github.com/Denny-Lin/quenvelt/blob/main/docs/ways.md): what it looks for, with the privileges, and what it does not tell you

## Contributing

Bug reports, results from other Proxmox VE versions and pull requests are welcome, see
[CONTRIBUTING.md](https://github.com/Denny-Lin/quenvelt/blob/main/CONTRIBUTING.md). Contributors have to agree to a
[license agreement](https://github.com/Denny-Lin/quenvelt/blob/main/CLA.md) before their first pull request can be merged.

## License

Copyright (C) 2026 Hungyu Lin and contributors. GPL-3.0-or-later. See
[LICENSE](https://github.com/Denny-Lin/quenvelt/blob/main/LICENSE).
