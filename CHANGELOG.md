# Changes

## Unreleased

- Show upgrade instructions in an interactive terminal when PyPI has a newer release.
  Use `--no-update-check` to disable the version check.

## 0.2.0

- Report a denied pool-list read instead of silently losing ways through pools.
- Follow delegated pool roles into nested pools when another account can use them.
  Keep unpropagated roles local, and use conservative propagation when group entries disagree.
  A smaller propagated role is retained when a larger local role covers the same privileges.
- Keep deeper permission overrides when judging a root grant or a role change.
  A hidden ACL keeps the root grant conditional; the search continues for other accounts
  when granting rights to the current account cannot reach every path. Separate root and
  deeper roles stay separate, and both sides of a limited token name the roles to change.
- Ignore empty and whitespace-only pieces in property strings, as the node does.
  A leading empty piece no longer hides an enabled guest agent or a disk's volume.
- Match the node's interpretation of backup dates when counting what pruning can remove.
  Keep files whose archive parsing failed out of the standard-name retention groups.
- Use readable current guest settings for locks, rather than the cluster's cached lock.
  Configuration paths retain the unlock prerequisite, obsolete cached locks no longer block
  them, and an unreadable configuration keeps the cached lock as a fallback.
- Read the current node status when the cluster lists a transient QMP state, such as
  `prelaunch`, or omits the state. A failed status read remains unknown, so cloning a running
  guest cannot lose its stop prerequisite and a stale state does not hide a valid restore.
- Use readable current settings when a template becomes an ordinary guest again.
  A stale cluster template flag no longer hides direct access or the stop requirement for cloning.
- Keep disabled and expired helper accounts as candidates when the account may reactivate them
  before adding a useful group. Retain the reactivation prerequisite and token-version rules.
- Consider preparing an existing realm user by adding a useful group before logging in through
  a provider the account can configure. Keep one suitable helper per realm.
- Choose the provider after preparing those groups. A helper that becomes a password
  administrator may need a password-capable LDAP login instead of OpenID.
- Include restores after removing a guest's protection when the account has `VM.Config.Options`.
  Attribute that right to the guest whose protection must be removed, before restoring.
- Check for room before adding a CD or managed cloud-init drive. Replacing an attached hard
  disk requires `VM.Config.Disk` and a drive the guest can spare.
- Recognize a restore with `start=1` when the account can start the guest before a pool change
  and can open it afterwards, while keeping the two sets of rights separate.
- Recognize an ordinary NoCloud data CD without a managed cloud-init drive. Keep the guest's
  datasource and installed boot system as prerequisites, and check for a usable CD slot.
- Recognize booting another already-attached disk without requiring image-upload rights.
  Keep the usable administrator login and unencrypted data disks as conditions.
- Include the contributor agreement linked from the contribution guide in source distributions.

Windows guest and Cloudbase-Init validation completed on Proxmox VE 8. Full
validation on Proxmox VE 9 remains pending after Windows setup timed out in the
GitHub Actions test environment. See [issue #3](https://github.com/Denny-Lin/quenvelt/issues/3).
