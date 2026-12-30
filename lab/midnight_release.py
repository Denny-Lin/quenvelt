"""Owned, disposable backup-name fixtures and authoritative pruning previews."""
import json
import hashlib
from pathlib import Path
import shlex
import subprocess
import types
import uuid


def historical_tool(current, commit, digest):
    """Replay an immutable, hash-checked source against the same real API responses."""
    previous = subprocess.run(["git", "show", commit + ":quenvelt.py"], check=True,
                              capture_output=True).stdout
    assert hashlib.sha256(previous).hexdigest() == digest, "the historical source does not match"
    module = types.ModuleType("historical_tool")
    module.__file__ = current.__file__
    exec(compile(previous, "previous-property-tool.py", "exec"), module.__dict__)
    return module


def previous_property_tool(current):
    return historical_tool(current, "0a07be84f683d19a0ab58463d63c9ed9c41380a0",
                           "0a91cf2fbab5c6f86814fdf44c474a78415087730a114e1137690e634cf6d4eb")


def pool_donation(env):
    """A parent-pool role can reach a helper even when a guest denies its donor."""
    from next_release import Fixture
    number = 835896
    fixture = Fixture(env, {number})
    current = env["quenvelt"]
    previous_hash = "ff574359f788c5ea763997bd5cca74edfe0a970bb8de264c4c607ccb0a71c74d"
    previous = historical_tool(current, "9d850409b22ee5f470e1c8d492559ed8eeda50d9", previous_hash)
    pools = []
    member = None
    try:
        base = fixture.make("qemu", number)
        parent = "gift-" + fixture.tag
        child = parent + "/child"
        for name in (parent, child):
            fixture.expect("pool gift: create owned pool " + name, fixture.root(
                "POST", "/pools", poolid=name, comment=fixture.tag)[0], 200)
            pools.append(name)
        fixture.expect("pool gift: put owned guest in child", fixture.root(
            "PUT", "/pools", poolid=child, vms=number)[0], 200)
        member = child
        fixture.task(fixture.root, "POST", base + "/status/start")
        assert env["agent_up"](number, 300), "owned pool-gift agent did not start"
        group = fixture.group("helpers")
        ability = "VM.GuestAgent.Unrestricted" if env["NINE"] else "VM.Monitor"
        grant = fixture.role("PoolGift", ["Pool.Allocate", "Pool.Audit", "VM.Audit", ability])
        users = fixture.role("GiftUsers", ["User.Modify"])
        realm = fixture.role("GiftRealm", ["Realm.AllocateUser"])
        identity, actor = fixture.user("donor", [
            ("/access", "PVEAuditor"), ("/access/groups/" + group, users),
            ("/access/realm/pve", realm), ("/pool/" + parent, grant),
            (f"/vms/{number}", "NoAccess"),
        ])
        fixture.expect("pool gift: donor cannot run a guest command", fixture.exec_request(
            actor, base + "/agent", "id -u")[0], 403)
        report = env["look"](*identity)
        predicted = any("give this user" in w["how"] and "/pool/" + parent in w["how"]
                        for g in report["guests"] if g["id"] == number for w in g["ways"])
        try:
            env["quenvelt"] = previous
            old_report = env["look"](*identity)
        finally:
            env["quenvelt"] = current
        old_predicted = any("give this user" in w["how"] and "/pool/" + parent in w["how"]
                            for g in old_report["guests"] if g["id"] == number for w in g["ways"])
        # The endpoint normally lists pools for authenticated accounts. A denied
        # intermediary read must still be distinguished from a successful empty list.
        pool_before_hash = "86962375ed114e642a7b4240125c2be04200493f6fa0d130186031b2669f43ad"
        pool_before = historical_tool(current, "0001d367e1b68c253067b31526bba1598ce5f5e5", pool_before_hash)
        failed_reads = []
        for tool in (pool_before, current):
            original_get = tool.Api.get

            def denied_list(api, where, _get=original_get, _tool=tool, **params):
                if where == "/pools" and not params:
                    raise _tool.Refused(403, "controlled pool-list denial")
                return _get(api, where, **params)

            try:
                tool.Api.get = denied_list
                env["quenvelt"] = tool
                blocked = env["look"](*identity)
                failed_reads.append(any("the pools could not be read: 403" in note
                                        for note in blocked["notes"]))
            finally:
                tool.Api.get = original_get
                env["quenvelt"] = current
        print("POOL_LIST_READ_OBSERVATION " + json.dumps(dict(
            controlled_fault=True, previous_sha256=pool_before_hash,
            previous_warning=failed_reads[0], warning=failed_reads[1])), flush=True)
        env["same"]("pool gift: denied inventory keeps a warning", failed_reads, [False, True])
        fresh, secret = fixture.tag + "recipient@pve", "lab-" + uuid.uuid4().hex
        fixture.expect("pool gift: donor creates owned helper", actor(
            "POST", "/access/users", userid=fresh, password=secret, groups=group)[0], 200)
        fixture.users.append(fresh)
        recipient = env["Client"](fresh, secret)
        fixture.expect("pool gift: helper has no guest command before donation", fixture.exec_request(
            recipient, base + "/agent", "id -u")[0], 403)
        fixture.expect("pool gift: donor grants the parent role to helper", actor(
            "PUT", "/access/acl", path="/pool/" + parent, users=fresh,
            roles=grant, propagate=1)[0], 200)
        fixture.grants.append(("/pool/" + parent, fresh, grant))
        fixture.expect("pool gift: helper runs as root in the child guest",
                       fixture.exec(recipient, number, "id -u").strip(), "0")
        print("POOL_GIFT_OBSERVATION " + json.dumps(dict(
            pool=child, grant_path="/pool/" + parent, predicted=predicted,
            previous_predicted=old_predicted, previous_sha256=previous_hash,
            actual_root=True, guests=report["guests"], unknown=report["unknown"])), flush=True)
        env["same"]("pool gift: report includes the demonstrated child-pool route", predicted, True)

        fixture.expect("pool gift: remove only helper's parent grant", fixture.root(
            "PUT", "/access/acl", path="/pool/" + parent, users=fresh,
            roles=grant, delete=1)[0], 200)
        fixture.expect("pool gift: unpropagated parent grant is accepted", actor(
            "PUT", "/access/acl", path="/pool/" + parent, users=fresh,
            roles=grant, propagate=0)[0], 200)
        fixture.expect("pool gift: unpropagated grant cannot reach child guest", fixture.exec_request(
            recipient, base + "/agent", "id -u")[0], 403)
        fixture.expect("pool gift: restore helper's propagated grant", actor(
            "PUT", "/access/acl", path="/pool/" + parent, users=fresh,
            roles=grant, propagate=1)[0], 200)

        # The smaller propagated role must not be dropped just because a larger,
        # unpropagated role contains its privileges.
        agent_role = fixture.role("PoolAgent", ["Pool.Audit", "VM.Audit", ability])
        observe = fixture.role("PoolObserve", ["Pool.Audit"])
        fixture.expect("pool gift: make the donor's larger role local", fixture.root(
            "PUT", "/access/acl", path="/pool/" + parent, users=identity[0],
            roles=grant, propagate=0)[0], 200)
        for path, role in (("/pool/" + parent, agent_role), ("/pool", observe)):
            fixture.expect("pool gift: add the smaller propagated donor role", fixture.root(
                "PUT", "/access/acl", path=path, users=identity[0], roles=role, propagate=1)[0], 200)
            fixture.grants.append((path, identity[0], role))
        fixture.expect("pool gift: remove the helper grant for split control", fixture.root(
            "PUT", "/access/acl", path="/pool/" + parent, users=fresh,
            roles=grant, delete=1)[0], 200)
        split_report = env["look"](*identity)
        split_predicted = any("give " in w["how"] and agent_role in w["how"]
                              for g in split_report["guests"] if g["id"] == number for w in g["ways"])
        fixture.expect("pool gift: donate the larger role without propagation", actor(
            "PUT", "/access/acl", path="/pool/" + parent, users=fresh,
            roles=grant, propagate=0)[0], 200)
        fixture.expect("pool gift: donate the smaller role with propagation", actor(
            "PUT", "/access/acl", path="/pool/" + parent, users=fresh,
            roles=agent_role, propagate=1)[0], 200)
        fixture.grants.append(("/pool/" + parent, fresh, agent_role))
        fixture.expect("pool gift: smaller propagated role reaches root command",
                       fixture.exec(recipient, number, "id -u").strip(), "0")
        print("POOL_SPLIT_GIFT_OBSERVATION " + json.dumps(dict(
            predicted=split_predicted, actual_root=True, agent_role=agent_role,
            guests=split_report["guests"])), flush=True)
        env["same"]("pool gift: report keeps the smaller propagated role", split_predicted, True)
        fixture.role("PoolGift", ["Pool.Audit", "VM.Audit", ability])
        fixture.expect("pool gift: missing allocation refuses donation", actor(
            "PUT", "/access/acl", path="/pool/" + parent, users=fresh,
            roles=grant, propagate=1)[0], 403)
    finally:
        if member is not None:
            fixture.expect("pool gift: detach only the owned guest", fixture.root(
                "PUT", "/pools", poolid=member, vms=number, delete=1)[0], 200)
        for name in reversed(pools):
            status, values = fixture.root("GET", "/pools", poolid=name)
            assert status == 200 and len(values) == 1
            assert values[0].get("comment", "").strip() == fixture.tag and not values[0]["members"]
            fixture.expect("pool gift: delete owned empty pool " + name, fixture.root(
                "DELETE", "/pools", poolid=name)[0], 200)
        fixture.finish()


def root_denial(env):
    """Observe the effect of the advertised root ACL grant, not all alternate paths."""
    from next_release import Fixture
    number = 835895
    fixture = Fixture(env, {number})
    current = env["quenvelt"]
    previous_hash = "bc684e1ca666363d04ecaca72ad361e4581dc336731b795a7330f0d2b550607c"
    previous = historical_tool(current, "1fdda2cd1f70638e3ff12a4bf25bf1697b2bb70e", previous_hash)

    def old_report(identity):
        try:
            env["quenvelt"] = previous
            return env["look"](*identity)
        finally:
            env["quenvelt"] = current
    try:
        base = fixture.make("qemu", number)
        role = fixture.role("RootGrant", ["Permissions.Modify"])
        identity, actor = fixture.user("grant", [("/", role)])
        user = identity[0]
        paths = ("/access", "/nodes", "/pool", "/sdn", "/storage", "/mapping", "/vms")
        for denied in (False, True):
            if denied:
                fixture.expect("root grant: reset only this user's Administrator entry", fixture.root(
                    "PUT", "/access/acl", path="/", users=user, roles="Administrator", delete=1)[0], 200)
                for path in paths:
                    fixture.expect("root grant: deny only owned account at " + path, fixture.root(
                        "PUT", "/access/acl", path=path, users=user, roles="NoAccess", propagate=1)[0], 200)
                    fixture.grants.append((path, user, "NoAccess"))
            report = env["look"](*identity)
            old = old_report(identity)
            advertised = [w for w in report["full_control"]
                          if w["how"] == "give itself every right" and
                          "Permissions.Modify on /" in w["needs"]]
            fixture.expect("root grant: actor can add the owned root entry", actor(
                "PUT", "/access/acl", path="/", users=user, roles="Administrator", propagate=1)[0], 200)
            fixture.grants.append(("/", user, "Administrator"))
            permissions = {}
            for path in paths:
                status, value = actor("GET", "/access/permissions", path=path)
                fixture.expect("root grant: read own resulting rights at " + path, status, 200)
                permissions[path] = sorted((value or {}).get(path, {}))
            all_paths = all("Permissions.Modify" in permissions[path] for path in paths)
            status, detail = actor("GET", base + "/config")
            fixture.expect("root grant: actual owned guest config permission", status, 403 if denied else 200)
            # This deletes an absent child entry, so the permission probe changes no ACL.
            status, detail = actor("PUT", "/access/acl", path=f"/vms/{number}",
                                   users=user, roles="NoAccess", delete=1)
            fixture.expect("root grant: actual child ACL permission", status, 403 if denied else 200)
            unqualified = any(not w.get("only") for w in advertised)
            print("ROOT_GRANT_OBSERVATION " + json.dumps(dict(
                denied=denied, advertised=advertised, resulting_permissions=permissions,
                unqualified=unqualified, every_named_path=all_paths,
                previous_sha256=previous_hash,
                previous_unqualified=any(not w.get("only") and w["how"] == "give itself every right"
                                         for w in old["full_control"]))), flush=True)
            fixture.expect("root grant: no unqualified claim contradicts actual rights",
                           unqualified and not all_paths, False)
            fixture.expect("root grant: keep a qualified warning when the ACL is hidden",
                           bool(advertised), True)
            after_report = env["look"](*identity)
            fixture.expect("root grant: certainty after the actual grant",
                           current.is_sure(after_report["full_control"]), not denied)

        # A different account has no direct denial. This verifies a real alternate
        # route, so recognizing the ineffective self grant must not end the search.
        for path in paths:
            if path != "/nodes":
                fixture.expect("root grant: release only this actor's denial at " + path, fixture.root(
                    "PUT", "/access/acl", path=path, users=user, roles="NoAccess", delete=1)[0], 200)
        alternate = env["look"](*identity)
        fixture.expect("root grant: keep a valid alternate account route", any(
            ("create a new user" in w["how"] or
             (not env["NINE"] and w["how"] == "make an API token for root@pam")) and not w.get("only")
            for w in alternate["full_control"]), True)
        print("ROOT_GRANT_ALTERNATE " + json.dumps(alternate["full_control"]), flush=True)
        fresh, secret = fixture.tag + "fresh@pve", "lab-" + uuid.uuid4().hex
        fixture.expect("root grant: actor creates the owned fresh account", actor(
            "POST", "/access/users", userid=fresh, password=secret)[0], 200)
        fixture.users.append(fresh)
        fixture.expect("root grant: actor grants the owned fresh account", actor(
            "PUT", "/access/acl", path="/", users=fresh, roles="Administrator", propagate=1)[0], 200)
        fixture.grants.append(("/", fresh, "Administrator"))
        other = env["Client"](fresh, secret)
        fixture.expect("root grant: fresh account reads the owned guest", other(
            "GET", base + "/config")[0], 200)
        fixture.expect("root grant: remove only the actor's Administrator entry", fixture.root(
            "PUT", "/access/acl", path="/", users=user, roles="Administrator", delete=1)[0], 200)
        fixture.role("RootGrant", ["VM.Audit"])
        fixture.expect("root grant: missing Permissions.Modify refuses the grant", actor(
            "PUT", "/access/acl", path="/", users=user, roles="Administrator", propagate=1)[0], 403)
        missing = env["look"](*identity)
        fixture.expect("root grant: missing right does not advertise the self grant", any(
            w["how"] == "give itself every right" for w in missing["full_control"]), False)

        # Editing only the root role does not edit a different role below it.
        edit = fixture.role("RootEdit", ["Sys.Modify", "Sys.Audit"])
        leaf = fixture.role("RootLeaf", ["VM.Audit"])
        other_identity, editor = fixture.user("edit", [("/", edit), ("/nodes", leaf)])
        before = env["look"](*other_identity)
        old_before = old_report(other_identity)
        fixture.expect("root role: historical source claims the incomplete root-only edit", any(
            w["how"] == "put every right into its own role on /, which is not built in"
            and not w.get("only") for w in old_before["full_control"]), True)
        fixture.expect("root role: do not claim the root role alone is enough", any(
            w["how"] == "put every right into its own role on /, which is not built in"
            and not w.get("only") for w in before["full_control"]), False)
        status, roles = fixture.root("GET", "/access/roles")
        assert status == 200
        every = next(role["privs"] for role in roles if role["roleid"] == "Administrator")
        fixture.expect("root role: actor edits only its root role", editor(
            "PUT", "/access/roles/" + edit, privs=every)[0], 200)
        status, rights = editor("GET", "/access/permissions", path="/nodes")
        fixture.expect("root role: read resulting node rights", status, 200)
        fixture.expect("root role: separate leaf still restricts permissions",
                       "Permissions.Modify" in (rights or {}).get("/nodes", {}), False)
        fixture.expect("root role: actual child ACL remains refused", editor(
            "PUT", "/access/acl", path="/nodes/pve", users=other_identity[0],
            roles="NoAccess", delete=1)[0], 403)
        print("ROOT_ROLE_OBSERVATION " + json.dumps(dict(
            root_role=edit, leaf_role=leaf, advertised=before["full_control"],
            previous_advertised=old_before["full_control"], previous_sha256=previous_hash,
            after_root_role_rights=(rights or {}).get("/nodes", {}))), flush=True)
        fixture.expect("root role: actor may also edit the separate leaf", editor(
            "PUT", "/access/roles/" + leaf, privs=every)[0], 200)
        status, rights = editor("GET", "/access/permissions", path="/nodes/pve")
        fixture.expect("root role: both named edits reach node permissions",
                       (status, "Permissions.Modify" in (rights or {}).get("/nodes/pve", {})), (200, True))
    finally:
        fixture.finish()


def empty_properties(env):
    from next_release import Fixture
    number = 835890
    fixture = Fixture(env, {number})
    previous = previous_property_tool(env["quenvelt"])
    try:
        base = fixture.make("qemu", number)
        right = "VM.GuestAgent.Unrestricted" if env["NINE"] else "VM.Monitor"
        role = fixture.role("AgentEmpty", ["VM.Audit", right])
        identity, actor = fixture.user("agent", [(f"/vms/{number}", role)])

        for setting in ("1", ",1", ", ,enabled=on,type=virtio"):
            fixture.stop("qemu", number)
            fixture.expect("agent property: accepted by the node", fixture.root(
                "PUT", base + "/config", agent=setting)[0], 200)
            stored = fixture.config("qemu", number)["agent"]
            fixture.task(fixture.root, "POST", base + "/status/start")
            assert env["agent_up"](number, 300), "owned agent fixture did not start"
            print("AGENT_PROPERTY_PREFLIGHT " + env["node"](shlex.join([
                "qm", "guest", "exec", str(number), "--", "/bin/sh", "-c",
                "command -v printf; ls -l /bin/printf /usr/bin/printf 2>&1; id -u",
            ]), check=False).strip(), flush=True)
            actual = fixture.exec(actor, number, "id -u").strip()
            fixture.expect("agent property: actor executes as root", actual, "0")
            report = env["look"](*identity)
            guest = next(g for g in report["guests"] if g["id"] == number)
            predicted = any("guest agent" in w["how"] for w in guest["ways"])
            current = env["quenvelt"]
            try:
                env["quenvelt"] = previous
                old_report = env["look"](*identity)
            finally:
                env["quenvelt"] = current
            old_guest = next(g for g in old_report["guests"] if g["id"] == number)
            old_predicted = any("guest agent" in w["how"] for w in old_guest["ways"])
            print("AGENT_PROPERTY_OBSERVATION " + json.dumps(dict(
                requested=setting, stored=stored, actual=True, predicted=predicted,
                previous_predicted=old_predicted,
                previous_sha256="0a91cf2fbab5c6f86814fdf44c474a78415087730a114e1137690e634cf6d4eb",
                ways=guest["ways"], unknown=guest["unknown"])), flush=True)
            env["same"]("agent property: report matches a successful command", predicted, True)

        fixture.stop("qemu", number)
        fixture.expect("agent property: explicit off is accepted", fixture.root(
            "PUT", base + "/config", agent=",0")[0], 200)
        fixture.task(fixture.root, "POST", base + "/status/start")
        status, detail = fixture.exec_request(actor, base + "/agent", "id -u")
        fixture.expect("agent property: explicit off refuses commands", status in (400, 500), True)
        guest = next(g for g in env["look"](*identity)["guests"] if g["id"] == number)
        fixture.expect("agent property: explicit off claims no agent access",
                       any("guest agent" in w["how"] for w in guest["ways"]), False)

        fixture.stop("qemu", number)
        fixture.expect("agent property: restore ordinary setting", fixture.root(
            "PUT", base + "/config", agent=1)[0], 200)
        fixture.role("AgentEmpty", ["VM.Audit"])
        fixture.task(fixture.root, "POST", base + "/status/start")
        fixture.expect("agent property: missing right refuses commands",
                       fixture.exec_request(actor, base + "/agent", "id -u")[0], 403)
        guest = next(g for g in env["look"](*identity)["guests"] if g["id"] == number)
        fixture.expect("agent property: missing right claims no agent access",
                       any("guest agent" in w["how"] for w in guest["ways"]), False)
    finally:
        fixture.finish()


def prune_names(env):
    from next_release import Fixture
    fixture = Fixture(env, ())
    root, node = fixture.root, env["node"]
    storage = "prune-" + fixture.tag
    directory = "/var/tmp/" + storage
    nonce = uuid.uuid4().hex
    created_directory = created_storage = False
    owned_files = set()
    observations = []

    def command(*words):
        return node(shlex.join(words))

    def owned_directory():
        marker = command("cat", directory + "/owner").strip()
        assert marker == nonce, "backup fixture ownership marker changed"

    def remove_files():
        owned_directory()
        present = set(command("find", directory + "/dump", "-mindepth", "1", "-maxdepth", "1",
                              "-printf", "%f\\n").splitlines())
        assert present <= owned_files, ("unexpected file in owned backup directory", present-owned_files)
        for name in sorted(present):
            assert command("cat", directory + "/dump/" + name).strip() == nonce
            command("rm", "--", directory + "/dump/" + name)

    try:
        status, stores = root("GET", "/storage")
        assert status == 200 and not any(s["storage"] == storage for s in stores)
        command("test", "!", "-e", directory)
        command("mkdir", "-m", "700", directory)
        created_directory = True
        node("printf '%s\\n' " + shlex.quote(nonce) + " > " + shlex.quote(directory + "/owner"))
        command("mkdir", directory + "/dump")
        fixture.expect("backup names: create owned storage", root(
            "POST", "/storage", storage=storage, type="dir", path=directory, content="backup")[0], 200)
        created_storage = True
        holder = fixture.role("BackupNames", ["Datastore.Allocate", "Datastore.Audit"])
        identity, actor = fixture.user("prune", [("/storage/" + storage, holder)])
        base = "/nodes/pve/storage/" + storage
        shapes = [
            ("ordinary date", 999999980, "2026_12_01-01_00_00"),
            ("zero year", 999999981, "0000_01_01-00_00_00"),
            ("shifted century", 999999984, "0400_02_29-00_00_00"),
            ("wide month", 999999982, "2026_０１_01-00_00_00"),
            ("wide day", 999999983, "2026_01_０１-00_00_00"),
        ]
        for label, number, stamp in shapes:
            remove_files()
            names = [f"vzdump-qemu-{number}-{stamp}." + extension
                     for extension in ("vma", "vma.zst")]
            for name in names:
                owned_files.add(name)
                node("printf '%s\\n' " + shlex.quote(nonce) + " > " +
                     shlex.quote(directory + "/dump/" + name))
            status, inventory = actor("GET", base + "/content", content="backup")
            fixture.expect(label + ": actor lists both owned files", (status, len(inventory)), (200, 2))
            status, preview = actor("GET", base + "/prunebackups", prune_backups="keep-last=1")
            fixture.expect(label + ": real pruning preview is allowed", status, 200)
            fixture.expect(label + ": real preview includes both files", len(preview), 2)
            expected = sum(item["mark"] == "remove" for item in preview)
            report = env["look"](*identity)
            entry = next(b for b in report["backups"] if b["storage"] == storage)
            observations.append(dict(label=label, inventory=inventory, preview=preview,
                                     expected=expected, reported=entry))
            print("BACKUP_NAME_OBSERVATION " + json.dumps(observations[-1], ensure_ascii=True), flush=True)
            # Keep observing all shapes even if a candidate answer is wrong.
            env["same"](label + ": report agrees with real preview", entry["deletable"], expected)

        fixture.role("BackupNames", ["Datastore.Audit"])
        # PVE 8 permits an auditor to read a preview. Check the mutating method separately;
        # the only files present here are the owned, nonstandard names of the last shape.
        fixture.expect("backup names: missing Allocate rejects pruning",
                       actor("DELETE", base + "/prunebackups", prune_backups="keep-last=1")[0], 403)
        report = env["look"](*identity)
        entry = next(b for b in report["backups"] if b["storage"] == storage)
        fixture.expect("backup names: missing Allocate claims no deletion", entry["deletable"], 0)
    finally:
        try:
            if created_storage:
                status, config = root("GET", "/storage/" + storage)
                assert status == 200 and config["type"] == "dir" and config["path"] == directory
                owned_directory()
                fixture.expect("backup names: remove owned storage definition",
                               root("DELETE", "/storage/" + storage)[0], 200)
            if created_directory:
                remove_files()
                command("rmdir", directory + "/dump")
                command("rm", "--", directory + "/owner")
                command("rmdir", directory)
        finally:
            fixture.finish()
