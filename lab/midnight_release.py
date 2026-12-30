"""Owned, disposable backup-name fixtures and authoritative pruning previews."""
import json
import hashlib
from pathlib import Path
import shlex
import types
import uuid


def previous_property_tool(current):
    """Replay the exact preceding source against the same real API responses."""
    source = Path(current.__file__).read_bytes()
    change = b"        if not part.strip():\n            continue\n"
    assert source.count(change) == 1, "the candidate parser changed"
    previous = source.replace(change, b"", 1)
    assert hashlib.sha256(previous).hexdigest() == (
        "0a91cf2fbab5c6f86814fdf44c474a78415087730a114e1137690e634cf6d4eb"
    ), "the historical source no longer matches"
    module = types.ModuleType("previous_property_tool")
    module.__file__ = current.__file__
    exec(compile(previous, "previous-property-tool.py", "exec"), module.__dict__)
    return module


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
