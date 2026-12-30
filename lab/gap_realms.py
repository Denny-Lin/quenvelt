"""G13 draft for the disposable PVE acceptance lab; import alone does nothing.

Call ``realm_gap_cases(lab, provider_ready=True)`` from the existing lab runner,
where lab exposes node, Client, look, full, same, by_provider, is_admin and
OWN_PROVIDER. The runner starts/stops its existing OpenID provider once with
servers_of_its_own; this helper never rewrites provider keys or kills processes.

This file has only been compiled locally, not executed against PVE. Root is
used for fixture setup/cleanup. Realm creation and login under test use the
limited actor and the existing provider helper respectively.
"""
import json
import re
import shlex
import uuid
import time


def realm_gap_cases_with_provider(lab, *, cases=None):
    """Use the existing lab provider in a private directory with an owned PID.

    Only its file paths change. Its protocol and signing implementation remain
    the existing lab fixture; this adds no replacement authentication library.
    """
    folder = "/var/tmp/qg13" + uuid.uuid4().hex
    script = folder + "/provider.py"
    pid = None
    made = False

    def node(*args):
        return lab.node(shlex.join([str(x) for x in args]))

    try:
        node("mkdir", "-m", "700", folder)
        made = True
        # Refuse to reuse a service from another case. Port release and startup
        # take place only on the exclusively owned disposable test node.
        node("python3", "-c", "import socket; s=socket.socket(); s.bind(('127.0.0.1',3901)); s.close()")
        text = lab.OPENID.replace("/root/oid.pem", folder + "/oid.pem")
        node("python3", "-c", "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text(sys.argv[2])", script, text)
        started = node("python3", "-c",
                       "import subprocess,sys; f=open(sys.argv[2],'w'); "
                       "p=subprocess.Popen(['python3',sys.argv[1]],stdout=f,stderr=subprocess.STDOUT,start_new_session=True); print(p.pid)",
                       script, folder + "/provider.log")
        pid = int(started.strip())
        probe = ("import urllib.request,json; "
                 "r=json.load(urllib.request.urlopen('http://127.0.0.1:3901/.well-known/openid-configuration',timeout=2)); "
                 "assert r['issuer']=='http://127.0.0.1:3901'")
        for attempt in range(15):
            try:
                node("python3", "-c", probe)
                break
            except RuntimeError:
                if attempt == 14:
                    raise
                time.sleep(1)
        (cases or realm_gap_cases)(lab, provider_ready=True)
    finally:
        if pid is not None:
            # Check exact cmdline before signalling. Do not kill a reused PID
            # or any provider belonging to another case.
            stop = ("import os,pathlib,signal,sys,time; p=int(sys.argv[1]); "
                    "f=pathlib.Path('/proc')/str(p)/'cmdline'; "
                    "args=f.read_bytes().split(b'\\0') if f.exists() else []; "
                    "assert not args or len(args)>1 and args[1].decode()==sys.argv[2]; "
                    "os.kill(p,signal.SIGTERM) if args else None; time.sleep(1)")
            node("python3", "-c", stop, pid, script)
        if made:
            node("python3", "-c",
                 "import pathlib,shutil,sys; p=pathlib.Path(sys.argv[1]); "
                 "assert p.parent==pathlib.Path('/var/tmp') and p.name.startswith('qg13'); shutil.rmtree(p)", folder)


def realm_gap_cases(lab, *, provider_ready=False, tag=None):
    if not provider_ready:
        raise RuntimeError("Start the existing lab OpenID provider first; its lifecycle belongs to the runner")
    tag = tag or "qg13" + uuid.uuid4().hex[:8]
    if not re.fullmatch(r"qg13[a-z0-9]{1,16}", tag):
        raise ValueError("Use an isolated qg13-prefixed alphanumeric tag")

    def root(method, path, /, **params):
        args = ["pvesh", method, path]
        for key, value in params.items():
            args += ["--" + {"output_format": "output-format"}.get(key, key), str(value)]
        return lab.node(shlex.join(args))

    def listed(path):
        return json.loads(root("get", path, output_format="json"))

    def must(label, actual, expected):
        lab.same(label, actual, expected)
        if actual != expected:
            raise AssertionError(label)

    # Refuse to reuse any pre-existing names or stale ACL references. In
    # particular, never use the existing user()/role() delete-or-replace helpers.
    inventories = [(listed("/access/domains"), "realm"), (listed("/access/users"), "userid"),
                   (listed("/access/groups"), "groupid"), (listed("/access/roles"), "roleid")]
    occupied = [r[key] for rows, key in inventories for r in rows if str(r[key]).startswith(tag)]
    occupied += [str(r) for r in listed("/access/acl") if tag in json.dumps(r)]
    if occupied:
        raise RuntimeError("Reserved G13 namespace is already in use: " + repr(occupied))
    custom = [r["realm"] for r in inventories[0][0] if r["realm"] not in ("pve", "pam")]
    if custom:
        raise RuntimeError("Run this isolated realm case before other custom realms, or after their cleanup: " + repr(custom))

    # Every case gets separate names; a failed/disabled case cannot borrow the
    # previous case's authenticated target or realm configuration.
    modes = ("existing", "group", "disabled", "expired", "leaf_only", "no_realm_right")
    for index, mode in enumerate(modes):
        stem = f"{tag}{index}"
        realm, actor, target, group = stem + "r", stem + "a@pve", "victim@" + stem + "r", stem + "g"
        realm_role, audit_role = stem + "R", stem + "A"
        password = "lab-only-" + uuid.uuid4().hex
        undo = []
        label = "G13 " + mode

        def create(path, /, *, cleanup_path, **params):
            root("create", path, **params)
            undo.append(("object", cleanup_path, {}))

        def grant(path, role, *, owner, kind="users"):
            args = dict(path=path, roles=role, propagate=1, **{kind: owner})
            root("set", "/access/acl", **args)
            undo.append(("acl", "/access/acl", {**args, "delete": 1}))

        try:
            create("/access/roles", cleanup_path=f"/access/roles/{realm_role}", roleid=realm_role, privs="Realm.Allocate")
            create("/access/roles", cleanup_path=f"/access/roles/{audit_role}", roleid=audit_role, privs="Sys.Audit")
            create("/access/users", cleanup_path=f"/access/users/{actor}", userid=actor, password=password)
            grant("/access", audit_role, owner=actor)
            if mode != "no_realm_right":
                grant(f"/access/realm/{realm}" if mode == "leaf_only" else "/access/realm", realm_role, owner=actor)

            create("/access/domains", cleanup_path=f"/access/domains/{realm}", realm=realm, type="ldap",
                   server1="127.0.0.1", port=3891, base_dn="dc=lab", user_attr="uid")
            user_fields = {"userid": target, "enable": int(mode != "disabled"), "expire": 1 if mode == "expired" else 0}
            if mode == "group":
                create("/access/groups", cleanup_path=f"/access/groups/{group}", groupid=group)
                user_fields["groups"] = group
            create("/access/users", cleanup_path=f"/access/users/{target}", **user_fields)
            grant("/", "Administrator", owner=group if mode == "group" else target,
                  kind="groups" if mode == "group" else "users")

            # This is the missing-realm state, obtained through the supported
            # delete operation. We do not edit user.cfg or delete the user.
            root("delete", f"/access/domains/{realm}")
            must(label + ": realm absent", realm in {r["realm"] for r in listed("/access/domains")}, False)
            must(label + ": user retained", target in {r["userid"] for r in listed("/access/users")}, True)
            acl_owner = group if mode == "group" else target
            must(label + ": ACL retained", any(r.get("ugid") == acl_owner and r.get("roleid") == "Administrator"
                                               for r in listed("/access/acl")), True)
            c = lab.Client(actor, password)
            status, effective = c("GET", "/access/permissions")
            must(label + ": permissions readable", status, 200)
            all_privs = {p for values in effective.values() for p in values}
            must(label + ": no user-creation privilege", bool(all_privs & {"User.Modify", "Realm.AllocateUser"}), False)
            expected = mode in ("existing", "group")
            report = lab.look(actor, password)
            claim = any(realm in w and target in w for w in lab.full(report))
            must(label + ": scanner names the missing realm", claim, expected)
            must(label + ": actor is not admin beforehand", lab.is_admin(c), False)

            # The operation under test is performed only by the restricted
            # actor. There is no root fallback on refusal.
            status, response = c("POST", "/access/domains", realm=realm, type="openid", autocreate=0, **lab.OWN_PROVIDER)
            if mode in ("leaf_only", "no_realm_right"):
                must(label + ": realm creation denied", status, 403)
                continue
            must(label + ": creates missing realm", status, 200)
            logged_in = lab.by_provider(realm, "victim")
            must(label + ": resulting principal is admin", lab.is_admin(logged_in), expected)
            if expected:
                must(label + ": same retained identity", logged_in.user, target)
            else:
                # A token-bearing Client would show that login itself was
                # accepted even if a later privilege check happened to fail.
                must(label + ": disabled/expired login refused", isinstance(logged_in, lab.Client), False)
        finally:
            cleanup_errors = []
            for kind, path, params in reversed(undo):
                try:
                    # DELETE of a realm may already have happened above.
                    if kind == "object" and path.startswith("/access/domains/"):
                        if path.rsplit("/", 1)[1] not in {r["realm"] for r in listed("/access/domains")}:
                            continue
                    root("set" if kind == "acl" else "delete", path, **params)
                except Exception as error:
                    cleanup_errors.append(f"{path}: {error}")
            lab.same(label + ": cleanup", cleanup_errors, [])
            if cleanup_errors:
                raise RuntimeError("G13 cleanup incomplete; stop this lab batch: " + repr(cleanup_errors))

