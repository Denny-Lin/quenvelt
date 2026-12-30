"""Give test accounts typical rights on the test node, ask the tool what they can do,
and then do it. What the tool says must work, and what it does not say must be refused."""

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import ssl
import struct
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, ".")
import quenvelt  # noqa: E402

HOST, PORT = "127.0.0.1", 8006
NINE = os.environ["PVE"] == "9"
TLS = ssl.create_default_context()
TLS.check_hostname, TLS.verify_mode = False, ssl.CERT_NONE
failed = []


def node(command, check=True):
    done = subprocess.run(
        ["bash", "lab/vm.sh", "run", command], capture_output=True, text=True, timeout=900
    )
    if check and done.returncode:
        raise RuntimeError(f"{command}\n{done.stdout}{done.stderr}")
    return done.stdout


class Client:
    """A small client of its own, so that no mistake of the tool can hide here."""

    def __init__(self, user, secret):
        self.user, self.secret, self.head = user, secret, {}
        if "!" in user:
            self.head["Authorization"] = f"PVEAPIToken={user}={secret}"
        else:
            status, data = self("POST", "/access/ticket", username=user, password=secret)
            assert status == 200, (user, status, data)
            self.head["Cookie"] = "PVEAuthCookie=" + urllib.parse.quote(data["ticket"], safe="")
            self.head["CSRFPreventionToken"] = data["CSRFPreventionToken"]

    def __call__(self, method, path, /, **params):
        literal = {"base_dn", "user_attr"}  # LDAP uses underscores for these API parameters.
        values = {k if k in literal else k.replace("_", "-"): v
                  for k, v in params.items()}
        text = urllib.parse.urlencode(values)
        url = f"https://{HOST}:{PORT}/api2/json{path}"
        body = None
        if method in ("GET", "DELETE"):
            url += "?" + text if text else ""
        elif any(isinstance(value, (list, dict)) for value in values.values()):
            body = json.dumps(values).encode()
        else:
            body = text.encode()
        headers = dict(self.head)
        if body is not None and any(isinstance(value, (list, dict)) for value in values.values()):
            headers["Content-Type"] = "application/json"
        ask = urllib.request.Request(url, body, headers, method=method)
        try:
            with urllib.request.urlopen(ask, context=TLS, timeout=120) as answer:
                return answer.status, json.loads(answer.read())["data"]
        except urllib.error.HTTPError as error:
            return error.code, error.reason + " " + error.read().decode("utf-8", "replace")[:300]

    def task(self, method, path, /, seconds=900, **params):
        """Start a task and wait for it. Returns "OK" or what went wrong."""
        status, upid = self(method, path, **params)
        if status != 200:
            return f"{status} {upid}"
        end = time.time() + seconds
        while time.time() < end:
            status, now = self("GET", f"/nodes/pve/tasks/{urllib.parse.quote(upid, safe='')}/status")
            if status == 200 and now["status"] == "stopped":
                if ("migrat" in path or "vzdump" in path or "start" in path) and now["exitstatus"] != "OK":
                    lines = self("GET", f"/nodes/pve/tasks/{urllib.parse.quote(upid, safe='')}/log", limit=60)[1]
                    print("\n".join("      | " + str(line.get("t")) for line in lines))
                return now["exitstatus"]
            time.sleep(2)
        return "timeout"

    def shell(self, base, commands, seconds=60, trace=None):
        """Type (text, wait) steps, or wait for a regex in (text, wait, regex) steps.

        A regex step must finish before the next input is sent. trace prints all
        console output, including partial output on a timeout or a broken connection.
        An empty first regex step passively checks output already received on connection.
        """
        import socket

        status, data = self("POST", base + "/termproxy")
        assert status == 200, (status, data)
        query = urllib.parse.urlencode({"port": data["port"], "vncticket": data["ticket"]})
        raw = TLS.wrap_socket(socket.create_connection((HOST, PORT), 30))
        lines = [
            f"GET /api2/json{base}/vncwebsocket?{query} HTTP/1.1",
            f"Host: {HOST}:{PORT}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Protocol: binary",
            "Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)).decode(),
        ] + [f"{k}: {v}" for k, v in self.head.items()]
        raw.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())

        def send(text):
            data_, mask = text.encode(), os.urandom(4)
            size = len(data_)
            head = bytes([0x82, 0x80 | size]) if size < 126 else struct.pack("!BBH", 0x82, 0xFE, size)
            raw.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data_)))

        rest = bytearray()

        def messages():
            """The text of all messages that have arrived completely."""
            text = b""
            while len(rest) > 1:
                size, start = rest[1] & 127, 2
                if size > 125:
                    start = 4 if size == 126 else 10
                    size = int.from_bytes(rest[2:start], "big")
                if len(rest) < start + size:
                    break
                text += rest[start:start + size]
                del rest[:start + size]
            return text

        def read(wait):
            raw.settimeout(1)
            got, end = b"", time.time() + wait
            while time.time() < end:
                try:
                    part = raw.recv(65536)
                except (TimeoutError, socket.timeout):
                    continue
                if not part:
                    break
                got += part
            if not hello:
                hello.append(1)
                got, _, more = got.partition(b"\r\n\r\n")
                rest.extend(more)
                return got.decode("utf-8", "replace")
            rest.extend(got)
            return messages().decode("utf-8", "replace")

        captured = []

        def read_prompt(wait, prompt, initial=""):
            end, parts = time.monotonic() + wait, [initial]
            while True:
                part = messages().decode("utf-8", "replace")
                parts.append(part)
                captured.append(part)
                text = "".join(parts)
                plain = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
                if re.search(prompt, plain):
                    return text
                left = end - time.monotonic()
                assert left > 0, f"console did not reach {prompt!r} within {wait} seconds"
                raw.settimeout(min(1, left))
                try:
                    part = raw.recv(65536)
                except (TimeoutError, socket.timeout):
                    continue
                assert part, f"console closed before {prompt!r}"
                rest.extend(part)

        hello = []
        try:
            shown = read(2)
            assert "101" in shown.split("\r\n")[0], shown[:300]
            send(f"{data['user']}:{data['ticket']}\n")
            shown = read(4)
            captured.append(shown)
            for index, step in enumerate(commands):
                text, wait, *prompt = step
                if trace:
                    print(f"    {trace}: waiting up to {wait}s for " +
                          (repr(prompt[0]) if prompt else "console output"), flush=True)
                if text or not prompt:
                    send(f"0:{len(text.encode())}:{text}")
                if prompt:
                    initial = shown if index == 0 and not text else ""
                    shown += read_prompt(wait, prompt[0], initial)[len(initial):]
                else:
                    part = read(wait)
                    captured.append(part)
                    shown += part
            return shown
        finally:
            raw.close()
            if trace:
                print(f"    {trace}: full console output {''.join(captured)!r}", flush=True)


def settle():
    """The node reads the status of its guests only every ten seconds."""
    time.sleep(25)


def look(user, secret):
    api = quenvelt.Api(HOST, PORT, True)
    api.login(user, secret, None)
    began, asked, get = time.time(), [], api.get
    api.get = lambda *path, **more: asked.append(path) or get(*path, **more)
    report = quenvelt.examine(api, user)
    took = time.time() - began
    text = quenvelt.show(report)
    print(text)
    print(f"    {len(asked)} requests in {took:.1f} seconds")
    name = re.sub(r"\W", "_", user)
    with open(f"work/out/{name}.json", "w") as file:
        json.dump(report, file, indent=1)
    with open(f"work/out/{name}.txt", "w") as file:
        file.write(text + "\n")
    return report


def same(what, got, want):
    good = got == want
    print(("  ok    " if good else "  WRONG ") + what + ("" if good else f": {got!r}, expected {want!r}"))
    if not good:
        failed.append(what)


def ways(report, number):
    return [w["how"] for w in next((g["ways"] for g in report["guests"] if g["id"] == number), [])]


def best(report, number):
    """The best way and its condition. The others may only be the same over the guest itself."""
    found = [(w["how"], w.get("only", "")) for g in report["guests"] if g["id"] == number for w in g["ways"]]
    same(f"the others are for {number} itself", [how for how, _ in found[1:] if "over itself" not in how], [])
    return found[0] if found else ("", "")


UNSEEN = "if no entry on /vms takes its rights away"  # the account does not see all permissions
FARM = f"if the pool farm is still there and {UNSEEN}"  # nor the list of pools, and it is empty
CLOUD = "if cloud-init is installed in it"


def has(report, number, words):
    return any(words in how for how in ways(report, number))


def role(name, privileges):
    # Whoever has the role already keeps it, which would not be so if it was deleted first.
    node(f"pveum role modify {name} --privs '{privileges}' 2>/dev/null || pveum role add {name} --privs '{privileges}'")


def user(name, *rights, groups=""):
    """A new account name@pve with rights such as ("/vms", "PVEVMUser")."""
    node(f"pveum user delete {name}@pve 2>/dev/null; pveum user add {name}@pve --password {name}-password"
         + (f" --groups {groups}" if groups else ""))
    for path, names in rights:
        node(f"pveum acl modify {path} --users {name}@pve --roles {names}")
    return f"{name}@pve", f"{name}-password"


def token(owner, name, privsep, *rights):
    out = node(f"pveum user token add {owner} {name} --privsep {privsep} --output-format json")
    for path, names in rights:
        node(f"pveum acl modify {path} --tokens '{owner}!{name}' --roles {names}")
    return f"{owner}!{name}", json.loads(out)["value"]


def admin_now(client):
    """Only the root privilege; deeper-path proofs use full_admin_now as well."""
    status, answer = client("GET", "/access/permissions", path="/")
    return status == 200 and "Permissions.Modify" in (answer or {}).get("/", {})


def full_admin_now(client):
    """Read every ACL path, including ones hidden by a NoAccess in permissions."""
    status, permissions = client("GET", "/access/permissions")
    if status != 200 or "Sys.Audit" not in (permissions or {}).get("/access", {}):
        return False
    status, acl = client("GET", "/access/acl")
    if status != 200:
        return False
    paths = {"/", "/access", "/nodes", "/pool", "/sdn", "/storage", "/mapping", "/vms"}
    paths.update(a["path"] for a in acl)
    for path in paths:
        if path not in permissions:
            status, answer = client("GET", "/access/permissions", path=path)
            if status != 200:
                return False
            permissions[path] = (answer or {}).get(path, {})
    return all("Permissions.Modify" in permissions[path] for path in paths)


def prove_new_administrator(client, label, group="admins"):
    """Perform the reported fresh-account route and remove only its nonce user."""
    from next_release import Fixture
    fixture = Fixture(globals(), ())
    name, secret = fixture.tag + "proof@pve", os.urandom(16).hex()
    try:
        status, _ = client("POST", "/access/users", userid=name, password=secret, groups=group)
        if status == 200:
            fixture.users.append(name)
        fixture.expect(label + ": creates the owned administrator", status, 200)
        fixture.expect(label + ": all named ACL paths", full_admin_now(Client(name, secret)), True)
    finally:
        fixture.finish()


def agent_up(number, seconds=900):
    end = time.time() + seconds
    while time.time() < end:
        if "OK" in node(f"qm agent {number} ping >/dev/null 2>&1 && echo OK", check=False):
            return True
        time.sleep(5)
    return False


# ------------------------------------------------------------------- the cases


def full(r):
    return [w["how"] for w in r["full_control"]]


def unknown(r):
    return r["maybe"]["groups"], r["maybe"]["users"]


def makes_token(c, owner):
    """Try to make a token with all rights of the owner, and see if it is an administrator."""
    name = "lab" + str(int(time.time()))
    status, made = c("POST", f"/access/users/{owner}/token/{name}", privsep=0)
    if status != 200:
        return status
    works = admin_now(Client(f"{owner}!{name}", made["value"]))
    node(f"pveum user token remove {owner} {name}")
    return works


def auditor():
    me = user("auditor", ("/", "PVEAuditor"))
    r, c = look(*me), Client(*me)
    same("auditor: no full control", (r["full_control"], *unknown(r)), ([], [], []))
    same("auditor: sees all guests", [g["id"] for g in r["guests"]], [100, 101, 102, 200, 201])
    same("auditor: no way into a guest", [g["ways"] for g in r["guests"]], [[]] * 5)
    same("auditor: no backup to delete", sum(b["deletable"] for b in r["backups"]), 0)
    same("auditor: really no exec", c("POST", "/nodes/pve/qemu/100/agent/exec", command="id")[0], 403)
    same("auditor: really no console", c("POST", "/nodes/pve/lxc/200/termproxy")[0], 403)
    same("auditor: really no group", c("PUT", "/access/users/auditor@pve", groups="admins")[0], 403)
    same("auditor: really no ACL", c("PUT", "/access/acl", path="/", users="auditor@pve", roles="Administrator")[0], 403)
    same("auditor: really no token for root", makes_token(c, "root@pam"), 403)


ROOT_TOKEN = "make an API token for root@pam"


def user_manager():
    """Manages users, but may not see what they are allowed to do."""
    user("chief", ("/", "Administrator"))
    me = user("usermgr", ("/access", "PVEUserAdmin"))
    r, c = look(*me), Client(*me)
    if NINE:
        groups, users = unknown(r)
        same("user manager: groups found", (full(r), {"admins", "staff"} <= set(groups)), ([], True))
        same("user manager: users found", ("chief@pve" in users, "root@pam" in users), (True, False))
        same("user manager: really no token for root", makes_token(c, "root@pam"), 403)
        same("user manager: sets a password", c("PUT", "/access/password", userid="chief@pve", password="taken-over",
                                                confirmation_password=me[1])[0], 200)
        same("user manager: is chief", admin_now(Client("chief@pve", "taken-over")), True)
    else:
        same("user manager: token for root claimed", full(r), [ROOT_TOKEN])
        same("user manager: makes it", makes_token(c, "root@pam"), True)
        t = token(me[0], "part", 1, ("/access", "PVEUserAdmin"))
        same("user manager, token: claimed", full(look(*t)), [ROOT_TOKEN])
        same("user manager, token: makes it", makes_token(Client(*t), "root@pam"), True)
        node("pveum user modify root@pam --enable 0")
        same("root is off: said", [w.get("only") for w in look(*me)["full_control"]], ["the account is switched off, but it can switch it on"])
        same("root is off: switches it on", c("PUT", "/access/users/root@pam", enable=1)[0], 200)
        same("root is off: makes a token", makes_token(c, "root@pam"), True)
    same("user manager: not admin yet", admin_now(c), False)
    same("user manager: joins admins", c("PUT", "/access/users/usermgr@pve", groups="admins", append=1)[0], 200)
    same("user manager: is admin now", admin_now(c), True)
    node("pveum user delete usermgr@pve")


JOIN = 'add {} to the group "admins", which can do everything'
CREATE = 'create a new user in the group "admins", which can do everything'


def user_manager_seeing():
    """The same, but it sees all permissions. Version 8 stops at the token for root@pam."""
    if not NINE:
        return
    user("chief", ("/", "Administrator"))
    me = user("usermgr2", ("/access", "PVEUserAdmin"), ("/access", "PVEAuditor"))
    r, c = look(*me), Client(*me)
    same("user manager 2: ways", full(r)[0], CREATE)
    prove_new_administrator(c, "user manager 2")
    same("user manager 2: password of chief", "set a new password for chief@pve, who can do everything" in full(r), True)
    status, _ = c("PUT", "/access/password", userid="chief@pve", password="taken-over", confirmation_password=me[1])
    same("user manager 2: sets the password", status, 200)
    same("user manager 2: logs in as chief", admin_now(Client("chief@pve", "taken-over")), True)

    node("pveum user modify chief@pve --enable 0")
    step = next(w for w in look(*me)["full_control"] if "chief@pve" in w["how"])
    same("switched off: said", step.get("only"), "the account is switched off, but it can switch it on")
    same("switched off: switches it on", c("PUT", "/access/users/chief@pve", enable=1)[0], 200)
    same("switched off: logs in", admin_now(Client("chief@pve", "taken-over")), True)

    t = token(me[0], "sep0", 0)
    r, c = look(*t), Client(*t)
    same("token, full: ways", full(r), [CREATE])
    prove_new_administrator(c, "token, full")
    same("token, full: no password", c("PUT", "/access/password", userid="chief@pve", password="by-a-token")[0] != 200, True)
    same("token, full: joins", c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], 200)
    same("token, full: is admin now", admin_now(c), True)
    node(f"pveum user modify {me[0]} --groups ''")

    t = token(me[0], "sep1", 1, ("/access", "PVEUserAdmin"), ("/access", "PVEAuditor"))
    r, c = look(*t), Client(*t)
    same("token, separated: ways", full(r), [CREATE])
    same("token, separated: creates", c("POST", "/access/users", userid="made@pve", password="made-password", groups="admins")[0], 200)
    same("token, separated: new user is admin", admin_now(Client("made@pve", "made-password")), True)
    same("token, separated: joining does not help it", (c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], admin_now(c)), (200, False))
    node("pveum user delete made@pve")

    me = user("usermgr3", ("/access", "PVEUserAdmin"), ("/access", "PVEAuditor"), ("/", "PVEAuditor"))
    r, c = look(*me), Client(*me)
    same("own entry: creates instead", (JOIN.format(me[0]) in full(r), CREATE in full(r)), (False, True))
    same("own entry: joining does not help it", (c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], admin_now(c)), (200, False))
    same("own entry: creates", c("POST", "/access/users", userid="made@pve", password="made-password", groups="admins")[0], 200)
    same("own entry: new user is admin", admin_now(Client("made@pve", "made-password")), True)
    node("pveum user delete made@pve; pveum user delete usermgr3@pve")


def helpdesk():
    role("GroupOnly", "User.Modify")
    me = user("helpdesk", ("/access/groups/staff", "GroupOnly"), groups="staff")
    r, c = look(*me), Client(*me)
    same("helpdesk: it is in this group already", (r["full_control"], *unknown(r)), ([], [], []))
    same("helpdesk: really not admins", c("PUT", "/access/users/helpdesk@pve", groups="admins", append=1)[0], 403)
    same("helpdesk: really no token for root", makes_token(c, "root@pam"), 403)

    node("pveum group add leads 2>/dev/null", check=False)
    user("boss", ("/", "Administrator"), groups="leads")
    me = user("helpdesk2", ("/access/groups/leads", "GroupOnly"), ("/access", "PVEAuditor"))
    r, c = look(*me), Client(*me)
    want = [] if NINE else ["make an API token for boss@pve, who can do everything"]
    same("helpdesk 2: token of a member", full(r), want)
    same("helpdesk 2: as claimed", makes_token(c, "boss@pve"), 403 if NINE else True)
    role("RealmOnly", "Realm.AllocateUser")
    node("pveum acl modify /access/realm/pve --users helpdesk2@pve --roles RealmOnly")
    r = look(*me)
    if NINE:
        same("helpdesk 2: password of a member", full(r), ["set a new password for boss@pve, who can do everything"])
    same("helpdesk 2: sets it", c("PUT", "/access/password", userid="boss@pve", password="taken-over", confirmation_password=me[1])[0], 200)
    same("helpdesk 2: is boss", admin_now(Client("boss@pve", "taken-over")), True)
    same("helpdesk 2: not root", c("PUT", "/access/password", userid="root@pam", password="taken-over", confirmation_password=me[1])[0] != 200, True)


def permission_editor():
    role("Editor", "Permissions.Modify")
    me = user("editor", ("/", "Editor"))
    r, c = look(*me), Client(*me)
    same("editor: full control", len(r["full_control"]), 1)
    same("editor: gives itself all", c("PUT", "/access/acl", path="/", users="editor@pve", roles="Administrator")[0], 200)
    same("editor: exec works now", c("POST", "/nodes/pve/qemu/100/agent/exec", command="id")[0], 200)


def vm_user():
    me = user("vmuser", ("/vms/100", "PVEVMUser"))
    r, c = look(*me), Client(*me)
    same("vm user: sees one guest", [g["id"] for g in r["guests"]], [100])
    base = "/nodes/pve/qemu/100"
    same("vm user: exec not claimed", has(r, 100, "run commands"), False)
    same("vm user: exec refused", c("POST", base + "/agent/exec", command="id")[0], 403)
    write, read = c("POST", base + "/agent/file-write", file="/etc/made-by-lab", content="x")[0], c("GET", base + "/agent/file-read", file="/etc/shadow")
    same("vm user: write as claimed", has(r, 100, "write any file"), write == 200)
    same("vm user: read as claimed", has(r, 100, "read any file"), read[0] == 200 and "root:" in str(read[1]))
    same("vm user: agent files on 9 only", (write, read[0]), (200, 200) if NINE else (403, 403))
    same("vm user: cloud-init claimed", has(r, 100, "cloud-init"), True)
    before = node("qm guest exec 100 -- grep ^alpine: /etc/shadow")
    same("vm user: sets a password", c("PUT", base + "/config", cipassword="second-password")[0], 200)
    same("vm user: stops", c.task("POST", base + "/status/stop"), "OK")
    same("vm user: starts", c.task("POST", base + "/status/start"), "OK")
    same("vm user: guest is back", agent_up(100), True)
    after, end = before, time.time() + 600
    while after == before and time.time() < end:
        time.sleep(10)
        after = node("qm guest exec 100 -- grep ^alpine: /etc/shadow", check=False) or before
    same("vm user: the password in the guest changed", after != before, True)
    same("vm user: no way into another", c("GET", "/nodes/pve/qemu/102/config")[0], 403)


def vm_admin():
    me = user("vmadmin", ("/vms", "PVEVMAdmin"), ("/vms/102", "NoAccess"))
    r, c = look(*me), Client(*me)
    same("vm admin: 102 is hidden", [g["id"] for g in r["guests"]], [100, 101, 200, 201])
    same("vm admin: 102 refused", c("POST", "/nodes/pve/qemu/102/agent/exec", command="id")[0], 403)
    same("vm admin: exec claimed", has(r, 100, "run commands"), True)
    status, data = c("POST", "/nodes/pve/qemu/100/agent/exec", command="id")
    same("vm admin: exec", status, 200)
    time.sleep(5)
    done = c("GET", "/nodes/pve/qemu/100/agent/exec-status", pid=data["pid"])
    same("vm admin: is root", "uid=0(root)" in str(done), True)
    before = node("qm guest exec 100 -- grep ^root: /etc/shadow")
    status = c("POST", "/nodes/pve/qemu/100/agent/set-user-password", username="root", password="set-by-lab")[0]
    after = node("qm guest exec 100 -- grep ^root: /etc/shadow")
    same("vm admin: sets the password of root", (status, before != after), (200, True))
    same("vm admin: agent of 101 is off", (has(r, 101, "switch on the guest agent"), any(h.startswith("set a new password") for h in ways(r, 101))), (True, False))
    same("vm admin: 101 has no cloud-init drive", ADD_DRIVE in ways(r, 101), True)


ADD_DRIVE = "add a cloud-init drive, set a new password or SSH key with cloud-init and restart it"


def cloud_init_by_network():
    role("NetOps", "VM.Audit VM.Config.Network VM.PowerMgmt")
    me = user("netops", ("/vms/100", "NetOps"))
    r, c = look(*me), Client(*me)
    same("network right: claimed on 8 only", ["cloud-init" in way for way in ways(r, 100)], [] if NINE else [True])
    status = c("PUT", "/nodes/pve/qemu/100/config", cipassword="first-password")[0]
    same("network right: sets a password on 8 only", status, 403 if NINE else 200)


AGENT = "VM.GuestAgent.Unrestricted" if NINE else "VM.Monitor"


def agent_switched_off():
    """The image has the agent, but the settings of 101 do not use it."""
    role("Switch", f"VM.Audit VM.PowerMgmt VM.Config.Options {AGENT}")
    me = user("switch", ("/vms/101", "Switch"))
    r, c = look(*me), Client(*me)
    same("agent off: claimed", ways(r, 101), ["switch on the guest agent, restart it and run commands or set a password as root or SYSTEM with the guest agent"])
    base = "/nodes/pve/qemu/101"
    same("agent off: refused at first", c("POST", base + "/agent/exec", command="id")[0] != 200, True)
    same("agent off: switches it on", c("PUT", base + "/config", agent=1)[0], 200)
    c.task("POST", base + "/status/stop")
    same("agent off: starts", c.task("POST", base + "/status/start"), "OK")
    same("agent off: agent answers", agent_up(101), True)
    same("agent off: is root", "uid=0(root)" in run_in(c, 101), True)
    node("qm stop 101; qm set 101 --delete agent")


def asleep():
    """A machine that is suspended to disk goes on as it was. What waits comes at the start after that."""
    run = "run commands or set a password as root or SYSTEM with the guest agent"
    allows, base = "if the agent runs in the guest and allows it", "/nodes/pve/qemu/101"
    node("qm set 101 --agent 1; qm start 101")
    same("asleep: the machine is up", agent_up(101), True)
    node("qm set 101 --agent 0")
    print(node("qm suspend 101 --todisk 1; qm config 101; qm pending 101", check=False)[-1500:])
    settle()
    role("Sleeper", f"VM.Audit {AGENT}")
    me = user("sleeper", ("/vms/101", "Sleeper"))
    waits = [(w["how"], w.get("only")) for g in look(*me)["guests"] for w in g["ways"]]
    same("asleep: claimed for later", waits, [(run, f"once somebody resumes it, as it is suspended and {allows}")])
    role("Sleeper", f"VM.Audit VM.PowerMgmt {AGENT}")
    r, c = look(*me), Client(*me)
    same("asleep: claimed", [(w["how"], w.get("only")) for g in r["guests"] for w in g["ways"]], [(run, allows)])
    same("asleep: does not run yet", c("POST", base + "/agent/exec", command="id")[0] != 200, True)
    same("asleep: resumes", c.task("POST", base + "/status/start"), "OK")
    same("asleep: agent answers", agent_up(101, 300), True)
    same("asleep: is root", "uid=0(root)" in run_in(c, 101), True)
    c.task("POST", base + "/status/stop")
    settle()
    same("asleep: not after the next start", [g["ways"] for g in look(*me)["guests"]], [[]])
    same("asleep: starts again", c.task("POST", base + "/status/start"), "OK")
    same("asleep: refused then", c("POST", base + "/agent/exec", command="id")[0] != 200, True)
    node("qm unlock 101; qm stop 101; qm set 101 --delete agent", check=False)


def name_with_a_mark():
    """An exclamation mark can be a part of the name of a user, too."""
    role("MarkAll", f"VM.Audit VM.Allocate {AGENT}")
    role("MarkLess", "VM.Audit VM.Allocate")
    rights = ("/access", "PVEAuditor"), ("/vms", "MarkAll"), ("/vms/100", "MarkLess")
    me = user("ops!review", *rights)
    t = token(me[0], "scan", 1, *rights)
    for who, names in ((me, me[0]), (t, f"{me[0]} and {t[0]}")):
        found = ways(look(*who), 100)
        same(f"{names}: claimed", found[:1], [f"remove the permissions of {names} on /vms/100 and run commands or set a "
                                              "password as root or SYSTEM with the guest agent"])
    c = Client(*t)
    same("name with a mark: refused at first", c("POST", "/nodes/pve/qemu/100/agent/exec", command="id")[0], 403)
    for kind, name in (("tokens", t[0]), ("users", me[0])):
        same(f"name with a mark: removes that of {name}",
             c("PUT", "/access/acl", path="/vms/100", roles="MarkLess", delete=1, **{kind: name})[0], 200)
    same("name with a mark: is root", "uid=0(root)" in run_in(c, 100), True)


def run_in(c, number):
    base = f"/nodes/pve/qemu/{number}/agent"
    status, data = c("POST", base + "/exec", command="id")
    if status != 200:
        return f"{status} {data}"
    time.sleep(5)
    return str(c("GET", base + "/exec-status", pid=data["pid"]))


def hidden_guest():
    role("AgentOnly", AGENT)
    me = user("agentonly", ("/vms/100", "AgentOnly"))
    r, c = look(*me), Client(*me)
    same("hidden guest: listed", [(g["id"], g["name"], g["visible"]) for g in r["guests"]], [(100, None, False)])
    same("hidden guest: claimed", has(r, 100, "run commands"), True)
    same("hidden guest: is root", "uid=0(root)" in run_in(c, 100), True)


def container_shell():
    role("CtOps", "VM.Audit VM.Console VM.Config.Options")
    me = user("ctops", ("/vms/200", "CtOps"))
    r, c = look(*me), Client(*me)
    step = r["guests"][0]["ways"]
    same("container: root shell after a restart claimed", [(w["how"], w.get("only")) for w in step],
         [("switch its console to a root shell", "after its next restart")])
    base = "/nodes/pve/lxc/200"
    same("container: changes the console", c("PUT", base + "/config", cmode="shell")[0], 200)
    same("container: not before the restart", "uid=0" in c.shell(base, [("id; hostname\n", 5)]), False)
    same("container: may not restart it", c("POST", base + "/status/reboot")[0], 403)
    waits = [(w["how"], w.get("only")) for w in look(*me)["guests"][0]["ways"]]
    same("container: still not claimed as open", waits, [("open its console, which is a root shell", "after its next restart")])
    role("CtOps", "VM.Audit VM.Console VM.Config.Options VM.PowerMgmt")
    node("pveum acl modify /vms/200 --users ctops@pve --roles CtOps")
    same("container: with a restart", ways(look(*me), 200), ["restart it, which applies its waiting changes, and open its console, which is a root shell"])
    same("container: stops", c.task("POST", base + "/status/stop"), "OK")
    same("container: starts", c.task("POST", base + "/status/start"), "OK")
    shown = c.shell(base, [("id; hostname\n", 5)])
    same("container: is root", "uid=0(root)" in shown and "web" in shown, True)
    role("CtLook", "VM.Audit VM.Console")
    me = user("ctlook", ("/vms/200", "CtLook"))
    r, c = look(*me), Client(*me)
    same("container: now an open shell", ways(r, 200), ["open its console, which is a root shell"])
    same("container: root with the console alone", "uid=0(root)" in c.shell(base, [("id\n", 5)]), True)
    node("pct set 200 --delete cmode; pct stop 200; pct start 200")
    same("container: console alone claims nothing", ways(look(*me), 200), [])
    time.sleep(10)
    shown = c.shell(base, [("\n", 5)])
    same("container: console alone asks for a login", "login:" in shown and "uid=0" not in shown, True)
    same("container: cmode refused", c("PUT", base + "/config", cmode="shell")[0], 403)


def backup_user():
    role("BackupOnly", "VM.Audit VM.Backup")
    me = user("backup", ("/vms", "BackupOnly"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    found = {b["storage"]: (b["seen"], b["deletable"], b["protected"]) for b in r["backups"]}
    same("backup: counts", found, {"local": (0, 0, 0), "nightly": (4, 4, 1), "vault": (1, 0, 0)})
    same("backup: maybe on the backup server", [(b["maybe"], [w["only"] for w in b["ways"]]) for b in r["backups"] if b["storage"] == "vault"],
         [(1, ["if the backup server lets the node delete them"])])
    same("backup: no way into a guest", [g["ways"] for g in r["guests"]], [[]] * 5)
    base = "/nodes/pve/storage/nightly/content/"
    files = c("GET", "/nodes/pve/storage/nightly/content", content="backup")[1]
    kept = next(f for f in files if f.get("protected"))["volid"]
    spot = base + urllib.parse.quote(kept, safe="")
    same("backup: protected is refused at first", c.task("DELETE", spot) != "OK", True)
    same("backup: removes the protection", c("PUT", spot, protected=0)[0], 200)
    same("backup: deletes it", c.task("DELETE", spot), "OK")
    same("backup: it is gone", kept in node("pvesm list nightly"), False)
    files = c("GET", "/nodes/pve/storage/vault/content", content="backup")[1]
    disk = base64.b64encode(b"/root.pxar.didx/etc/shadow").decode()
    query = urllib.parse.urlencode({"volume": files[0]["volid"], "filepath": disk})
    ask = urllib.request.Request(f"https://{HOST}:{PORT}/api2/json/nodes/pve/storage/vault/file-restore/download?{query}", headers=c.head)
    try:
        text = urllib.request.urlopen(ask, context=TLS, timeout=120).read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        text = f"{error.code} {error.reason}"
    same("backup: reads /etc/shadow out of the backup server", "root:" in text, True)
    # It has read this one, so there is no condition.
    unread = "vault: can read the files inside 1 backup, in virtual machines only from known file systems"
    same("backup: the tool says so", unread in quenvelt.show(r).split("\n  "), True)
    # The node may delete there first, and then only add backups.
    node("qm create 350 --memory 64 --scsi0 disks:1; vzdump 350 --storage vault --mode stop; sleep 1; vzdump 350 --storage vault --mode stop")
    server = "proxmox-backup-manager acl update /datastore/main {} --auth-id pve@pbs"
    for allowed in (False, True):
        node((server.format("DatastoreAdmin --delete") + "; " + server.format("DatastoreBackup")) if not allowed else server.format("DatastoreAdmin"))
        time.sleep(10)
        print(node("proxmox-backup-manager acl list", check=False))
        file = c("GET", "/nodes/pve/storage/vault/content", content="backup", vmid=350)[1][0]["volid"]
        done = c.task("DELETE", "/nodes/pve/storage/vault/content/" + urllib.parse.quote(file, safe=""))
        print("    deletes it on the backup server:", allowed, done)
        same(f"backup: the backup server decides: {allowed}", done == "OK", allowed)
    node(server.format("DatastoreBackup --delete") + "; for f in $(pvesm list vault --vmid 350 | awk 'NR>1{print $1}'); do pvesm free $f; done; qm destroy 350", check=False)

    me = user("backup2", ("/vms", "BackupOnly"))
    r = look(*me)
    same("backup without storage: nothing", sum(b["seen"] for b in r["backups"]), 0)
    me = user("backup4", ("/vms", "BackupOnly"), ("/vms/200", "NoAccess"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    files = [f["volid"] for f in Client("root@pam!all", ROOT[1])("GET", "/nodes/pve/storage/nightly/content", content="backup")[1]]
    said = next(b for b in r["backups"] if b["storage"] == "nightly")
    same("backup, not 200: said", said["guests"], [100, 101])
    other = next(f for f in files if "-200-" in f)
    same("backup, not 200: refused", c("DELETE", base + urllib.parse.quote(other, safe=""))[0], 403)


def store_admin():
    """All rights on the storage, none on the guests."""
    node("vzdump 101 --storage nightly --compress zstd")
    me = user("stores", ("/", "PVEAuditor"), ("/storage", "PVEDatastoreAdmin"))
    r, c = look(*me), Client(*me)
    base = "/nodes/pve/storage/nightly"
    files = c("GET", base + "/content", content="backup")[1]
    said = next(b for b in r["backups"] if b["storage"] == "nightly")
    oldest = min((f for f in files if f["vmid"] == 101), key=lambda f: f["ctime"])["volid"]
    same("storage admin: the older backup of 101", (said["seen"], said["deletable"], said["guests"]), (len(files), 1, [101]))
    same("storage admin: plain delete refused", c("DELETE", base + "/content/" + urllib.parse.quote(oldest, safe=""))[0], 403)
    node(f"pvesh set {base}/content/{oldest} --protected 1")
    said = next(b for b in look(*me)["backups"] if b["storage"] == "nightly")
    same("storage admin: protected", said["protected"], 1)
    same("storage admin: removes the protection", c("PUT", base + "/content/" + urllib.parse.quote(oldest, safe=""), protected=0)[0], 200)
    same("storage admin: prunes", c.task("DELETE", base + "/prunebackups", prune_backups="keep-last=1"), "OK")
    left = [f["volid"] for f in c("GET", base + "/content", content="backup")[1]]
    same("storage admin: only the older one is gone", sorted(left), sorted(f["volid"] for f in files if f["volid"] != oldest))

    same("storage admin: no way into a guest", [g["ways"] for g in r["guests"]], [[]] * 5)
    node("pvesh create /pools --poolid yard 2>/dev/null; pveum acl modify /pool/yard --users stores@pve --roles PVEVMAdmin; "
         "pveum acl modify /sdn/zones/localnetwork/vmbr0 --users stores@pve --roles PVESDNUser")
    r = look(*me)
    same("storage admin: opens the backup of 100", ways(r, 100), ["restore its backup as a new guest in the pool yard and open that"])
    archive = next(f for f in left if "-100-" in f)
    same("storage admin: restores it", c.task("POST", "/nodes/pve/qemu", vmid=903, archive=archive, storage="disks", pool="yard", unique=1), "OK")
    same("storage admin: starts it", c.task("POST", "/nodes/pve/qemu/903/status/start"), "OK")
    same("storage admin: agent answers", agent_up(903), True)
    same("storage admin: is root in it", "uid=0(root)" in run_in(c, 903), True)
    node("qm stop 903; qm destroy 903")


def entries_of_one():
    """An entry of one guest or storage says nothing about the others, whatever the name is."""
    role("OnlyAgent", f"VM.Audit {AGENT}")
    for every, one in (("PVEAuditor", "OnlyAgent"), ("OnlyAgent", "PVEAuditor")):
        me = user("single", ("/vms", every), ("/vms/999999999", one))
        r, c = look(*me), Client(*me)
        may = every == "OnlyAgent"
        same(f"one guest: {every} on all: claimed", has(r, 100, "run commands"), may)
        same(f"one guest: {every} on all: tried", c("POST", "/nodes/pve/qemu/100/agent/exec", command="id")[0] == 200, may)
    node("mkdir -p /srv/spare/dump; cp /srv/backups/dump/vzdump-qemu-101-* /srv/spare/dump/; rm -f /srv/spare/dump/*.log; "
         "pvesm add dir not-in-use --path /srv/spare --content backup")
    role("Holder", "Datastore.Audit Datastore.Allocate")
    me = user("single2", ("/storage", "Holder"), ("/storage/not-in-use", "PVEDatastoreUser"), ("/vms/101", "PVEVMUser"))
    r, c = look(*me), Client(*me)
    said = {b["storage"]: (b["deletable"], [w["how"] for w in b["ways"]]) for b in r["backups"]}
    files = {name: c("GET", f"/nodes/pve/storage/{name}/content", content="backup", vmid=101)[1] for name in ("nightly", "not-in-use")}
    print(" ", said, {name: len(found) for name, found in files.items()})
    same("one storage: deletes all in this one", said["not-in-use"], (len(files["not-in-use"]), ["delete them"]))
    same("one storage: not in the other", "delete them" in said["nightly"][1], False)
    for name, status in (("nightly", 403), ("not-in-use", 200)):
        file = urllib.parse.quote(files[name][0]["volid"], safe="")
        same(f"one storage: deletes from {name}", c("DELETE", f"/nodes/pve/storage/{name}/content/{file}")[0], status)
    node("pvesm remove not-in-use; rm -rf /srv/spare", check=False)


def backups_of_the_same_time():
    """Pruning keeps one backup of each guest, even if two have the same time."""
    node("pvesm add dir twins --path /srv/twins --content backup; mkdir -p /srv/twins/dump; cd /srv/twins/dump; echo x > x; "
         "for f in 200-2026_12_01-00_00_00.tar 200-2026_12_01-00_00_00.tar.zst 200-2026_11_01-00_00_00.tar.gz 201-2026_12_01-00_00_00.tar; do cp x vzdump-lxc-$f; done; rm x")
    role("Holder", "Datastore.Audit Datastore.Allocate")
    me = user("pruner", ("/storage/twins", "Holder"))
    r, c = look(*me), Client(*me)
    said = next(b for b in r["backups"] if b["storage"] == "twins")
    same("same time: claimed", (said["seen"], said["deletable"], said["guests"]), (4, 2, [200]))
    base = "/nodes/pve/storage/twins"
    same("same time: prunes", c.task("DELETE", base + "/prunebackups", prune_backups="keep-last=1"), "OK")
    left = [f["volid"] for f in c("GET", base + "/content", content="backup")[1]]
    print(" ", left)
    same("same time: as many are gone", 4 - len(left), 2)
    node("cd /srv/twins/dump; rm -f *; echo x > x; for f in 200-2026_12_01-00_00_00.tar 200-2026_12_02-00_00_00.tar.zst 200-2026_12_03-00_00_00-old.tar.zst "
         "200-2026_13_01-00_00_00.tar; do cp x vzdump-lxc-$f; done; rm x; ls")
    r, c = look(*me), Client(*me)
    before = {f["volid"] for f in c("GET", base + "/content", content="backup")[1]}
    said = next(b for b in r["backups"] if b["storage"] == "twins")
    print("  before", sorted(before))
    same("other names: prunes", c.task("DELETE", base + "/prunebackups", prune_backups="keep-last=1"), "OK")
    left = {f["volid"] for f in c("GET", base + "/content", content="backup")[1]}
    print("  left", sorted(left))
    same("other names: claimed as many as are gone", said["deletable"], len(before - left))
    same("other names: only the older one with a whole name", [name.rpartition("/")[2] for name in before - left], ["vzdump-lxc-200-2026_12_01-00_00_00.tar"])
    node("pvesm remove twins; rm -rf /srv/twins", check=False)


def pool_in_a_pool():
    """A pool can be in another one, and gets the rights of that one."""
    no_pools()
    node("pvesh create /pools --poolid outer; pvesh create /pools --poolid outer/inner")
    role("Copier", "VM.Audit VM.Backup")
    more = [("/vms/200", "Copier"), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork", "PVESDNUser")]
    for path in ("/pool/outer/inner", "/pool/outer"):
        me = user("nested", (path, "PVEVMAdmin,PVEPoolUser"), *more)
        r, c = look(*me), Client(*me)
        name = path[len("/pool/"):]
        want = f"back it up, restore it as a new guest in the pool {name} and open that"
        same(f"pool in a pool: {name}: claimed", want in ways(r, 200), True)
        same(f"pool in a pool: {name}: backup", c.task("POST", "/nodes/pve/vzdump", vmid=200, storage="nightly", mode="stop"), "OK")
        given = {"ostemplate": newest_backup(c, 200), "restore": 1, "storage": "disks", "unique": 1, "pool": name}
        same(f"pool in a pool: {name}: restores it", c.task("POST", "/nodes/pve/lxc", vmid=957, **given), "OK")
        same(f"pool in a pool: {name}: opens it", c("PUT", "/nodes/pve/lxc/957/config", cmode="shell")[0], 200)
        same(f"pool in a pool: {name}: is root", open_copy(name, c, 957), True)
        node("pct stop 957; pct destroy 957 --purge 1", check=False)
    node("pvesh delete /pools --poolid outer/inner; pvesh delete /pools --poolid outer", check=False)


def open_copy(what, c, number, password=None):
    """Start the copy of a container and see if there is a root shell on its console."""
    base = f"/nodes/pve/lxc/{number}"
    same(f"{what}: starts it", c.task("POST", base + "/status/start"), "OK")
    time.sleep(20)
    typed = [("\n", 4), ("root\n", 4), (password + "\n", 5), ("id\n", 4)] if password else [("id\n", 5)]
    shown = c.shell(base, typed)
    if "uid=0(root)" not in shown:
        print(shown[-600:])
    return "uid=0(root)" in shown


def newest_backup(c, number):
    files = c("GET", "/nodes/pve/storage/nightly/content", content="backup", vmid=number)[1]
    return max(files, key=lambda f: f["ctime"])["volid"]


COPY = "back it up, restore it as a new guest and open that"


def copier():
    role("Copier", "VM.Audit VM.Backup")
    role("Maker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Network")
    me = user("copier", ("/vms", "Maker"), ("/vms/200", "Copier"), ("/vms/100", "Copier"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    same("copier: claims a copy of 200 on 9 only", ways(r, 200), [COPY] if NINE else [])
    same("copier: backup", c.task("POST", "/nodes/pve/vzdump", vmid=200, storage="nightly", mode="stop"), "OK")
    again = {"ostemplate": newest_backup(c, 200), "restore": 1, "storage": "disks", "password": "copied-password", "unique": 1}
    same("copier: not with the old network", c.task("POST", "/nodes/pve/lxc", vmid=900, **again) == "OK", False)
    node("pct destroy 900", check=False)
    done = c.task("POST", "/nodes/pve/lxc", vmid=900, net0="name=eth0", **again)
    same("copier: restores without a network on 9 only", done == "OK", NINE)
    print("  the network of the copy:", node("pct config 900 | grep ^net", check=False).strip())
    if NINE:
        same("copier: is root in the copy", open_copy("copier", c, 900, "copied-password"), True)
    node("pct stop 900; pct destroy 900", check=False)

    # A virtual machine without its network
    same("copier: claims a copy of 100 on 9 only", ways(r, 100), [COPY] if NINE else [])
    done = c.task("POST", "/nodes/pve/qemu", vmid=901, archive=newest_backup(c, 100), storage="disks", unique=1, net0="virtio")
    same("copier: a machine without a network on 9 only", done == "OK", NINE)
    node("qm destroy 901", check=False)

    # With another network and the switch for the console, it works on both versions.
    role("Maker3", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Network VM.Config.Options")
    node("pveum acl modify /vms --users copier@pve --roles Maker3; pveum acl modify /sdn/zones/localnetwork/vmbr9 --users copier@pve --roles PVESDNUser")
    step = next(g["ways"] for g in look(*me)["guests"] if g["id"] == 200)
    # Version 9 also restores it without a network, as above, so the old one does not matter.
    same("copier 2: claims it", [(w["how"], w.get("only")) for w in step],
         [(COPY, None if NINE else "if vmbr9 is a bridge of the node and not a network of a zone")])
    again["net0"] = "name=eth0,bridge=vmbr9"
    same("copier 2: restores", c.task("POST", "/nodes/pve/lxc", vmid=900, **again), "OK")
    same("copier 2: switches the console", c("PUT", "/nodes/pve/lxc/900/config", cmode="shell")[0], 200)
    node("ip link add vmbr9 type bridge", check=False)
    same("copier 2: is root in the copy", open_copy("copier 2", c, 900), True)
    node("pct stop 900; pct destroy 900; ip link delete vmbr9")


def renewer():
    """Restores a container over itself. Version 8 keeps the old password."""
    role("Renewer", "VM.Audit VM.Backup VM.PowerMgmt VM.Console")
    me = user("renewer", ("/vms/200", "Renewer"), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("renewer: claimed on 9 only", ways(r, 200), ["back it up and restore it over itself with a new root password"] if NINE else [])
    same("renewer: backup", c.task("POST", "/nodes/pve/vzdump", vmid=200, storage="nightly", mode="stop"), "OK")
    c.task("POST", "/nodes/pve/lxc/200/status/stop")
    done = c.task("POST", "/nodes/pve/lxc", vmid=200, ostemplate=newest_backup(c, 200), restore=1, force=1, storage="disks", password="renewed-password")
    same("renewer: restores", done, "OK")
    same("renewer: the new password works on 9 only", open_copy("renewer", c, 200, "renewed-password"), NINE)


def container_cloner():
    role("CtClone", "VM.Audit VM.Clone VM.PowerMgmt")
    role("PoolMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options")
    node("pvesh create /pools --poolid farm 2>/dev/null", check=False)
    me = user("ctclone", ("/vms/200", "CtClone"), ("/pool/farm", "PoolMaker"), ("/storage/disks", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    clone = {"newid": 902, "pool": "farm", "full": 1, "storage": "disks"}
    c.task("POST", "/nodes/pve/lxc/200/status/stop")
    settle()
    same("container cloner: not without the network", ways(r, 200), [])
    same("container cloner: refused", c("POST", "/nodes/pve/lxc/200/clone", **clone)[0], 403)
    node("pveum acl modify /sdn/zones/localnetwork/vmbr0 --users ctclone@pve --roles PVESDNUser")
    same("container cloner: claimed", ways(look(*me), 200), ["clone it as a new guest in the pool farm and open that"])
    same("container cloner: clones", c.task("POST", "/nodes/pve/lxc/200/clone", **clone), "OK")
    same("container cloner: switches the console", c("PUT", "/nodes/pve/lxc/902/config", cmode="shell")[0], 200)
    same("container cloner: is root in the copy", open_copy("container cloner", c, 902), True)
    node("pct stop 902; pct destroy 902; pct start 200")


def own_number():
    """It may only create the guest 940, which is not there yet."""
    role("CtClone", "VM.Audit VM.Clone VM.PowerMgmt")
    role("NumberMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options")
    me = user("ownnumber", ("/vms/200", "CtClone"), ("/vms/940", "NumberMaker"), ("/storage/disks", "PVEDatastoreUser"), ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    c, clone = Client(*me), {"full": 1, "storage": "disks"}
    c.task("POST", "/nodes/pve/lxc/200/status/stop")
    settle()
    same("own number: claimed", ways(look(*me), 200), ["clone it as the new guest 940 and open that"])
    same("own number: not with another one", c("POST", "/nodes/pve/lxc/200/clone", newid=941, **clone)[0], 403)
    same("own number: clones", c.task("POST", "/nodes/pve/lxc/200/clone", newid=940, **clone), "OK")
    same("own number: switches the console", c("PUT", "/nodes/pve/lxc/940/config", cmode="shell")[0], 200)
    same("own number: is root in the copy", open_copy("own number", c, 940), True)
    settle()
    same("own number: once it is taken, the way is into this one", [how for how in ways(look(*me), 200) if "940" in how and "new guest" in how], [])
    node("pct stop 940; pct destroy 940; pct start 200; pveum user delete ownnumber@pve", check=False)
    # A right on a guest that is gone, whose backup is still there
    role("OldMonitor", "VM.Audit VM.PowerMgmt VM.Backup Sys.Audit" if NINE else "VM.Audit VM.PowerMgmt VM.Backup VM.Monitor")
    node("qm create 942 --name gone --memory 64 --scsi0 disks:1; vzdump 942 --storage nightly --compress zstd; qm destroy 942", check=False)
    me = user("onlyold", ("/vms/942", "OldMonitor"), ("/storage/nightly", "PVEDatastoreUser"))
    role("OnlyModify", "Sys.Modify")
    node("pveum acl modify / --users onlyold@pve --roles OnlyModify --propagate 0")
    settle()
    r, c = look(*me), Client(*me)
    same("gone guest: its backup is listed", [(g["status"], g["visible"]) for g in r["guests"] if g["id"] == 942], [("deleted", False)])
    same("gone guest: no full control", full(r), [])
    same("gone guest: has no monitor", c("POST", "/nodes/pve/qemu/942/monitor", command="info version")[0] == 200, False)
    same("gone guest: does not start", c.task("POST", "/nodes/pve/qemu/942/status/start") == "OK", False)
    node("for f in $(pvesm list nightly --vmid 942 | awk 'NR>1{print $1}'); do pvesm free $f; done; pveum user delete onlyold@pve", check=False)


def cloner():
    role("Cloner", "VM.Audit VM.Clone")
    role("Maker2", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.CDROM VM.Config.Cloudinit VM.Config.Options")
    me = user("cloner", ("/vms", "Maker2"), ("/vms/100", "Cloner"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    same("cloner without network right: no claim", ways(r, 100), [])
    same("cloner without network right: refused", c("POST", "/nodes/pve/qemu/100/clone", newid=901, full=1)[0], 403)
    node("pveum acl modify /sdn/zones/localnetwork/vmbr0 --users cloner@pve --roles PVESDNUser")
    r = look(*me)
    same("cloner: claims it", ways(r, 100), ["clone it as a new guest and open that"])
    same("cloner: clones", c.task("POST", "/nodes/pve/qemu/100/clone", newid=901, full=1), "OK")
    same("cloner: sets a password", c("PUT", "/nodes/pve/qemu/901/config", cipassword="cloned-password")[0], 200)
    node("qm destroy 901")


MENU = "restart it and start a root shell from its boot menu"


KEYS = "press Ctrl+Alt+Del on its console and start a root shell from its boot menu"


def menu_shell(what, c, base, restart, keys=30):
    """Restart the guest, stop its boot loader with a key and start a shell."""
    shown = ""
    for attempt in range(4):
        restart()
        for _ in range(keys + 20 * attempt):  # a key in time stops the boot loader
            c("PUT", base + "/sendkey", key="esc")
            time.sleep(0.2)
        shown = c.shell(base, [("\x15", 1), ("virt init=/bin/sh\r", 90), ("\r", 3), ("id; grep ^root: /etc/shadow\r", 8)])
        print(shown[-1500:])
        if "uid=0" in shown:
            break
    same(f"{what}: is root", "uid=0" in shown, True)
    same(f"{what}: reads /etc/shadow", "root:" in shown.replace("^root:", ""), True)


def boot_menu():
    """The image is as Alpine makes it: a boot loader without a password, on the serial console."""
    print(node("qm guest exec 100 -- cat /boot/extlinux.conf").replace("\\n", "\n"))
    role("Helper", "VM.Audit VM.Console VM.PowerMgmt")
    me = user("helper", ("/vms/101", "Helper"))
    r, c = look(*me), Client(*me)
    same("boot menu: claimed", ways(r, 101), [MENU])
    base = "/nodes/pve/qemu/101"

    def restart():
        c.task("POST", base + "/status/stop")
        same("boot menu: starts", c.task("POST", base + "/status/start"), "OK")

    menu_shell("boot menu", c, base, restart)

    role("Screen", "VM.Audit VM.Console")
    me = user("screen", ("/vms/101", "Screen"))
    r, c = look(*me), Client(*me)
    same("console alone: claimed", ways(r, 101), [KEYS])
    same("console alone: may not stop it", c("POST", base + "/status/stop")[0], 403)

    def press():  # the guest runs a system that listens to these keys
        node("qm stop 101; qm start 101")
        shown, end = "", time.time() + 400
        while "login:" not in shown and time.time() < end:
            shown = c.shell(base, [("\n", 10)])
        started.append(int(node("cat /var/run/qemu-server/101.pid")))
        same("console alone: presses the keys", c("PUT", base + "/sendkey", key="ctrl-alt-delete")[0], 200)

    # Nothing may come between these keys and the next ones: the menu only waits for some seconds.
    started = []
    menu_shell("console alone", c, base, press, keys=90)
    same("console alone: the same process still runs", int(node("cat /var/run/qemu-server/101.pid")), started[-1])
    node("qm stop 101")


def deleted_guest():
    """Of 300, only a backup is left."""
    node("qm clone 102 300 --full 1 --name gone; vzdump 300 --storage nightly --compress zstd --mode stop; qm destroy 300 --purge 1")
    me = user("automat", ("/vms", "PVEVMAdmin"), ("/storage", "PVEDatastoreUser"), ("/sdn", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    gone = next(g for g in r["guests"] if g["id"] == 300)
    same("deleted guest: known as deleted", (gone["status"], gone["visible"]), ("deleted", False))
    same("deleted guest: claimed", ways(r, 300), ["restore its backup as a new guest and open that"])
    same("deleted guest: restores it", c.task("POST", "/nodes/pve/qemu", vmid=904, archive=newest_backup(c, 300), storage="disks", unique=1), "OK")
    same("deleted guest: starts it", c.task("POST", "/nodes/pve/qemu/904/status/start"), "OK")
    same("deleted guest: agent answers", agent_up(904), True)
    same("deleted guest: is root in it", "uid=0(root)" in run_in(c, 904), True)
    node("qm stop 904; qm destroy 904")
    role("BackupOnly", "VM.Audit VM.Backup")
    me = user("automat2", ("/vms/300", "BackupOnly"), ("/vms/301", "BackupOnly"), ("/storage", "PVEDatastoreUser"))
    r = look(*me)
    same("deleted guest 2: only the one with a backup", [(g["id"], g["status"]) for g in r["guests"]], [(300, "deleted")])


def over_its_own_guest():
    """May not make a guest, but has one, and can read all backups."""
    node("qm create 205 --name mine --memory 512 --kvm 0 --cpu qemu64 --serial0 socket")
    me = user("tenant", ("/vms/205", "PVEVMAdmin"), ("/storage", "PVEDatastoreAdmin"), ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("over its own: 100 is not listed", next((g["status"], g["visible"]) for g in r["guests"] if g["id"] == 100), (None, False))
    more = " with allow-identity-mismatch=1" if NINE else ""
    same("over its own: claimed", f"restore its backup{more} over guest 205, which is then lost, and open that" in ways(r, 100), True)
    # Version 8 also asks for VM.Backup to show the settings in a backup.
    same("over its own: the settings were read on 9 only", "could not be read" in conditions(r, 100), not NINE)
    given = {"archive": newest_backup(c, 100), "storage": "disks"}
    same("over its own: not as a new guest", c("POST", "/nodes/pve/qemu", vmid=905, **given)[0], 403)
    if NINE:
        given["allow_identity_mismatch"] = 1
    same("over its own: restores it", c.task("POST", "/nodes/pve/qemu", vmid=205, force=1, **given), "OK")
    same("over its own: starts it", c.task("POST", "/nodes/pve/qemu/205/status/start"), "OK")
    same("over its own: agent answers", agent_up(205), True)
    same("over its own: is root in it", "uid=0(root)" in run_in(c, 205), True)
    node("qm stop 205; qm destroy 205 --purge 1")


def privileged_container():
    """201 is one. Its copy can be an unprivileged one, which needs no right on the node."""
    role("Copier", "VM.Audit VM.Backup")
    role("PoolMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options")
    node("pvesh create /pools --poolid farm 2>/dev/null", check=False)
    me = user("oldct", ("/vms/201", "Copier"), ("/pool/farm", "PoolMaker"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    more = " with unprivileged=1" if NINE else ""
    same("privileged: claimed", ways(r, 201), [f"back it up, restore it{more} as a new guest in the pool farm and open that"])
    same("privileged: backup", c.task("POST", "/nodes/pve/vzdump", vmid=201, storage="nightly", mode="stop"), "OK")
    given = {"ostemplate": newest_backup(c, 201), "restore": 1, "storage": "disks", "pool": "farm"}
    done = c.task("POST", "/nodes/pve/lxc", vmid=906, **given)
    same("privileged: a copy of the same kind on 8 only", done == "OK", not NINE)
    node("pct destroy 906", check=False)
    same("privileged: restores it", c.task("POST", "/nodes/pve/lxc", vmid=907, unprivileged=1, **given), "OK")
    same("privileged: switches the console", c("PUT", "/nodes/pve/lxc/907/config", cmode="shell")[0], 200)
    same("privileged: is root in the copy", open_copy("privileged", c, 907), True)
    node("pct stop 907; pct destroy 907")

    role("Renewer", "VM.Audit VM.Backup VM.PowerMgmt VM.Console")
    me = user("oldct2", ("/vms/201", "Renewer"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    same("privileged 2: claimed on 9 only", ways(r, 201), ["back it up and restore it over itself with a new root password"] if NINE else [])
    c.task("POST", "/nodes/pve/lxc/201/status/stop")
    given = {"ostemplate": newest_backup(c, 201), "restore": 1, "storage": "disks", "force": 1, "password": "renewed-password"}
    same("privileged 2: restores", c.task("POST", "/nodes/pve/lxc", vmid=201, **given), "OK")
    same("privileged 2: the new password works on 9 only", open_copy("privileged 2", c, 201, "renewed-password"), NINE)


def tpm_and_devices():
    """A running machine with a TPM cannot be cloned."""
    role("CtClone", "VM.Audit VM.Clone VM.PowerMgmt")
    role("PoolMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options")
    node("pvesh create /pools --poolid farm 2>/dev/null; qm stop 101; qm set 101 --tpmstate0 disks:1,version=v2.0; qm start 101", check=False)
    me = user("vmclone", ("/vms/101", "CtClone"), ("/pool/farm", "PoolMaker"), ("/storage/disks", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    given = {"pool": "farm", "full": 1}
    settle()
    r = look(*me)
    same("TPM: claimed", ways(r, 101), ["stop it, clone it as a new guest in the pool farm and open that"])
    done = c.task("POST", "/nodes/pve/qemu/101/clone", newid=908, **given)
    same("TPM: not while it runs", "TPM" in done, True)
    same("TPM: stops it", c.task("POST", "/nodes/pve/qemu/101/status/stop"), "OK")
    same("TPM: clones it", c.task("POST", "/nodes/pve/qemu/101/clone", newid=908, **given), "OK")
    node("qm destroy 908; qm set 101 --delete tpmstate0; qm set 101 --usb0 spice")
    settle()
    same("USB of SPICE: claimed", ways(look(*me), 101), ["clone it as a new guest in the pool farm and open that"])
    same("USB of SPICE: clones it", c.task("POST", "/nodes/pve/qemu/101/clone", newid=908, **given), "OK")
    node("qm destroy 908; qm set 101 --delete usb0; qm set 101 --rng0 source=/dev/hwrng")
    same("hardware RNG: no claim", ways(look(*me), 101), [])
    same("hardware RNG: refused", c.task("POST", "/nodes/pve/qemu/101/clone", newid=908, **given) == "OK", False)
    node("qm destroy 908", check=False)
    node("qm set 101 --delete rng0")


def zones():
    """101 moves to a network of a zone on which the account has no right."""
    role("CtClone", "VM.Audit VM.Clone VM.PowerMgmt")
    role("PoolMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options")
    role("NetUse", "SDN.Use")
    want = ["clone it as a new guest in the pool farm and open that"]
    given = {"newid": 910, "pool": "farm", "full": 1}

    # A bridge that somebody made by hand, which the node does not list
    node("pvesh create /pools --poolid farm 2>/dev/null; qm stop 101; ip link add vmbr7 type bridge; qm set 101 --net0 virtio,bridge=vmbr7", check=False)
    settle()
    me = user("clerk", ("/vms/101", "CtClone"), ("/pool/farm", "PoolMaker"), ("/storage/disks", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("zones: other bridge claimed", ways(r, 101), want)
    same("zones: with a condition", "if vmbr7 is a bridge of the node and not a network of a zone" in str(r["guests"]), True)
    same("zones: clones it", c.task("POST", "/nodes/pve/qemu/101/clone", **given), "OK")
    node("qm destroy 910; ip link delete vmbr7")

    print(node("pvesh create /cluster/sdn/zones --zone campus --type simple; pvesh create /cluster/sdn/vnets --vnet office --zone campus; "
               "pvesh set /cluster/sdn; sleep 20; ip link add office type bridge; qm set 101 --net0 virtio,bridge=office; cat /etc/network/interfaces; "
               "grep -q 'iface vmbr0' /etc/network/interfaces || printf '\\nauto vmbr0\\niface vmbr0 inet static\\n\\taddress 10.10.10.1/24\\n"
               "\\tbridge-ports none\\n\\tbridge-stp off\\n\\tbridge-fd 0\\n' >> /etc/network/interfaces", check=False))
    r = look(*me)
    nets = c("GET", "/nodes/pve/network", type="any_bridge")[1]
    same("zones: what the node lists", [n["iface"] for n in nets], ["vmbr0"])
    same("zones: only claimed with a condition", "if office is a bridge of the node and not a network of a zone" in str(r["guests"]), True)
    same("zones: refused", c("POST", "/nodes/pve/qemu/101/clone", **given)[0], 403)
    for name, path, shown in (("clerk3", "/sdn", "the network office"), ("clerk2", "/sdn/zones/campus", "/sdn/zones/campus/office")):
        me = user(name, ("/vms/101", "CtClone"), ("/pool/farm", "PoolMaker"), ("/storage/disks", "PVEDatastoreUser"), (path, "NetUse"))
        r, c = look(*me), Client(*me)
        same(f"zones: {name} does not see the network", c("GET", "/cluster/sdn/vnets")[1], [])
        same(f"zones: {name} claimed", ways(r, 101), want)
        same(f"zones: {name} names it", f"SDN.Use on {shown}'" in str(r["guests"]), True)
        same(f"zones: {name} clones it", c.task("POST", "/nodes/pve/qemu/101/clone", **given), "OK")
        node("qm destroy 910")

    # A copy with another network. The right is on the zone, not on the bridge.
    role("Copier", "VM.Audit VM.Backup")
    role("NetMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options VM.Config.Network")
    me = user("clerk4", ("/vms/101", "Copier"), ("/pool/farm", "NetMaker"), ("/storage", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("zones: other network claimed", best(r, 101)[0], "back it up, restore it as a new guest in the pool farm and open that")
    same("zones: named on 8 only", "SDN.Use on /sdn/zones/localnetwork/vmbr0" in str(r["guests"]), not NINE)
    same("zones: backup", c.task("POST", "/nodes/pve/vzdump", vmid=101, storage="nightly", mode="stop"), "OK")
    again = {"archive": newest_backup(c, 101), "storage": "disks", "pool": "farm", "unique": 1}
    same("zones: not on the old network", c.task("POST", "/nodes/pve/qemu", vmid=911, **again) == "OK", False)
    node("qm destroy 911", check=False)
    same("zones: on the bridge", c.task("POST", "/nodes/pve/qemu", vmid=911, net0="virtio,bridge=vmbr0", **again), "OK")
    node("qm destroy 911")

    # VLANs, each with a right of its own
    bridge = "/sdn/zones/localnetwork/vmbr0"
    for tag, tags, works in (("tag=5,", (5, 7), False), ("tag=5,", (5, 7, 9), True), ("", (7, 9), not NINE), ("", (1, 7, 9), True)):
        node(f"qm set 101 --net0 'virtio,bridge=vmbr0,{tag}trunks=7;9'")
        me = user("clerk5", ("/vms/101", "CtClone"), ("/pool/farm", "PoolMaker"), ("/storage/disks", "PVEDatastoreUser"),
                  *((f"{bridge}/{tag}", "NetUse") for tag in tags))
        r, c = look(*me), Client(*me)
        # This account does not see the versions of the packages, so it gets a condition.
        depends = NINE and tags == (7, 9)
        same(f"VLANs {tag}{tags}: claimed",
             (ways(r, 101), "with libpve-guest-common-perl older than 6.0.16" in conditions(r, 101)),
             (want if works or depends else [], depends))
        same(f"VLANs {tag}{tags}: clones it", c.task("POST", "/nodes/pve/qemu/101/clone", **given) == "OK", works)
        node("qm destroy 910", check=False)
    node("qm set 101 --net0 virtio,bridge=vmbr0; ip link delete office")


def templates():
    """A template of each kind, of which the account may only make a backup."""
    print(node("qm clone 102 310 --full 1 --name golden && qm template 310; pct stop 200; pct clone 200 311 --full 1 --hostname gold && pct template 311; pct start 200"))
    role("Copier", "VM.Audit VM.Backup")
    node("pvesh create /pools --poolid farm 2>/dev/null", check=False)
    settle()
    me = user("golden", ("/vms/310", "Copier"), ("/vms/311", "Copier"), ("/pool/farm", "PVEVMAdmin"), ("/storage", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("template: claimed", ways(r, 310), ["back it up, restore it with template=0 as a new guest in the pool farm and open that"])
    same("template: backup", c.task("POST", "/nodes/pve/vzdump", vmid=310, storage="nightly", mode="stop"), "OK")
    again = {"archive": newest_backup(c, 310), "storage": "disks", "pool": "farm", "unique": 1}
    same("template: restores it", c.task("POST", "/nodes/pve/qemu", vmid=912, template=0, **again), "OK")
    same("template: starts it", c.task("POST", "/nodes/pve/qemu/912/status/start"), "OK")
    same("template: agent answers", agent_up(912), True)
    same("template: is root in it", "uid=0(root)" in run_in(c, 912), True)
    node("qm stop 912; qm destroy 912")

    same("container template: claimed", ways(r, 311), ["back it up, restore it as a new guest in the pool farm and open a clone of that"])
    same("container template: backup", c.task("POST", "/nodes/pve/vzdump", vmid=311, storage="nightly", mode="stop"), "OK")
    again = {"ostemplate": newest_backup(c, 311), "restore": 1, "storage": "disks", "pool": "farm"}
    same("container template: restores it", c.task("POST", "/nodes/pve/lxc", vmid=913, **again), "OK")
    same("container template: it does not start", c.task("POST", "/nodes/pve/lxc/913/status/start") == "OK", False)
    same("container template: clones it", c.task("POST", "/nodes/pve/lxc/913/clone", newid=914, full=1, pool="farm", storage="disks"), "OK")
    same("container template: switches the console", c("PUT", "/nodes/pve/lxc/914/config", cmode="shell")[0], 200)
    same("container template: is root in the clone", open_copy("container template", c, 914), True)
    node("pct stop 914; pct destroy 914; pct destroy 913")
    # On version 9, a restore can set a password, which the clone then has.
    role("NoOptions", "Pool.Audit VM.Audit VM.Allocate VM.Clone VM.Console VM.PowerMgmt")
    me = user("golden3", ("/vms/311", "Copier"), ("/pool/farm", "NoOptions"), ("/storage", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("container template, password: claimed on 9 only", ways(r, 311),
         ["back it up, restore it as a new guest in the pool farm and open a clone of that"] if NINE else [])
    same("container template, password: restores it", c.task("POST", "/nodes/pve/lxc", vmid=913, password="template-password", **again), "OK")
    same("container template, password: clones it", c.task("POST", "/nodes/pve/lxc/913/clone", newid=914, full=1, pool="farm", storage="disks"), "OK")
    same("container template, password: is root on 9 only", open_copy("container template, password", c, 914, "template-password"), NINE)
    node("pct stop 914; pct destroy 914; pct destroy 913")
    # A restore on version 8 starts what it restores, but not the clone.
    role("NoStart2", "Pool.Audit VM.Audit VM.Allocate VM.Clone VM.Console VM.Config.Options")
    me = user("golden2", ("/vms/311", "Copier"), ("/pool/farm", "NoStart2"), ("/storage", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("container template, may not start: not claimed", ways(r, 311), [])
    done = c.task("POST", "/nodes/pve/lxc", vmid=913, start=1, **again)
    same("container template, may not start: 913 does not run", (done, "running" in node("pct status 913", check=False)), (done, False))
    if node("pct status 913", check=False).strip():
        same("container template, may not start: clones it", c.task("POST", "/nodes/pve/lxc/913/clone", newid=914, full=1, pool="farm", storage="disks"), "OK")
        same("container template, may not start: refused", c("POST", "/nodes/pve/lxc/914/status/start")[0], 403)
    node("pct destroy 914; pct destroy 913", check=False)
    node("pct destroy 311; qm destroy 310")


def not_propagated():
    """Permissions.Modify without the tick at "Propagate"."""
    no_pools()
    node("qm create 207 --name fresh --memory 256")  # one that no other entry in the permissions names
    settle()
    me = user("stayer", ("/", "PVEAuditor"), ("/vms/101", "PVEAuditor"))
    node("pveum acl modify /vms --propagate 0 --users stayer@pve --roles Administrator")
    r, c = look(*me), Client(*me)
    same("not propagated: claimed", ways(r, 207)[:1], ["give itself every right on it"])
    same("not propagated: not with an entry of its own", ways(r, 101), [])
    same("not propagated: not before", c("PUT", "/nodes/pve/qemu/207/config", description="x")[0], 403)
    same("not propagated: changes the entry", c("PUT", "/access/acl", path="/vms", users="stayer@pve", roles="Administrator", propagate=1)[0], 200)
    same("not propagated: has it now", c("PUT", "/nodes/pve/qemu/207/config", description="x")[0], 200)
    same("not propagated: but not 101", c("PUT", "/nodes/pve/qemu/101/config", description="x")[0], 403)
    node("qm destroy 207")

    me = user("stayer2")
    node("pveum acl modify /vms --propagate 0 --users stayer2@pve --roles Administrator")
    r = look(*me)
    same("not propagated: lists nothing", r["guests"], [])
    same("not propagated: said", "the account can give itself every right on all guests, but may not list them" in r["notes"], True)

    me = user("stayer3")
    node("pveum acl modify /access --propagate 0 --users stayer3@pve --roles Administrator")
    r, c = look(*me), Client(*me)
    way_in = 'add stayer3@pve to the group "admins", which can do everything' if NINE else ROOT_TOKEN
    same("not propagated: full control", (way_in in full(r),
                                          ["Permissions.Modify on /access"] in [step["needs"] for step in r["full_control"]]), (True, True))
    same("not propagated: may not join", c("PUT", "/access/users/stayer3@pve", groups="admins", append=1)[0], 403)
    same("not propagated: no token yet", makes_token(c, "root@pam"), 403)
    same("not propagated: changes /access", c("PUT", "/access/acl", path="/access", users="stayer3@pve", roles="Administrator", propagate=1)[0], 200)
    same("not propagated: a token for root on 8 only", makes_token(c, "root@pam"), 403 if NINE else True)
    same("not propagated: joins", c("PUT", "/access/users/stayer3@pve", groups="admins", append=1)[0], 200)
    same("not propagated: is admin", admin_now(c), True)
    node("pveum user delete stayer3@pve")


def unseen_pool():
    """Rights on all pools, but without the right to see them."""
    no_pools()
    node("pvesh create /pools --poolid lab; pct stop 200; pct clone 200 344 --full 1 --hostname pooled; pct start 200; "
         "vzdump 344 --storage nightly --compress zstd --mode stop")
    role("PoolBlind", "VM.Audit VM.Allocate VM.Console VM.Config.Options")
    me = user("poolblind", ("/pool", "PoolBlind"), ("/vms", "PVEAuditor"), ("/storage/disks", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("unseen pool: claimed on 8 only", ways(r, 344), [] if NINE else ["restore its backup over itself in a pool, which deletes everything newer than the backup, and open that"])
    same("unseen pool: with the name", "if it knows the name of a pool" in conditions(r, 344), not NINE)
    old = {"ostemplate": newest_backup(Client(*ROOT), 344), "restore": 1, "force": 1, "storage": "disks", "cmode": "shell", "start": 1}
    same("unseen pool: not without it", c("POST", "/nodes/pve/lxc", vmid=344, **old)[0], 403)
    done = c.task("POST", "/nodes/pve/lxc", vmid=344, pool="lab", **old)
    same("unseen pool: restores it on 8 only", (done == "OK", done.startswith("403")), (not NINE, NINE))
    if not NINE:
        time.sleep(20)
        same("unseen pool: is root in it", "uid=0(root)" in c.shell("/nodes/pve/lxc/344", [("id\n", 5)]), True)
    node("pct stop 344", check=False)
    node("pct destroy 344")
    no_pools()


def back_into_a_pool():
    """A backup over the same guest puts it into a pool, for which nobody asks for a right on this pool."""
    no_pools()
    node("pvesh create /pools --poolid lab; pct stop 200; pct clone 200 345 --full 1 --hostname again; pct start 200")
    settle()
    role("BackupOnly", "VM.Audit VM.Backup")
    role("AllocateOnly", "VM.Audit VM.Allocate")
    role("InPool", "Pool.Audit VM.Audit VM.Console VM.Config.Options VM.PowerMgmt")
    role("InPool2", "Pool.Audit VM.Audit VM.Console VM.Config.Options")
    more = [("/pool", "PVEPoolUser"), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork", "PVESDNUser")]
    base, pure = "/nodes/pve/lxc/345", {"restore": 1, "storage": "disks", "pool": "lab"}
    me = user("returner", ("/vms/345", "BackupOnly"), ("/pool/lab", "InPool"), *more)
    r, c = look(*me), Client(*me)
    want = ["back it up, restore it over itself in the pool lab and open that"]
    same("back into a pool: claimed", (ways(r, 345), conditions(r, 345)), (want, ""))
    same("back into a pool: not before", c("PUT", base + "/config", cmode="shell")[0], 403)
    same("back into a pool: backup", c.task("POST", "/nodes/pve/vzdump", vmid=345, storage="nightly", mode="stop"), "OK")
    old = {"ostemplate": newest_backup(c, 345), **pure}
    same("back into a pool: no new guest", c("POST", "/nodes/pve/lxc", vmid=947, **old)[0], 403)
    same("back into a pool: restores it", c.task("POST", "/nodes/pve/lxc", vmid=345, force=1, **old), "OK")
    same("back into a pool: switches the console", c("PUT", base + "/config", cmode="shell")[0], 200)
    same("back into a pool: is root in it", open_copy("back into a pool", c, 345), True)

    node("pct set 345 --delete cmode; pvesh set /pools --poolid lab --vms 345 --delete 1; pct start 345", check=False)
    settle()
    r = look(*me)
    same("back into a pool: running", (ways(r, 345), conditions(r, 345)), (want, "once somebody stops it"))
    same("back into a pool: refused while it runs", c.task("POST", "/nodes/pve/lxc", vmid=345, force=1, **old) == "OK", False)
    node("pct stop 345")
    settle()

    # Its own pool is better than a backup of which it must know the name.
    role("NoName", "VM.Audit VM.Allocate VM.Console VM.PowerMgmt")
    role("PoolOwner", "Pool.Audit Pool.Allocate VM.Config.Options")
    mover = user("mover9", ("/vms/345", "NoName"), ("/pool/lab", "PoolOwner"), *more)
    r, d = look(*mover), Client(*mover)
    move = "move it into the pool lab and switch its console to a root shell and restart it"
    same("no name needed: claimed", ways(r, 345),
         [*(["restore its backup over itself with a new root password and unprivileged=1, "
             "which deletes everything newer than the backup"] if NINE else []), move])
    same("no name needed: moves it", d("PUT", "/pools", poolid="lab", vms=345)[0], 200)
    time.sleep(3)
    same("no name needed: switches the console", d("PUT", base + "/config", cmode="shell")[0], 200)
    same("no name needed: is root in it", open_copy("no name needed", d, 345), True)

    # From another pool: it is then in both, and the first name counts.
    for other, wins in (("zoo", True), ("aaa", False)):
        node(f"pct stop 345; pct set 345 --delete cmode; pvesh set /pools --poolid lab --vms 345 --delete 1; "
             f"pvesh create /pools --poolid {other}; pvesh set /pools --poolid {other} --vms 345", check=False)
        settle()
        same(f"back from the pool {other}: claimed", ways(look(*me), 345), want if wins else [])
        same(f"back from the pool {other}: restores it", c.task("POST", "/nodes/pve/lxc", vmid=345, force=1, **old), "OK")
        time.sleep(3)
        same(f"back from the pool {other}: has it", c("PUT", base + "/config", cmode="shell")[0] == 200, wins)
        node(f"pvesh set /pools --poolid {other} --vms 345 --delete 1; pvesh delete /pools --poolid {other}", check=False)
    node("pct set 345 --delete cmode; pvesh set /pools --poolid lab --vms 345 --delete 1", check=False)
    settle()

    # Without the right to start it, which only version 8 does not ask for
    me = user("returner2", ("/vms/345", "BackupOnly"), ("/pool/lab", "InPool2"), *more)
    r, c = look(*me), Client(*me)
    same("back, not started: claimed on 8 only", ways(r, 345), [] if NINE else want)
    done = c.task("POST", "/nodes/pve/lxc", vmid=345, force=1, cmode="shell", start=1, **old)
    same("back, not started: works on 8 only", (done == "OK", done.startswith("403")), (not NINE, NINE))
    if not NINE:
        time.sleep(20)
        same("back, not started: is root in it", "uid=0(root)" in c.shell(base, [("id\n", 5)]), True)
    node("pct stop 345; pct set 345 --delete cmode; pvesh set /pools --poolid lab --vms 345 --delete 1", check=False)
    settle()

    # With VM.Allocate, it can only take a backup that is there. The volume mp0 is not in it.
    node("pct set 345 --mp0 disks:1,mp=/data")
    settle()
    me = user("returner3", ("/vms/345", "AllocateOnly"), ("/pool/lab", "InPool"), *more)
    r, c = look(*me), Client(*me)
    same("back with VM.Allocate: claimed", ways(r, 345),
         ["restore its backup over itself in the pool lab, which deletes everything newer than the backup and mp0, and open that"])
    same("back with VM.Allocate: with the name", KNOWS in conditions(r, 345), True)
    same("back with VM.Allocate: restores it", c.task("POST", "/nodes/pve/lxc", vmid=345, force=1, **old), "OK")
    same("back with VM.Allocate: mp0 is gone", "mp0" in node("pct config 345"), False)
    same("back with VM.Allocate: switches the console", c("PUT", base + "/config", cmode="shell")[0], 200)

    # An entry for a pool that does not exist
    node("pct stop 345; pct destroy 345", check=False)
    no_pools()
    me = user("nowhere", ("/vms/200", "BackupOnly"), ("/pool/gone", "PVEVMAdmin,PVEPoolUser"), *more[1:])
    r, c = look(*me), Client(*me)
    same("a pool that is gone: not claimed", ways(r, 200), [])
    given = {"ostemplate": old["ostemplate"], "restore": 1, "storage": "disks", "pool": "gone"}
    same("a pool that is gone: refused", c.task("POST", "/nodes/pve/lxc", vmid=947, **given) == "OK", False)


def names_of_pools():
    """On version 8, the name of a new pool can start with a dash, which comes before all digits."""
    no_pools()
    made = Client(*ROOT)("POST", "/pools", poolid="7")[0]
    same("names of pools: a digit on 8 only", made == 200, not NINE)
    if NINE:
        return
    node("pct stop 200; pct clone 200 346 --full 1 --hostname seven; pct start 200; pvesh set /pools --poolid 7 --vms 346")
    settle()
    role("BackupOnly", "VM.Audit VM.Backup")
    role("PoolMaker2", "Pool.Allocate Pool.Audit VM.Console VM.Config.Options VM.PowerMgmt")
    me = user("namer", ("/vms", "BackupOnly"), ("/pool", "PoolMaker2"), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork", "PVESDNUser"))
    node("pveum acl modify /pool/7 --users namer@pve --roles PVEPoolUser")
    r, c = look(*me), Client(*me)
    same("names of pools: claimed", ways(r, 346), ["back it up, restore it over itself in a new pool with a name before 7 and open that"])
    same("names of pools: not before", c("PUT", "/nodes/pve/lxc/346/config", cmode="shell")[0], 403)
    same("names of pools: backup", c.task("POST", "/nodes/pve/vzdump", vmid=346, storage="nightly", mode="stop"), "OK")
    same("names of pools: makes it", c("POST", "/pools", poolid="-0")[0], 200)
    old = {"ostemplate": newest_backup(c, 346), "restore": 1, "force": 1, "storage": "disks", "pool": "-0"}
    same("names of pools: restores it", c.task("POST", "/nodes/pve/lxc", vmid=346, **old), "OK")
    time.sleep(3)
    same("names of pools: switches the console", c("PUT", "/nodes/pve/lxc/346/config", cmode="shell")[0], 200)
    same("names of pools: is root in it", open_copy("names of pools", c, 346), True)
    node("pct stop 346; pct destroy 346", check=False)
    no_pools()


def drive_after_a_restore():
    """A restore takes no new drive, so on version 8 the copy that it starts has none either."""
    no_pools()
    node("pvesh create /pools --poolid farm; qm clone 102 355 --full 1 --name plain; qm set 355 --delete ide2,cipassword")
    settle()
    role("Copier", "VM.Audit VM.Backup")
    role("Adder", "Pool.Audit VM.Audit VM.Allocate VM.Config.CDROM VM.Config.Cloudinit")
    more = [("/vms/355", "Copier"), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork", "PVESDNUser")]
    me = user("adder", ("/pool/farm", "Adder"), *more)
    r, c = look(*me), Client(*me)
    same("drive after a restore: not claimed", ways(r, 355), [])
    same("drive after a restore: backup", c.task("POST", "/nodes/pve/vzdump", vmid=355, storage="nightly", mode="stop"), "OK")
    old = {"archive": newest_backup(c, 355), "storage": "disks", "pool": "farm", "unique": 1}
    same("drive after a restore: not together", c("POST", "/nodes/pve/qemu", vmid=956, ide2="disks:cloudinit", **old)[0] == 200, False)
    same("drive after a restore: starts on 8 only", c.task("POST", "/nodes/pve/qemu", vmid=956, start=1, **old) == "OK", not NINE)
    if not NINE:
        same("drive after a restore: may not restart it", c("POST", "/nodes/pve/qemu/956/status/stop")[0], 403)
    node("qm stop 956; qm destroy 956", check=False)
    role("Adder2", "Pool.Audit VM.Audit VM.Allocate VM.Config.CDROM VM.Config.Cloudinit VM.PowerMgmt")
    me = user("adder2", ("/pool/farm", "Adder2"), *more)
    r, c = look(*me), Client(*me)
    same("drive after a restore: claimed with VM.PowerMgmt", best(r, 355)[0], "back it up, restore it as a new guest in the pool farm and open that")
    same("drive after a restore: restores it", c.task("POST", "/nodes/pve/qemu", vmid=956, **old), "OK")
    same("drive after a restore: adds the drive", c("PUT", "/nodes/pve/qemu/956/config", ide2="disks:cloudinit", ciuser="alpine", cipassword="added-later")[0], 200)
    same("drive after a restore: starts it", c.task("POST", "/nodes/pve/qemu/956/status/start"), "OK")
    node("qm stop 956; qm destroy 956; qm destroy 355", check=False)
    no_pools()


def switched_on_later():
    """The guest agent and the console of a container, for an account that may not restart them."""
    # It has to be up before the backup, or nothing in it answers when it is asked to stop.
    node("qm stop 101; qm set 101 --agent 1; qm start 101; pct set 201 --delete cmode; pct start 201", check=False)
    same("on later: the machine is up", agent_up(101), True)
    node("qm set 101 --delete agent; qm shutdown 101 --timeout 120 --forceStop 1; qm start 101", check=False)
    time.sleep(90)
    role("Waiter", f"VM.Audit VM.Backup VM.Config.Options VM.Console {AGENT}")
    me = user("waiter", ("/vms/101", "Waiter"), ("/vms/201", "Waiter"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    how = "switch on the guest agent, restart it with a backup and run commands or set a password as root or SYSTEM with the guest agent"
    same("on later: claimed", how in ways(r, 101), True)
    same("on later: nobody else is needed", "next restart" in conditions(r, 101), False)
    same("on later: the container", (ways(r, 201), conditions(r, 201)), (["switch its console to a root shell and restart it with a backup"], ""))
    role("Waiter2", f"VM.Audit VM.Config.Options VM.Console {AGENT}")
    other = look(*user("waiter2", ("/vms/101", "Waiter2"), ("/vms/201", "Waiter2"), ("/storage", "PVEDatastoreUser")))
    same("on later: somebody else is needed without a backup", ["after its next restart" in conditions(other, n) for n in (101, 201)], [True, True])
    base = "/nodes/pve/qemu/101"
    same("on later: switches it on", c("PUT", base + "/config", agent=1)[0], 200)
    same("on later: may not stop it", c("POST", base + "/status/stop")[0], 403)
    same("on later: does not run yet", c("POST", base + "/agent/exec", command="id")[0] != 200, True)
    same("on later: a backup restarts the machine", c.task("POST", "/nodes/pve/vzdump", vmid=101, storage="nightly", mode="stop"), "OK")
    same("on later: agent answers", agent_up(101), True)
    same("on later: is root", "uid=0(root)" in run_in(c, 101), True)
    node("qm stop 101; qm set 101 --delete agent")
    base = "/nodes/pve/lxc/201"
    same("on later: switches the console", c("PUT", base + "/config", cmode="shell")[0], 200)
    same("on later: may not stop the container", c("POST", base + "/status/stop")[0], 403)
    same("on later: a backup restarts the container", c.task("POST", "/nodes/pve/vzdump", vmid=201, storage="nightly", mode="stop"), "OK")
    time.sleep(20)
    same("on later: is root in the container", "uid=0(root)" in c.shell(base, [("id\n", 5)]), True)
    node("pct set 201 --delete cmode; pct stop 201; pct start 201", check=False)


def cpu_model():
    """Version 9 has a permission for the CPU models of the cluster."""
    node("mkdir -p /etc/pve/virtual-guest; printf 'cpu-model: labcpu\n\treported-model qemu64\n' > /etc/pve/virtual-guest/cpu-models.conf; qm set 101 --cpu custom-labcpu")
    role("CtClone", "VM.Audit VM.Clone VM.PowerMgmt")
    role("PoolMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options")
    given = {"newid": 915, "pool": "farm", "full": 1}
    want = ["clone it as a new guest in the pool farm and open that"]
    rights = [("/vms/101", "CtClone"), ("/pool/farm", "PoolMaker"), ("/storage/disks", "PVEDatastoreUser"), ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser")]
    me = user("cpus", *rights)
    r, c = look(*me), Client(*me)
    same("CPU model: claimed on 8 only", ways(r, 101), [] if NINE else want)
    same("CPU model: clones it on 8 only", c.task("POST", "/nodes/pve/qemu/101/clone", **given) == "OK", not NINE)
    node("qm destroy 915", check=False)
    me = user("cpus", *rights, ("/mapping/cpu/labcpu", "PVEMappingUser"))
    r, c = look(*me), Client(*me)
    same("CPU model: claimed with the right", ways(r, 101), want)
    same("CPU model: clones it", c.task("POST", "/nodes/pve/qemu/101/clone", **given), "OK")
    node("qm destroy 915; qm set 101 --cpu flags=+aes,cputype=custom-labcpu; qm config 101 | grep ^cpu")
    me = user("cpus", *rights)
    r, c = look(*me), Client(*me)
    same("CPU model in another order: claimed on 8 only", ways(r, 101), [] if NINE else want)
    same("CPU model in another order: clones it on 8 only", c.task("POST", "/nodes/pve/qemu/101/clone", **given) == "OK", not NINE)
    node("qm destroy 915", check=False)
    node("qm set 101 --cpu qemu64; rm /etc/pve/virtual-guest/cpu-models.conf")


def hidden_things():
    """Rights that do not put a storage, a group or a guest into the lists."""
    role("Editor", "Permissions.Modify")
    node("pveum group add bosses 2>/dev/null; pveum group add juniors 2>/dev/null; pveum user modify root@pam --groups bosses", check=False)
    me = user("editor3", ("/access/groups/bosses", "Editor"))
    r, c = look(*me), Client(*me)
    same("group not listed: claimed", (full(r), *unknown(r)), ([], [], []) if NINE else ([], [], ["*"]))
    same("group not listed: takes the right", c("PUT", "/access/acl", path="/access/groups/bosses", users=me[0], roles="PVEUserAdmin")[0], 200)
    same("group not listed: token for root", makes_token(c, "root@pam"), 403 if NINE else True)
    node("pveum user modify root@pam --groups ''")

    me = user("editor4", ("/access/groups/juniors", "Editor"), ("/access/groups/admins", "Editor"), groups="juniors")
    r, c = look(*me), Client(*me)
    same("groups not listed: claimed", unknown(r)[0], ["admins"])
    for name in ("juniors", "admins"):
        c("PUT", "/access/acl", path=f"/access/groups/{name}", users=me[0], roles="PVEUserAdmin")
    same("groups not listed: joins admins", c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], 200)
    same("groups not listed: is admin now", admin_now(c), True)
    node("pveum user delete editor4@pve")

    # NoAccess on / for one of its groups: to join another one does not help, a new user does.
    node("pveum group add quiet 2>/dev/null; pveum acl modify / --groups quiet --roles NoAccess", check=False)
    me = user("quiet1", ("/access", "PVEUserAdmin"), ("/access", "PVEAuditor"), groups="quiet")
    r, c = look(*me), Client(*me)
    if NINE:
        same("NoAccess: claimed", full(r)[0], CREATE)
    same("NoAccess: joins admins", c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], 200)
    same("NoAccess: is no admin", admin_now(c), False)
    same("NoAccess: makes a user", c("POST", "/access/users", userid="fresh@pve", password="fresh-password", groups="admins")[0], 200)
    same("NoAccess: this one is admin", admin_now(Client("fresh@pve", "fresh-password")), True)
    same("NoAccess: new user covers all ACL paths", full_admin_now(Client("fresh@pve", "fresh-password")), True)
    node("pveum user delete fresh@pve; pveum user delete quiet1@pve; pveum group delete quiet")

    role("Whole", "Datastore.Allocate")
    node("vzdump 101 --storage nightly --mode stop; vzdump 101 --storage nightly --mode stop")
    me = user("whole", ("/storage/nightly", "Whole"))
    r, c = look(*me), Client(*me)
    same("storage not listed: said", "Datastore.Allocate on /storage/nightly" in str(r["notes"]), True)
    same("storage not listed: refused", c("GET", "/nodes/pve/storage/nightly/content")[0], 403)
    def kept():
        """Without the protected ones, which stay."""
        files = Client(*ROOT)("GET", "/nodes/pve/storage/nightly/content", content="backup", vmid=101)[1]
        return sum(not f.get("protected") for f in files)

    before = kept()
    same("storage not listed: prunes", c.task("DELETE", "/nodes/pve/storage/nightly/prunebackups", prune_backups="keep-last=1"), "OK")
    same("storage not listed: the older ones are gone", (before > 1, kept()), (True, 1))

    if NINE:
        role("ScreenOnly", "VM.Console")
        node("pveum acl modify /vms/555 --roles ScreenOnly --users whole@pve; pvesh set /cluster/options --next-id lower=100,upper=500,enforce=1")
        print(c("GET", "/cluster/nextid", vmid=555), c("GET", "/cluster/nextid", vmid=100))
        same("deleted guest and a fixed range of numbers", [g["id"] for g in look(*me)["guests"]], [])
        node("pveum acl modify /vms/100 --roles ScreenOnly --users whole@pve")
        same("guest not listed and a fixed range of numbers", [g["id"] for g in look(*me)["guests"]], [100])
        node("pvesh set /cluster/options --delete next-id")


def editor_of_users():
    """May only hand out rights below /access."""
    role("Editor", "Permissions.Modify")
    me = user("editor2", ("/access", "Editor"))
    r, c = look(*me), Client(*me)
    same("editor of users: claimed", (full(r), "*" in unknown(r)[0], unknown(r)[1]), ([], True, ["*"]) if NINE else ([ROOT_TOKEN], False, []))
    same("editor of users: not yet", c("PUT", "/access/users/editor2@pve", groups="admins", append=1)[0], 403)
    same("editor of users: takes the right", c("PUT", "/access/acl", path="/access", users="editor2@pve", roles="PVEUserAdmin")[0], 200)
    same("editor of users: joins admins", c("PUT", "/access/users/editor2@pve", groups="admins", append=1)[0], 200)
    same("editor of users: is admin now", admin_now(c), True)
    node("pveum user delete editor2@pve")


def hidden_group():
    """NoAccess on a group does not keep somebody out of it who may change all users."""
    me = user("usermgr4", ("/access", "PVEUserAdmin"), ("/access", "PVEAuditor"), ("/access/groups/admins", "NoAccess"))
    r, c = look(*me), Client(*me)
    same("hidden group: not listed", "admins" in [g["groupid"] for g in c("GET", "/access/groups")[1]], False)
    same("hidden group: claimed", CREATE in full(r), NINE)
    prove_new_administrator(c, "hidden group")
    same("hidden group: joins it", c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], 200)
    same("hidden group: is admin now", admin_now(c), True)
    same("hidden group: joining alone retains deeper overrides", full_admin_now(c), False)
    node("pveum user delete usermgr4@pve")


def picture(number, pages=1):
    """The text on the screen of a guest, which the node reads from the memory of its graphics card.

    Linux does not move the text when it scrolls. It shows a later part of this memory, which has
    room for eight pages.
    """
    words = []
    for page in range(pages):
        read = f"xp /2000xh {0xb8000 + 4000 * page:#x}"
        out = node(f"pvesh create /nodes/pve/qemu/{number}/monitor --command '{read}' --output-format json", check=False)
        words += [int(word, 16) & 255 for word in re.findall(r"0x([0-9a-f]{4})\b", out)]
    text = "".join(chr(word) if 32 <= word < 127 else " " for word in words)
    return "\n".join(line.rstrip() for line in (text[i:i + 80] for i in range(0, len(text), 80)) if line.strip())


def without_a_screen():
    """The console shows nobody a guest without a screen, and what it takes to give it one."""
    base, menu = "/nodes/pve/qemu/101", MENU
    role("Helper", "VM.Audit VM.Console VM.PowerMgmt")
    role("ScreenMaker", "VM.Audit VM.Console VM.PowerMgmt VM.Config.HWType")
    role("ScreenSaver", "VM.Audit VM.Console VM.Backup VM.Config.HWType")
    me = user("helper", ("/vms/101", "Helper"))
    c = Client(*me)

    def shows():
        """Has the running guest a screen that the server can show?"""
        return "-vnc" in node("tr '\\0' ' ' < /proc/$(cat /var/run/qemu-server/101.pid)/cmdline", check=False)

    node("qm stop 101; qm set 101 --vga none --delete serial0; qm start 101; sleep 5")
    same("no screen: claimed", ways(look(*me), 101), [])
    same("no screen: the server has none to show", shows(), False)
    text = c.shell(base, [("\r", 3)])
    print("   ", text[-300:])
    same("no screen: no text either", "unable to find a serial interface" in text, True)

    # A serial port that leads to a device of the node
    node("qm stop 101; qm set 101 --vga serial0 --serial0 /dev/tty20")
    same("port of the node: claimed", ways(look(*me), 101), [])
    text = c.shell(base, [("\r", 3)])
    print("   ", text[-300:])
    same("port of the node: the console refuses it", "wrong serial type on interface" in text, True)

    # A serial port that the console can show
    node("qm set 101 --vga none --serial0 socket")
    r = look(*me)
    same("serial port: claimed", ways(r, 101), [menu])
    same("serial port: the condition", "if it shows its boot menu on the serial port" in conditions(r, 101), True)

    def restart():
        c.task("POST", base + "/status/stop")
        same("serial port: starts", c.task("POST", base + "/status/start"), "OK")

    menu_shell("serial port", c, base, restart)

    def type_in(c, text):
        for letter in text:
            c("PUT", base + "/sendkey", key=KEYNAMES.get(letter, letter))
            time.sleep(0.1)

    def root_on_the_screen(what, c, begin, tries=3):
        """Stop the boot loader while the guest starts, and start a shell on its screen."""
        for _ in range(tries):
            shown, goes_on = "", begin()
            end = time.time() + 900
            while "boot:" not in shown and time.time() < end:
                for _ in range(10):
                    c("PUT", base + "/sendkey", key="esc")
                    time.sleep(0.2)
                shown = picture(101)
                if not goes_on() and time.time() < end - 60:
                    end = time.time() + 60  # it has started, so the menu comes now or not at all
            print("    boot menu:\n" + shown)
            c("PUT", base + "/sendkey", key="ctrl-u")
            type_in(c, "virt init=/bin/sh console=tty0 nomodeset\r")
            time.sleep(100)
            type_in(c, "\rid\r")
            time.sleep(5)
            shown = picture(101, 8)
            print("    screen:\n" + shown[-1500:])
            if "uid=0" in shown:
                break
        same(f"{what}: is root", "uid=0" in shown, True)
        end = time.time() + 900
        while goes_on() and time.time() < end:
            time.sleep(10)

    # It gives the guest a screen and restarts it.
    node("qm stop 101; qm set 101 --vga none --delete serial0; qm start 101; sleep 5")
    settle()
    me = user("screener", ("/vms/101", "ScreenMaker"))
    c = Client(*me)
    same("new screen: claimed", ways(look(*me), 101), ["delete its setting vga, " + menu])
    same("new screen: deletes the setting", c("PUT", base + "/config", delete="vga")[0], 200)
    same("new screen: not before the next start", shows(), False)

    def again():
        c.task("POST", base + "/status/stop")
        same("new screen: starts", c.task("POST", base + "/status/start"), "OK")
        return lambda: False

    root_on_the_screen("new screen", c, again)
    same("new screen: the server can show it", shows(), True)
    same("new screen: the console takes it", c("POST", base + "/vncproxy", websocket=1)[0], 200)

    # The same with a backup, for an account that may not stop or start it. The system in the guest
    # has to be up before, or nothing in it answers when the backup asks it to stop.
    node("qm stop 101; qm set 101 --vga none --agent 1; qm start 101")
    same("screen with a backup: the machine is up", agent_up(101), True)
    settle()
    me = user("saver", ("/vms/101", "ScreenSaver"), ("/storage/nightly", "PVEDatastoreUser"))
    c = Client(*me)
    r = look(*me)
    print("   ", ways(r, 101), conditions(r, 101))
    want = "delete its setting vga, restart it with a backup and start a root shell from its boot menu"
    same("screen with a backup: claimed", want in ways(r, 101), True)
    same("screen with a backup: may not stop it", c("POST", base + "/status/stop")[0], 403)
    same("screen with a backup: deletes the setting", c("PUT", base + "/config", delete="vga")[0], 200)
    before = set(node("pvesm list nightly --vmid 101 | awk '/vzdump/{print $1}'").split())

    def save():
        status, task = c("POST", "/nodes/pve/vzdump", vmid=101, storage="nightly", mode="stop", compress="zstd")
        same("screen with a backup: starts it", status, 200)
        path = f"/nodes/pve/tasks/{urllib.parse.quote(str(task), safe='')}/status"
        return lambda: c("GET", path)[1]["status"] == "running"

    root_on_the_screen("screen with a backup", c, save, 1)
    same("screen with a backup: the server can show it", shows(), True)
    node("qm unlock 101; qm stop 101; qm set 101 --delete vga,agent; qm set 101 --serial0 socket", check=False)
    for file in set(node("pvesm list nightly --vmid 101 | awk '/vzdump/{print $1}'").split()) - before:
        node(f"pvesm free {file}")
    print(node("qm config 101; pvesm list nightly --vmid 101"))
    node("pveum user delete screener@pve; pveum user delete saver@pve", check=False)


def other_cd():
    role("Seat", "VM.Audit VM.Console VM.PowerMgmt VM.Config.CDROM")
    me = user("seat", ("/vms/101", "Seat"), ("/storage/local", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    same("other CD: claimed", ways(r, 101), ["start it from another CD and open its disk", MENU])
    base = "/nodes/pve/qemu/101"
    c.task("POST", base + "/status/stop")
    same("other CD: puts it in", c("PUT", base + "/config", ide2="local:iso/alpine-virt.iso,media=cdrom")[0], 200)
    same("other CD: starts", c.task("POST", base + "/status/start"), "OK")
    for _ in range(12):  # Esc opens the menu of the BIOS, 2 is the CD
        for key in ("esc", "2"):
            c("PUT", base + "/sendkey", key=key)
            time.sleep(0.4)
    time.sleep(10)
    for _ in range(3):  # leave the prompt of the boot loader, if the keys went there
        c("PUT", base + "/sendkey", key="ret")
        time.sleep(1)
    shown, end = "", time.time() + 300
    while "login:" not in shown and time.time() < end:
        shown = c.shell(base, [("\n", 10)])
    look_inside = ("ls -d /media/*/apks; modprobe ext4; mkdir -p /disk; for d in /dev/sda /dev/sda[1-9]; do mount -o ro $d /disk; done; "
                   "grep ^alpine /disk/etc/shadow; cat /disk/etc/passwd | grep ^root\n")
    shown = c.shell(base, [("root\n", 8), (look_inside, 15)])
    print(shown[-900:])
    same("other CD: the CD system runs", "/apks" in shown.replace("/*/apks", ""), True)
    same("other CD: reads the disk of the guest", "root:x:0:0" in shown, True)
    me = user("seat2", ("/vms/101", "Seat"))
    r, c = look(*me), Client(*me)
    # It cannot put in another one, but the one that is still in there starts a system too.
    same("other CD without a CD: only the one in it", ways(r, 101), [MENU, "start it from an attached CD and open its disk"])
    same("other CD without a CD: refused", c("PUT", base + "/config", ide2="local:iso/alpine-virt.iso,media=cdrom")[0], 403)
    node("qm stop 101; qm set 101 --delete ide2")


def second_factor():
    me = user("codes", ("/", "PVEAuditor"))
    key = base64.b32encode(os.urandom(20)).decode()
    uri = f"otpauth://totp/lab:codes?secret={key}&digits=6&period=30&algorithm=SHA1&issuer=lab"

    def code():
        mac = hmac.new(base64.b32decode(key), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
        at = mac[-1] & 15
        return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7FFFFFFF) % 10**6:06}"

    node(f"pvesh create /access/tfa/codes@pve --type totp --description lab --totp '{uri}' --value {code()}")
    time.sleep(31)
    api = quenvelt.Api(HOST, PORT, True)
    api.login(*me, code)
    same("second factor: works", quenvelt.examine(api, me[0])["user"], me[0])
    try:
        quenvelt.Api(HOST, PORT, True).login(*me, lambda: "000000")
        same("second factor: a wrong code", "accepted", "refused")
    except quenvelt.Failure as error:
        same("second factor: a wrong code", str(error), f"{HOST} refused the login of codes@pve")


def command_line():
    def run(*args):
        done = subprocess.run([sys.executable, "quenvelt.py", *args], capture_output=True, text=True, timeout=120)
        return done.returncode, done.stdout, done.stderr

    me = user("cli", ("/", "PVEAuditor"))
    code, out, err = run(HOST, "-u", me[0], "-p", me[1])
    print(err)
    true = node("openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256").strip().split("=")[1]
    same("command: untrusted certificate stops it", (code, out, true in err), (1, "", True))
    same("command: works with the fingerprint", run(HOST, "-u", me[0], "-p", me[1], "--fingerprint", true)[0], 0)
    code, out, err = run(HOST, "-u", me[0], "-p", me[1], "--fingerprint", "AB" * 32)
    same("command: stops at another fingerprint", (code, out, "another fingerprint" in err), (1, "", True))
    same("command: works with -k", run(HOST, "-u", me[0], "-p", me[1], "-k")[0], 0)
    same("command: JSON", json.loads(run(f"https://{HOST}:{PORT}/", "-u", me[0], "-p", me[1], "-k", "--json")[1])["user"], me[0])
    same("command: wrong password", run(HOST, "-u", me[0], "-p", "wrong", "-k"), (1, "", f"quenvelt: {HOST} refused the login of cli@pve\n"))
    same("command: wrong token", run(HOST, "-u", "cli@pve!no", "-p", "wrong", "-k"), (1, "", f"quenvelt: {HOST} refused the login of cli@pve!no\n"))
    same("command: closed port", run(HOST, "-u", me[0], "-p", "x", "-P", "1")[0], 1)


def example():
    """The account in the README: a helpdesk that may use all guests and their backups."""
    me = user("support", ("/vms", "PVEVMUser"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    # 200 needs a right on its network, and version 8 sets no new password in a container.
    same("example: guests", [g["id"] for g in r["guests"] if g["ways"] and g["visible"]], [100, 101, 102] + [201] * NINE)
    agrees("example", r, c)


def root():
    node("echo 'root:lab-root-password' | chpasswd")
    r = look("root@pam", "lab-root-password")
    same("root: full control", len(r["full_control"]), 1)


def agrees(who, r, c):
    """Whatever the tool says about the agent and cloud-init, the server has to say the same."""
    for number in (100, 102):
        base = f"/nodes/pve/qemu/{number}"
        run = c("POST", base + "/agent/exec", command="id")[0] == 200
        write = c("POST", base + "/agent/file-write", file="/tmp/lab", content="x")[0] == 200
        read = c("GET", base + "/agent/file-read", file="/etc/shadow")[0] == 200
        said = has(r, number, "run commands")
        same(f"{who}: exec in {number} as claimed", said, run)
        same(f"{who}: write in {number} as claimed", said or has(r, number, "write any file"), write)
        same(f"{who}: read in {number} as claimed", said or has(r, number, "read any file"), read)
        if has(r, number, "cloud-init"):
            same(f"{who}: cloud-init of {number} as claimed", c("PUT", base + "/config", cipassword="first-password")[0], 200)


# Roles as they are written in guides and projects that people copy from.
MONITOR = "" if NINE else "VM.Monitor "
TERRAFORM = (
    "Datastore.AllocateSpace Datastore.AllocateTemplate Datastore.Audit Pool.Allocate Sys.Audit Sys.Console "
    "Sys.Modify VM.Allocate VM.Audit VM.Clone VM.Config.CDROM VM.Config.Cloudinit VM.Config.CPU VM.Config.Disk "
    "VM.Config.HWType VM.Config.Memory VM.Config.Network VM.Config.Options VM.Migrate VM.PowerMgmt SDN.Use " + MONITOR
).strip()


OWN_ROLE = "put every right into its own role on /, which is not built in"


def grows(who, c, name, *accounts):
    """Put the missing right into a role, and then take every right."""
    same(f"{who}: changes the role", c("PUT", f"/access/roles/{name}", append=1, privs="Permissions.Modify")[0], 200)
    for account in accounts:
        kind = "tokens" if "!" in account else "users"
        same(f"{who}: gives {kind} all", c("PUT", "/access/acl", path="/", roles="Administrator", **{kind: account})[0], 200)
    same(f"{who}: is admin", admin_now(c), True)
    same(f"{who}: has a right that the role did not have", "Sys.PowerMgmt" in c("GET", "/access/permissions", path="/")[1]["/"], True)


def roles_that_can_change():
    """Sys.Modify on /access allows to change every role but the built-in ones."""
    # Its role on / comes from others and has little. The one on /access changes it.
    role("Watcher", "Sys.Audit VM.Audit")
    role("RoleKeeper", "Sys.Modify")
    me = user("keeper", ("/", "Watcher"), ("/access", "RoleKeeper,PVEAuditor"))
    r, c = look(*me), Client(*me)
    alternative = CREATE if NINE else ROOT_TOKEN
    same("roles: account for the different role on /access", any(
        "RoleKeeper" in how and alternative in how for how in full(r)), True)
    same("roles: no built-in one", c("PUT", "/access/roles/PVEAuditor", append=1, privs="Permissions.Modify")[0] == 200, False)
    grows("roles: small", c, "Watcher", me[0])
    same("roles: root role alone leaves a deeper restriction", full_admin_now(c), False)
    status, all_roles = Client(*ROOT)("GET", "/access/roles")
    assert status == 200
    every = next(r["privs"] for r in all_roles if r["roleid"] == "Administrator")
    same("roles: may also edit the separate role", c(
        "PUT", "/access/roles/RoleKeeper", privs=every)[0], 200)
    same("roles: both roles cover all ACL paths", full_admin_now(c), True)

    # A built-in role on /, or one that is not propagated and has Sys.Modify
    me = user("keeper2", ("/", "PVEAuditor"), ("/access", "PVEAuditor"))
    same("roles: nothing with built-in roles", full(look(*me)), [])
    same("roles: really nothing", Client(*me)("PUT", "/access/roles/Watcher", append=1, privs="Permissions.Modify")[0], 403)
    role("OnTop", "Sys.Modify Sys.Audit")
    me = user("keeper3")
    node("pveum acl modify / --propagate 0 --users keeper3@pve --roles OnTop")
    same("roles: not propagated: not claimed", full(look(*me)), [])
    same("roles: not propagated: refused", Client(*me)("PUT", "/access/roles/OnTop", append=1, privs="Permissions.Modify")[0], 403)

    # Only on /access. It gives itself the rights on users, and changes the role of a group.
    for spread in (1, 0):
        role("Small", "Sys.Audit")
        node("pveum group add small 2>/dev/null; pveum acl modify / --groups small --roles Small", check=False)
        role("RoleKeeper", "Sys.Modify Sys.Audit")
        me = user("keeper4")
        node(f"pveum acl modify /access --propagate {spread} --users keeper4@pve --roles RoleKeeper")
        r, c = look(*me), Client(*me)
        first = "put every right into the role RoleKeeper"
        if NINE:
            join = "create a new user in the group "
            same(f"roles: on /access, {spread}: claimed", {f'{first} and the role Small and {join}"small"',
                                                           f'{first} and {join}"admins", which can do everything'} <= set(full(r)), True)
        else:
            same(f"roles: on /access, {spread}: claimed", full(r), [f"{first} and {ROOT_TOKEN}"])
        same(f"roles: on /access, {spread}: may not join yet", c("PUT", "/access/users/keeper4@pve", groups="small", append=1)[0], 403)
        same(f"roles: on /access, {spread}: its own role", c("PUT", "/access/roles/RoleKeeper", append=1, privs="Permissions.Modify")[0], 200)
        same(f"roles: on /access, {spread}: every right there",
             c("PUT", "/access/acl", path="/access", users=me[0], roles="Administrator", propagate=1)[0], 200)
        prove_new_administrator(c, f"roles: on /access, {spread}")
        if spread:
            same("roles: on /access: joins", c("PUT", "/access/users/keeper4@pve", groups="small", append=1)[0], 200)
            same("roles: on /access: not yet", admin_now(c), False)
            grows("roles: on /access", c, "Small", me[0])
        else:
            same("roles: on /access: joins admins", c("PUT", "/access/users/keeper4@pve", groups="admins", append=1)[0], 200)
            same("roles: on /access: is admin", admin_now(c), True)
            same("roles: on /access: token for root on 8 only", makes_token(c, "root@pam"), 403 if NINE else True)
    node("for name in keeper keeper2 keeper3 keeper4; do pveum user delete $name@pve; done; pveum group delete small", check=False)


def groups_that_change_their_role():
    """A group for a tool has Sys.Modify on /, and somebody else may put users into it."""
    node("pveum group add tools 2>/dev/null; pveum group add helpers 2>/dev/null; pveum acl modify / --groups helpers --roles PVEAuditor; "
         "pveum acl modify /access/groups/helpers --groups helpers --roles PVEUserAdmin; "
         "pveum acl modify /access/groups/tools --groups helpers --roles PVEUserAdmin", check=False)
    put = " and put every right into the role TerraformProv"
    own = " and put every right into the role of this user on /"

    def again():
        role("TerraformProv", TERRAFORM)
        node("pveum acl modify / --groups tools --roles TerraformProv")

    again()
    user("toolman", groups="tools")
    me = user("helper", groups="helpers")
    r, c = look(*me), Client(*me)
    same("tools: joins", [w["needs"] for w in r["full_control"] if w["how"] == f'move helper@pve from its groups to the group "tools"{put}'],
         [["User.Modify on /access/groups/tools", "User.Modify on /access/groups/helpers"]])
    same("tools: may not change the role yet", c("PUT", "/access/roles/TerraformProv", append=1, privs="Permissions.Modify")[0], 403)
    same("tools: really moves", c("PUT", "/access/users/helper@pve", groups="tools", append=0)[0], 200)
    grows("tools: joins", c, "TerraformProv", me[0])
    same("tools: all named ACL paths", full_admin_now(c), True)
    node("pveum user delete helper@pve")

    # The same with an entry of its own on /access. This beats what the group has there, so it takes a new user.
    again()
    me = user("helper2", ("/access", "PVEAuditor"), ("/access/realm/pve", "PVEUserAdmin"), groups="helpers")
    r, c = look(*me), Client(*me)
    same("tools: only a new user", [h for h in full(r) if '"tools"' in h], [f'create a new user in the group "tools"{put}'])
    how = ("set a new password for" if NINE else "make an API token for") + f" toolman@pve{own}"
    same("tools: or the one that is there", how in full(r), True)
    same("tools: joining", c("PUT", "/access/users/helper2@pve", groups="tools", append=1)[0], 200)
    same("tools: joining does not help", c("PUT", "/access/roles/TerraformProv", append=1, privs="Permissions.Modify")[0], 403)
    same("tools: makes a user", c("POST", "/access/users", userid="made2@pve", password="made-password", groups="tools")[0], 200)
    grows("tools: new user", Client("made2@pve", "made-password"), "TerraformProv", "made2@pve")
    again()
    if NINE:
        same("tools: sets a password", c("PUT", "/access/password", userid="toolman@pve", password="taken-over",
                                         confirmation_password=me[1])[0], 200)
        man = Client("toolman@pve", "taken-over")
    else:
        status, made = c("POST", "/access/users/toolman@pve/token/taken", privsep=0)
        same("tools: makes a token", status, 200)
        man = Client(made["full-tokenid"], made["value"])
    grows("tools: member", man, "TerraformProv", "toolman@pve")
    # An entry of the group on /access without Sys.Modify
    again()
    node("pveum acl modify /access --groups tools --roles PVEAuditor")
    me = user("helper3", groups="helpers")
    same("tools: kept out of /access", [h for h in full(look(*me)) if put in h or own in h], [])
    node("pveum user modify helper3@pve --groups tools --append 1")
    same("tools: really kept out", Client(*me)("PUT", "/access/roles/TerraformProv", append=1, privs="Permissions.Modify")[0], 403)
    node("for name in helper2 helper3 made2 toolman; do pveum user delete $name@pve; done; pveum group delete tools; pveum group delete helpers", check=False)


def groups_on_the_same_path():
    """The roles of all groups on a path count together, but NoAccess beats them, and an entry on /access beats the one on /."""
    def again():
        role("MixSmall", "VM.Audit")
        role("MixEdit", "Sys.Modify")
        role("MixWatch", "Sys.Audit")
        role("MixUsers", "User.Modify")
        role("MixMaker", "Realm.AllocateUser")
        role("MixTop", "Sys.Modify VM.Audit")
        node("for g in mixtools mixtop mixwatch; do pveum group add $g; done; pveum acl modify / --groups mixtools --roles MixSmall; "
             "pveum acl modify /access --groups mixtools --roles MixEdit; pveum acl modify / --groups mixtop --roles MixTop; "
             "pveum acl modify /access --groups mixwatch --roles MixWatch", check=False)

    again()
    put = " and put every right into the role "
    allowed = [(f"/access/groups/{name}", "MixUsers") for name in ("mixtools", "mixtop", "mixwatch")]
    me = user("mixer", *allowed, groups="mixwatch")
    r, c = look(*me), Client(*me)
    same("mixed: claimed", full(r), ['add mixer@pve to the group "mixtools" and put every right into the roles MixEdit and MixSmall and MixUsers and MixWatch, which gives it every right'])
    change = {"append": 1, "privs": "Permissions.Modify"}
    same("mixed: may not change the role yet", c("PUT", "/access/roles/MixSmall", **change)[0], 403)
    same("mixed: joins", c("PUT", "/access/users/mixer@pve", groups="mixtools", append=1)[0], 200)
    status, all_roles = Client(*ROOT)("GET", "/access/roles")
    assert status == 200
    every = next(r["privs"] for r in all_roles if r["roleid"] == "Administrator")
    for name in ("MixEdit", "MixSmall", "MixUsers", "MixWatch"):
        same("mixed: edit the named role " + name,
             c("PUT", "/access/roles/" + name, privs=every)[0], 200)
    grows("mixed: joins", c, "MixSmall", me[0])
    same("mixed: all named ACL paths", full_admin_now(c), True)

    again()
    me = user("mixer2", *allowed, groups="mixwatch")
    c = Client(*me)
    same("mixed: joins the other", c("PUT", "/access/users/mixer2@pve", groups="mixtop", append=1)[0], 200)
    same("mixed: joining is not enough", c("PUT", "/access/roles/MixTop", **change)[0], 403)
    same("mixed: leaves the first", c("PUT", "/access/users/mixer2@pve", groups="mixtop")[0], 200)
    grows("mixed: moves", c, "MixTop", me[0])

    again()
    node("pveum user delete mixer@pve; pveum user delete mixer2@pve", check=False)
    node("pveum acl modify /access --groups mixtools --roles NoAccess")
    me = user("mixer3", ("/access/groups/mixtools", "MixUsers"), ("/access", "MixWatch"), ("/access/realm/pve", "MixMaker"))
    c = Client(*me)
    same("mixed: not claimed with NoAccess", full(look(*me)), [])
    same("mixed: makes a user", c("POST", "/access/users", userid="mixed4@pve", password="mixed4-password", groups="mixtools")[0], 200)
    made = Client("mixed4@pve", "mixed4-password")
    same("mixed: NoAccess keeps it out", made("PUT", "/access/roles/MixSmall", **change)[0], 403)
    node("pveum acl delete /access --groups mixtools --roles NoAccess")
    same("mixed: claimed without NoAccess", any('create a new user in the group "mixtools"' in how
         and "MixEdit" in how and "MixSmall" in how for how in full(look(*me))), True)
    for name in ("MixEdit", "MixSmall"):
        same("mixed: new user edits the named role " + name,
             made("PUT", "/access/roles/" + name, privs=every)[0], 200)
    grows("mixed: new user", made, "MixSmall", "mixed4@pve")
    same("mixed: new user all named ACL paths", full_admin_now(made), True)

    # A token with an entry of its own, which counts only if the token is a limited one
    again()
    me = user("mixer5", ("/", "MixSmall"), ("/access", "MixEdit,MixWatch"))
    t = token(me[0], "old", 1, ("/access", "PVEAuditor"))
    c = Client(*t)
    same("old entry: not claimed for a limited token", full(look(*t)), [])
    same("old entry: refused", c("PUT", "/access/roles/MixSmall", **change)[0], 403)
    node("pveum user token modify mixer5@pve old --privsep 0")
    alternative = CREATE if NINE else ROOT_TOKEN
    same("old entry: claimed with the separate access role", any(
        "MixEdit" in how and alternative in how for how in full(look(*t))), True)
    grows("old entry", c, "MixSmall", me[0])
    same("old entry: root edit alone leaves the access restriction", full_admin_now(c), False)
    same("old entry: edit the separate access role", c(
        "PUT", "/access/roles/MixEdit", privs=every)[0], 200)
    same("old entry: both roles cover all ACL paths", full_admin_now(c), True)
    node("for name in mixer mixer2 mixer3 mixed4 mixer5; do pveum user delete $name@pve; done; "
         "for g in mixtools mixtop mixwatch; do pveum group delete $g; done", check=False)


def terraform():
    role("TerraformProv", TERRAFORM)
    me = user("terraform", ("/", "TerraformProv"))
    t = token(me[0], "provider", 0)
    r, c = look(*t), Client(*t)
    same("terraform: full control over its own role", (full(r), [w["needs"] for w in r["full_control"]]), ([OWN_ROLE], [["Sys.Modify on /access"]]))
    same("terraform: not before", c("PUT", "/access/acl", path="/", users=me[0], roles="Administrator")[0], 403)
    same("terraform: sees all guests", [g["id"] for g in r["guests"]], [100, 101, 102, 200, 201])
    own = "upload a CD image that opens the disk by itself and start it from that"
    same("terraform: a CD of its own", (own in ways(r, 100), own in ways(r, 101)), (True, True))
    same("terraform: start command on 9 only", has(r, 200, "start command"), NINE)
    agrees("terraform", r, c)
    grows("terraform", c, "TerraformProv", me[0])
    # A limited token with the same role
    role("TerraformProv", TERRAFORM)
    me = user("terraform3", ("/", "TerraformProv"))
    t = token(me[0], "provider", 1, ("/", "TerraformProv"))
    c = Client(*t)
    same("terraform, limited token: claimed", full(look(*t)), [OWN_ROLE])
    grows("terraform, limited token", c, "TerraformProv", me[0], t[0])
    node("pveum user delete terraform@pve; pveum user delete terraform3@pve", check=False)
    role("TerraformAll", TERRAFORM + " Permissions.Modify User.Modify Realm.AllocateUser")
    me = user("terraform2", ("/", "TerraformAll"))
    t = token(me[0], "provider", 1, ("/", "TerraformAll"))
    r, c = look(*t), Client(*t)
    same("terraform 2: full control", len(r["full_control"]), 1)
    same("terraform 2: gives itself all", c("PUT", "/access/acl", path="/", tokens=t[0], roles="Administrator")[0], 200)
    same("terraform 2: is admin", admin_now(c), True)


MACHINE = """
terraform {
  required_providers {
    proxmox = {
      source  = "Telmate/proxmox"
      version = "3.0.2-rc10"
    }
  }
}
variable "text" {}
provider "proxmox" {
  pm_api_url      = "https://127.0.0.1:8006/api2/json"
  pm_tls_insecure = true
  EXTRA
}
resource "proxmox_vm_qemu" "test" {
  name                   = "from-terraform"
  target_node            = "pve"
  vmid                   = 940
  clone_id               = 101
  memory                 = 512
  description            = var.text
  scsihw                 = "virtio-scsi-pci"
  boot                   = "order=scsi0"
  define_connection_info = false
  POOL
  cpu {
    type = "qemu64"
  }
  disks {
    scsi {
      scsi0 {
        disk {
          storage = "disks"
          size    = "SIZE"
        }
      }
    }
  }
  network {
    id     = 0
    model  = "virtio"
    bridge = "vmbr0"
  }
  serial {
    id = 0
  }
}
"""


def terraform_itself(title, name, secret, extra="", refused="", pool=""):
    """Terraform clones a guest and starts it, changes the copy and deletes it."""
    if not shutil.which("terraform"):
        print("  Terraform is not installed here")
        return
    os.makedirs("work/terraform", exist_ok=True)
    size = re.search(r"scsi0:.*size=(\w+)", node("qm config 101"))[1]
    with open("work/terraform/main.tf", "w") as file:
        file.write(MACHINE.replace("SIZE", size).replace("EXTRA", extra).replace("POOL", f'pool = "{pool}"' if pool else ""))

    def run(*words):
        done = subprocess.run(["terraform", "-chdir=work/terraform", *words, "-no-color"], capture_output=True, text=True, timeout=900,
                              env={**os.environ, "PM_API_TOKEN_ID": name, "PM_API_TOKEN_SECRET": secret})
        lines = (done.stdout + done.stderr).strip().split("\n")
        print("   ", f"terraform {words[0]}: exit {done.returncode}", *lines[-(3 if done.returncode == 0 else 30):], sep="\n    ")
        said.append(done.stdout + done.stderr)
        return done.returncode

    said = []
    same(f"{title}: init", run("init"), 0)
    if refused:
        same(f"{title}: refused", (run("apply", "-auto-approve", "-var=text=first") != 0, refused in said[-1]), (True, True))
        return
    # The description, because the test node is too slow to restart a guest in time for another change.
    for text in ("first", "second"):
        same(f"{title}: apply, {text}", run("apply", "-auto-approve", f"-var=text={text}"), 0)
        same(f"{title}: runs with it, {text}", (text in node("qm config 940", check=False), "running" in node("qm status 940", check=False)), (True, True))
    same(f"{title}: destroy", run("destroy", "-auto-approve", "-var=text=second"), 0)
    same(f"{title}: is gone", "940" in node("qm list"), False)
    node("qm stop 940; qm destroy 940", check=False)


def terraform_scoped():
    """The role from the documentation again, but on smaller paths than /."""
    names = TERRAFORM.replace("Pool.Allocate ", "Pool.Allocate Pool.Audit ")
    unchecked = "pm_minimum_permission_check = false"
    node("pveum user delete terraform-prov@pve; pveum role delete TerraformProv", check=False)
    node(f'pveum role add TerraformProv -privs "{names}"; pveum user add terraform-prov@pve')
    # A token of its own rights, whose user has none
    t = token("terraform-prov@pve", "mytoken", 1, ("/vms", "TerraformProv"))
    show = lambda: print(node("pveum user token permissions terraform-prov@pve mytoken | cut -c1-90"))
    c = Client(*t)
    show()
    same("scoped, user without rights: sees no guests", len(c("GET", "/cluster/resources", type="vm")[1]), 0)
    # Without a password nobody can log in as the user.
    for word in ("x", "terraform-prov"):
        try:
            Client("terraform-prov@pve", word)
            same("scoped: login", True, False)
        except AssertionError as error:
            same("scoped: no login", error.args[0][1], 401)
    # The provider asks for the version of the cluster, which needs this on / itself but not below it.
    role("TerraformLook", "Sys.Audit")
    for who in ("--users terraform-prov@pve", "--tokens 'terraform-prov@pve!mytoken'"):
        node(f"pveum acl modify / {who} --roles TerraformLook --propagate 0")
    for path in ("/vms", "/storage/disks", "/sdn"):
        for who in ("--users terraform-prov@pve", "--tokens 'terraform-prov@pve!mytoken'"):
            node(f"pveum acl modify {path} {who} --roles TerraformProv")
    show()
    r = look(*t)
    same("scoped: full control", full(r), [])
    same("scoped: guests", [g["id"] for g in r["guests"]], [100, 101, 102, 200, 201])
    same("scoped: own role", c("PUT", "/access/roles/TerraformProv", privs=names.replace(" ", ","))[0], 403)
    terraform_itself("terraform scoped, with the check", *t, refused="Error")
    terraform_itself("terraform scoped", *t, unchecked)
    # Only the guests of one pool
    node("pveum acl delete /vms --users terraform-prov@pve --roles TerraformProv; "
         "pveum acl delete /vms --tokens 'terraform-prov@pve!mytoken' --roles TerraformProv")
    node("pvesh create /pools --poolid terra; pvesh set /pools --poolid terra --vms 101 --allow-move 1")
    for who in ("--users terraform-prov@pve", "--tokens 'terraform-prov@pve!mytoken'"):
        node(f"pveum acl modify /pool/terra {who} --roles TerraformProv")
    r = look(*t)
    same("scoped to a pool: full control", full(r), [])
    same("scoped to a pool: guests", [g["id"] for g in r["guests"]], [101])
    terraform_itself("terraform scoped to a pool", *t, unchecked, pool="terra")
    # Rights that come through a group
    node("pveum group add terra; pveum acl modify /nodes --groups terra --roles PVEAuditor; pveum acl modify /nodes "
         "--tokens 'terraform-prov@pve!mytoken' --roles PVEAuditor; pveum user modify terraform-prov@pve --groups terra")
    show()
    print(node("ls -l /var/log/pve/access.log /var/log/pveproxy/access.log 2>&1; grep terraform-prov /var/log/pveproxy/access.log | tail -2", check=False))
    node("pvesh set /pools --poolid terra --vms 101 --delete 1; pvesh delete /pools --poolid terra; pveum user delete terraform-prov@pve; "
         "pveum group delete terra; pveum role delete TerraformProv; pveum role delete TerraformLook", check=False)


def terraform_guide():  # the roles in the docs of the providers
    """The role from the documentation of the Terraform provider, set up with the commands there."""
    # The list for version 8 has no Pool.Audit, but the provider refuses to work without it.
    names = TERRAFORM.replace("Pool.Allocate ", "Pool.Allocate Pool.Audit ")
    node("pveum user delete terraform-prov@pve; pveum role delete TerraformProv", check=False)
    node(f'pveum role add TerraformProv -privs "{names}"')
    node("pveum user add terraform-prov@pve --password terraform-prov-password")
    node("pveum aclmod / -user terraform-prov@pve -role TerraformProv")
    t = token("terraform-prov@pve", "mytoken", 0)
    same("guide: full control", full(look(*t)), [OWN_ROLE])
    terraform_itself("terraform before", *t)
    # With this it can no longer change its role. The provider still has to see its user there, so NoAccess is too little.
    node("pveum aclmod /access -user terraform-prov@pve -role PVEAuditor")
    r, c = look(*t), Client(*t)
    # Version 8 still needs VM.Monitor in the role, which is another way.
    left = [] if NINE else ["run commands as root on node pve with the monitor of guest 100"]
    same("guide, closed: full control that is left", full(r), left)
    same("guide, closed: refused", c("PUT", "/access/roles/TerraformProv", privs=names.replace(" ", ","))[0], 403)
    same("guide, closed: still sees all guests", [g["id"] for g in r["guests"]], [100, 101, 102, 200, 201])
    terraform_itself("terraform after", *t)
    print(node("pveum user token permissions terraform-prov@pve mytoken | cut -c1-90"))
    # A token with a role of its own is held back by what its user may do.
    own = token("terraform-prov@pve", "own", 1, ("/", "TerraformProv"))
    same("guide, closed, limited token: full control that is left", full(look(*own)), left)
    same("guide, closed, limited token: refused", Client(*own)("PUT", "/access/roles/TerraformProv", privs="Sys.Audit", append=1)[0], 403)
    # The other way: a role without Sys.Modify and nothing special on /access
    node("pveum acl delete /access -user terraform-prov@pve -role PVEAuditor")
    node(f'pveum role modify TerraformProv -privs "{names.replace("Sys.Modify ", "")}"')
    r = look(*t)
    same("guide, without Sys.Modify: full control", full(r), [])
    same("guide, without Sys.Modify: refused", c("PUT", "/access/roles/TerraformProv", privs="Sys.Modify", append=1)[0], 403)
    terraform_itself("terraform without Sys.Modify", *t, refused="Sys.Modify")
    terraform_itself("terraform without Sys.Modify and its check", *t, "pm_minimum_permission_check = false")
    node("pveum user delete terraform-prov@pve; pveum role delete TerraformProv", check=False)


# The example in the documentation of the other provider, bpg/proxmox, which is for version 9.
BPG = (
    "Realm.AllocateUser, VM.PowerMgmt, VM.GuestAgent.Unrestricted, Sys.Console, Sys.Audit, Sys.AccessNetwork, "
    "VM.Config.Cloudinit, VM.Replicate, Pool.Allocate, SDN.Audit, Realm.Allocate, SDN.Use, Mapping.Modify, "
    "VM.Config.Memory, VM.GuestAgent.FileSystemMgmt, VM.Allocate, SDN.Allocate, VM.Console, VM.Clone, "
    "VM.Backup, Datastore.AllocateTemplate, VM.Snapshot, VM.Config.Network, Sys.Incoming, Sys.Modify, "
    "VM.Snapshot.Rollback, VM.Config.Disk, Datastore.Allocate, VM.Config.CPU, VM.Config.CDROM, "
    "Group.Allocate, Datastore.Audit, VM.Migrate, VM.GuestAgent.FileWrite, Mapping.Use, "
    "Datastore.AllocateSpace, Sys.Syslog, VM.Config.Options, Pool.Audit, User.Modify, VM.Config.HWType, "
    "VM.Audit, Sys.PowerMgmt, VM.GuestAgent.Audit, Mapping.Audit, VM.GuestAgent.FileRead, Permissions.Modify"
)


def bpg_guide():
    if not NINE:
        return
    node("pveum user delete terraform@pve; pveum role delete Terraform", check=False)
    node(f'pveum user add terraform@pve; pveum role add Terraform -privs "{BPG}"; pveum aclmod / -user terraform@pve -role Terraform')
    t = token("terraform@pve", "provider", 0)
    r, c = look(*t), Client(*t)
    same("bpg: full control", len(r["full_control"]), 1)
    same("bpg: gives itself all", c("PUT", "/access/acl", path="/", users="terraform@pve", roles="Administrator")[0], 200)
    same("bpg: is admin", admin_now(c), True)
    # What closes it: less on /access alone is not enough, as long as the role can give rights.
    node("pveum aclmod / -user terraform@pve -role Terraform; pveum acl delete / --users terraform@pve --roles Administrator")
    node("pveum aclmod /access -user terraform@pve -role PVEAuditor")
    same("bpg, read only on /access: full control", len(look(*t)["full_control"]) > 0, True)
    same("bpg, read only on /access: gives itself all", c("PUT", "/access/acl", path="/", users="terraform@pve", roles="Administrator")[0], 200)
    node("pveum acl delete / --users terraform@pve --roles Administrator")
    node(f'pveum role modify Terraform -privs "{BPG.replace(", Permissions.Modify", "")}"')
    same("bpg, without Permissions.Modify too: full control", full(look(*t)),
         ["share a folder of node pve, such as /etc, with guest 100, restart it and change it as root in there"])
    same("bpg, without Permissions.Modify too: refused", c("PUT", "/access/acl", path="/", users="terraform@pve", roles="Administrator")[0], 403)
    same("bpg, without Permissions.Modify too: its role", c("PUT", "/access/roles/Terraform", privs="Permissions.Modify", append=1)[0], 403)
    node(f'pveum role modify Terraform -privs "{BPG.replace(", Permissions.Modify", "").replace("Mapping.Modify, ", "")}"')
    same("bpg, without Mapping.Modify too: full control", full(look(*t)), [])
    node("pveum acl delete /access -user terraform@pve -role PVEAuditor")
    node(f'pveum role modify Terraform -privs "{BPG.replace(", Permissions.Modify", "").replace("Mapping.Modify, ", "").replace("Sys.Modify, ", "")}"')
    print(node("pveum user token permissions terraform@pve provider | cut -c1-90"))
    same("bpg, without all three, nothing special on /access: full control", len(full(look(*t))) > 0, True)
    node("pveum user delete terraform@pve; pveum role delete Terraform", check=False)


def tenant():
    """As in the forum: a pool for each customer, with PVEAdmin for a group. The storages are in the pool, and others use them too."""
    node("pveum group add pj01 2>/dev/null; pvesh create /pools --poolid pj01 && pvesh set /pools --poolid pj01 --storage nightly,disks; "
         "pveum acl modify /pool/pj01 --groups pj01 --roles PVEAdmin; pveum acl modify /sdn/zones/localnetwork/vmbr0 --groups pj01 --roles PVEAdmin")
    me = user("customer", groups="pj01")
    r, c = look(*me), Client(*me)
    same("tenant: no full control", (full(r), *unknown(r)), ([], [], []))
    same("tenant: sees no guest", c("GET", "/cluster/resources", type="vm")[1], [])
    same("tenant: may not touch 200", c("GET", "/nodes/pve/lxc/200/config")[0], 403)
    same("tenant: claims a copy of it", ways(r, 200), ["restore its backup as a new guest in the pool pj01 and open that"])
    given = {"ostemplate": newest_backup(c, 200), "restore": 1, "storage": "disks", "pool": "pj01", "unique": 1}
    same("tenant: restores it", c.task("POST", "/nodes/pve/lxc", vmid=920, **given), "OK")
    same("tenant: switches the console", c("PUT", "/nodes/pve/lxc/920/config", cmode="shell")[0], 200)
    same("tenant: is root in the copy", open_copy("tenant", c, 920), True)
    node("pct stop 920; pct destroy 920; pvesh set /pools --poolid pj01 --storage nightly,disks --delete 1; pvesh delete /pools --poolid pj01", check=False)


def customer_without_new_guests():
    """Another pool from the forum, with roles that do not allow a new guest."""
    node("pvesh create /pools --poolid user2 && pvesh set /pools --poolid user2 --vms 101 --storage nightly,disks,local")
    roles = "PVEVMUser,PVEPoolUser,PVEDatastoreUser,PVETemplateUser"
    me = user("user2", ("/pool/user2", roles), ("/sdn/zones", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("customer: sees one guest", [g["id"] for g in r["guests"]], [101])
    same("customer: claimed", ways(r, 101), ["start it from another CD and open its disk", MENU, ADD_DRIVE])
    same("customer: no clone", c("POST", "/nodes/pve/qemu/101/clone", newid=921, pool="user2", full=1, storage="disks")[0], 403)
    given = {"archive": newest_backup(c, 101), "storage": "disks", "pool": "user2"}
    same("customer: no restore", c("POST", "/nodes/pve/qemu", vmid=921, **given)[0], 403)
    node("pvesh set /pools --poolid user2 --vms 101 --storage nightly,disks,local --delete 1; pvesh delete /pools --poolid user2", check=False)


def hotplug_switched_off():
    """A guest that runs only sees a new disk at once with hotplug of disks."""
    node("qm create 353 --memory 64 --scsi0 disks:1; qm set 100 --hotplug 0")
    settle()
    disk = node("qm config 353 | awk '/^scsi0:/{print $2}'").strip().split(",")[0]
    base, how = "/nodes/pve/qemu/100/config", "attach its disk to guest 100{} and open it there"
    role("Own", "VM.Audit VM.Config.Disk")
    role("Plug", f"VM.Audit VM.Config.Disk {AGENT}")
    me = user("plugger", ("/vms/353", "Own"), ("/vms/100", "Plug"), ("/storage", "PVEAuditor"))
    c = Client(*me)

    def sees(tries=1):
        for _ in range(tries):  # the kernel of a slow guest takes a while
            time.sleep(5)
            names = json.loads(node("qm guest exec 100 -- ls /sys/block"))["out-data"].split()
            new = sum(name.startswith("sd") for name in names) - before
            if new:
                break
        return new

    before = 0
    before = sees()
    same("hotplug: sees the disk that it has", before, 1)
    r = look(*me)
    same("hotplug: off: claimed", ways(r, 353), [how.format("")])
    same("hotplug: off: with the next start", "once somebody restarts guest 100" in conditions(r, 353), True)
    same("hotplug: off: takes the disk", c("PUT", base, scsi5=disk)[0], 200)
    same("hotplug: off: does not see it", bool(sees(6)), False)
    same("hotplug: may not switch it on", c("PUT", base, hotplug="disk")[0], 403)
    node("qm set 100 --revert scsi5", check=False)
    role("Plug", f"VM.Audit VM.Config.Disk VM.Config.HWType {AGENT}")
    r = look(*me)
    same("hotplug: on again: claimed", ways(r, 353), [how.format(" with hotplug=disk")])
    same("hotplug: on again: switches it on", c("PUT", base, hotplug="disk")[0], 200)
    same("hotplug: on again: takes the disk", c("PUT", base, scsi5=disk)[0], 200)
    same("hotplug: on again: sees it", bool(sees(12)), True)
    print(node("qm config 100; qm guest exec 100 -- ls /sys/block", check=False)[-900:])
    node("pveum user delete plugger@pve; qm set 100 --delete scsi5; sed -i '/^unused/d' /etc/pve/qemu-server/100.conf; qm set 100 --delete hotplug; qm destroy 353", check=False)


def backup_server():
    """What the backup server lets the node do counts as well, and the list does not show it."""
    role("Vaulter", "VM.Audit VM.Backup VM.Allocate VM.PowerMgmt VM.Console")
    me = user("vaulter", ("/vms", "Vaulter"), ("/storage/vault", "PVEDatastoreUser"), ("/storage/disks", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork", "PVESDNUser"))
    server = "proxmox-backup-manager acl update /datastore/main {} --auth-id pve@pbs"
    c, before = Client(*me), "DatastoreAdmin"
    for now, reads, makes in (("DatastoreAudit", False, False), ("DatastoreReader", True, False), ("DatastoreBackup", True, True)):
        node(server.format(now) + "; " + server.format(before + " --delete"))
        before = now
        time.sleep(10)
        files = c("GET", "/nodes/pve/storage/vault/content", content="backup", vmid=200)[1]
        same(f"backup server, {now}: lists it", len(files), 1)
        same(f"backup server, {now}: reads it", c("GET", "/nodes/pve/vzdump/extractconfig", volume=files[0]["volid"])[0] == 200, reads)
        done = c.task("POST", "/nodes/pve/vzdump", vmid=200, storage="vault", mode="stop")
        same(f"backup server, {now}: makes one", done == "OK", makes)
        r = look(*me)
        found = [(step["how"], step.get("only", "")) for step in next(g for g in r["guests"] if g["id"] == 200)["ways"]]
        print("   ", found)
        texts = [only for how, only in found if how.startswith("restore its backup")]
        same(f"backup server, {now}: only a condition if it did not read it", ["lets the node read it" in only for only in texts], [not reads] * len(texts))
        same(f"backup server, {now}: always a condition for a new one",
             all("lets the node make backups" in only for how, only in found if how.startswith("back it up")), True)
        same(f"backup server, {now}: a way with a backup", bool(texts) or any(how.startswith("back it up") for how, _ in found), NINE)
    node(server.format("DatastoreAdmin") + "; " + server.format(before + " --delete")
         + "; sleep 5; pvesm list vault --vmid 200 | awk 'NR>1{print $1}' | sort | tail -n +2 | while read f; do pvesm free $f; done")
    same("backup server: one backup again", node("pvesm list vault --vmid 200 | tail -n +2 | wc -l").strip(), "1")
    node("pct start 200", check=False)


def commvault():
    """What the manual of a backup product asks for to restore guests."""
    role("Restore", "Datastore.Audit Datastore.Allocate Datastore.AllocateSpace SDN.Use Sys.Audit VM.Allocate VM.Audit VM.Config.CDROM "
         "VM.Config.Cloudinit VM.Config.CPU VM.Config.Disk VM.Config.HWType VM.Config.Memory VM.Config.Network VM.Config.Options VM.PowerMgmt " + MONITOR)
    me = user("restore", ("/", "Restore"))
    t = token(me[0], "agent", 0)
    r, c = look(*t), Client(*t)
    same("commvault: no full control", (full(r), *unknown(r)), ([], [], []))
    same("commvault: cloud-init of 100", has(r, 100, "cloud-init"), True)
    same("commvault: 101", (len(ways(r, 101)), ADD_DRIVE in ways(r, 101)), (2 if NINE else 3, True))
    same("commvault: no console", c("POST", "/nodes/pve/lxc/200/termproxy")[0], 403)
    command = ["give it another start command, which runs as root, and restart it"] if NINE else []
    # Only 200 has a backup. It needs no VM.Backup, because of Datastore.Allocate.
    copy = ["restore its backup as a new guest and open that"] if NINE else []
    disk = [] if NINE else ["stop it, attach its disk to guest 100 and open it there"]
    same("commvault: containers", (ways(r, 200), ways(r, 201)), (command + copy + disk, command + disk))
    if NINE:
        old = {"ostemplate": newest_backup(c, 200), "restore": 1, "storage": "disks", "unique": 1}
        same("commvault: restores a copy", c.task("POST", "/nodes/pve/lxc", vmid=946, **old), "OK")
        start = "/bin/sh -c 'id > /root/started; exec sleep 600'"
        same("commvault: gives it a start command", c("PUT", "/nodes/pve/lxc/946/config", entrypoint=start)[0], 200)
        same("commvault: starts the copy", c.task("POST", "/nodes/pve/lxc/946/status/start"), "OK")
        time.sleep(5)
        same("commvault: was root in the copy", "uid=0" in node("pct exec 946 -- cat /root/started", check=False), True)
        node("pct stop 946; pct destroy 946", check=False)
    agrees("commvault", r, c)


def monitoring():
    """On version 8, a guide for service discovery asks for VM.Audit and VM.Monitor."""
    role("Discovery", "VM.Audit " + (MONITOR or "VM.GuestAgent.Audit"))
    me = user("discovery", ("/vms", "Discovery"))
    r, c = look(*me), Client(*me)
    same("monitoring: root in guests on 8 only", has(r, 100, "run commands"), not NINE)
    agrees("monitoring", r, c)


def pool_and_group():
    node("pveum group add team 2>/dev/null; pvesh create /pools --poolid team 2>/dev/null; "
         "pvesh set /pools --poolid team --vms 102; pveum acl modify /pool/team --groups team --roles PVEVMUser")
    me = user("teamuser", groups="team")
    r, c = look(*me), Client(*me)
    same("pool: sees one guest", [g["id"] for g in r["guests"]], [102])
    same("pool: cloud-init claimed", has(r, 102, "cloud-init"), True)
    agrees("pool", r, c)
    node("pveum acl modify /vms/102 --users teamuser@pve --roles NoAccess")
    r, c = look(*me), Client(*me)
    same("pool: closed by NoAccess", r["guests"], [])
    same("pool: really closed", c("GET", "/nodes/pve/qemu/102/config")[0], 403)
    node("pveum acl modify /vms --propagate 0 --users teamuser@pve --roles PVEVMAdmin")
    same("pool: not inherited", look(*me)["guests"], [])


def no_pools():
    """Delete the pools of the cases before."""
    root_ = Client(*ROOT)
    for pool in root_("GET", "/pools")[1]:
        for member in root_("GET", "/pools", poolid=pool["poolid"], type="qemu")[1][0]["members"] + \
                root_("GET", "/pools", poolid=pool["poolid"], type="lxc")[1][0]["members"]:
            root_("PUT", "/pools", poolid=pool["poolid"], vms=member["vmid"], delete=1)
        root_("DELETE", "/pools", poolid=pool["poolid"])
    print("  pools left:", root_("GET", "/pools")[1])


def mover():
    """VM.Allocate on all guests, which forums suggest so that a customer can make guests in the own pool."""
    no_pools()
    role("Allocator", "VM.Audit VM.Allocate")
    node("pvesh create /pools --poolid ours; pvesh create /pools --poolid theirs; pvesh set /pools --poolid theirs --vms 102")
    me = user("mover", ("/vms", "Allocator"), ("/pool/ours", "PVEAdmin"))
    r, c = look(*me), Client(*me)
    want = "move it into the pool ours and switch its console to a root shell and restart it"
    same("mover: claimed", ways(r, 200), [want])
    only = [w.get("only") for g in r["guests"] if g["id"] in (102, 200) for w in g["ways"]]
    same("mover: with a condition", [str(o).startswith("if it is in no other pool") for o in only], [True, True])
    base = "/nodes/pve/lxc/200"
    same("mover: not before", c("PUT", base + "/config", cmode="shell")[0], 403)
    same("mover: not out of another pool", c("PUT", "/pools", poolid="ours", vms=102, allow_move=1)[0] == 200, False)
    same("mover: moves it", c("PUT", "/pools", poolid="ours", vms=200)[0], 200)
    same("mover: switches the console", c("PUT", base + "/config", cmode="shell")[0], 200)
    same("mover: stops it", c.task("POST", base + "/status/stop"), "OK")
    same("mover: is root", open_copy("mover", c, 200), True)
    node("pvesh set /pools --poolid ours --vms 200 --delete 1; pvesh set /pools --poolid theirs --vms 102 --delete 1; "
         "pvesh delete /pools --poolid ours; pvesh delete /pools --poolid theirs; pct set 200 --delete cmode; pct stop 200; pct start 200")


def pool_by_name():
    """Rights on all pools, but not the one to list them."""
    no_pools()
    role("Copier", "VM.Audit VM.Backup")
    node("pvesh create /pools --poolid quiet")
    me = user("guesser", ("/pool", "PVEVMAdmin"), ("/vms/200", "Copier"), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("pool by name: sees none", c("GET", "/pools")[1], [])
    same("pool by name: claimed", best(r, 200),
         ("back it up, restore it as a new guest in a pool and open that", "if it knows the name of a pool and " + UNSEEN))
    same("pool by name: backup", c.task("POST", "/nodes/pve/vzdump", vmid=200, storage="nightly", mode="stop"), "OK")
    given = {"ostemplate": newest_backup(c, 200), "restore": 1, "storage": "disks", "unique": 1}
    same("pool by name: not without the pool", c("POST", "/nodes/pve/lxc", vmid=903, **given)[0], 403)
    same("pool by name: restores", c.task("POST", "/nodes/pve/lxc", vmid=903, pool="quiet", **given), "OK")
    same("pool by name: switches the console", c("PUT", "/nodes/pve/lxc/903/config", cmode="shell")[0], 200)
    same("pool by name: is root in the copy", open_copy("pool by name", c, 903), True)
    node("pct stop 903; pct destroy 903; pvesh delete /pools --poolid quiet")


def groups_without_access():
    """A member of a group with NoAccess has to leave it, and a limited token gains from its user."""
    if not NINE:
        return
    node("pveum group add locked; pveum acl modify / --groups locked --roles NoAccess")
    me = user("lockedmgr", ("/access", "PVEUserAdmin"), ("/access", "PVEAuditor"), groups="locked")
    r, c = look(*me), Client(*me)
    want = CREATE
    same("locked: claimed", (want in full(r), JOIN.format(me[0]) in full(r)), (True, False))
    prove_new_administrator(c, "locked")
    same("locked: joining is not enough", (c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], admin_now(c)), (200, False))
    same("locked: moves", (c("PUT", f"/access/users/{me[0]}", groups="admins")[0], admin_now(c)), (200, True))
    same("locked: moving alone retains the access override", full_admin_now(c), False)
    node(f"pveum user delete {me[0]}; pveum group delete locked")
    me = user("weakmgr", ("/access", "PVEUserAdmin"), ("/access", "PVEAuditor"))
    t = token(me[0], "strong", 1, ("/", "Administrator"))
    r, c = look(*t), Client(*t)
    same("strong token: is no admin yet", admin_now(c), False)
    same("strong token: claimed", CREATE in full(r), True)
    prove_new_administrator(c, "strong token")
    same("strong token: joins", (c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], admin_now(c)), (200, True))
    node(f"pveum user delete {me[0]}")


def what_a_restore_deletes():
    """A volume without a tick at "Backup" is gone after a restore over the container."""
    if not NINE:
        return
    role("Renewer2", "VM.Audit VM.Backup VM.PowerMgmt VM.Console VM.Config.Network")
    node("file=$(pvesm list nightly --vmid 200 | awk 'END{print $1}'); pct restore 904 $file --storage disks --unique 1; pct set 904 --mp0 disks:1,mp=/data; "
         "pct start 904; pct exec 904 -- sh -c 'echo precious > /data/file; sync'")
    settle()
    me = user("loser", ("/vms/904", "Renewer2"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    want = "back it up and restore it over itself with a new root password, which deletes mp0 and its network"
    same("restore deletes: said", ways(r, 904), [want])
    same("restore deletes: backup", c.task("POST", "/nodes/pve/vzdump", vmid=904, storage="nightly", mode="stop"), "OK")
    same("restore deletes: stops it", c.task("POST", "/nodes/pve/lxc/904/status/stop"), "OK")
    given = {"ostemplate": newest_backup(c, 904), "restore": 1, "force": 1, "storage": "disks", "password": "new-password-904"}
    same("restore deletes: not with the network", c.task("POST", "/nodes/pve/lxc", vmid=904, **given) == "OK", False)
    same("restore deletes: restores", c.task("POST", "/nodes/pve/lxc", vmid=904, net0="name=eth0", **given), "OK")
    # A container does not start with a network card that has no bridge.
    same("restore deletes: takes the card out", c("PUT", "/nodes/pve/lxc/904/config", delete="net0")[0], 200)
    same("restore deletes: is root", open_copy("restore deletes", c, 904, "new-password-904"), True)
    same("restore deletes: the data is gone", "precious" in node("pct exec 904 -- cat /data/file", check=False), False)

    # In a container that runs, the change would wait for the next start.
    node("pct stop 904; pct set 904 --ostype unmanaged; pct set 904 --delete net0 2>/dev/null; pct start 904")
    settle()
    # It says so for the older backup, in which the server still knows the system.
    same("unmanaged: only the older backup", [way[:34] for way in ways(look(*me), 904)], ["restore its backup over itself, wh"])
    node("for f in $(pvesm list nightly --vmid 904 | awk 'NR>1{print $1}'); do pvesm free $f; done")
    same("unmanaged: not claimed", ways(look(*me), 904), [])
    same("unmanaged: backup", c.task("POST", "/nodes/pve/vzdump", vmid=904, storage="nightly", mode="stop"), "OK")
    c.task("POST", "/nodes/pve/lxc/904/status/stop")
    given.update(ostemplate=newest_backup(c, 904), password="another-password")
    same("unmanaged: restores", c.task("POST", "/nodes/pve/lxc", vmid=904, **given), "OK")
    same("unmanaged: ignores the password", open_copy("unmanaged", c, 904, "another-password"), False)
    node("pct stop 904; pct destroy 904; for f in $(pvesm list nightly --vmid 904 | awk 'NR>1{print $1}'); do pvesm free $f; done")


def start_with_a_restore():
    """Version 8 starts what it restores for an account that may not start guests."""
    role("NoStart", "VM.Audit VM.Allocate VM.Console VM.Config.Options VM.Config.Cloudinit")
    role("Copier", "VM.Audit VM.Backup")
    me = user("nostart", ("/vms", "NoStart"), ("/vms/200", "Copier"), ("/vms/100", "Copier"), ("/storage", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    for number in (100, 200):
        same(f"start with a restore: {number} claimed on 8 only", ways(r, number), [] if NINE else [COPY])
        same(f"start with a restore: backup of {number}", c.task("POST", "/nodes/pve/vzdump", vmid=number, storage="nightly", mode="stop"), "OK")
    more = {"storage": "disks", "unique": 1, "start": 1}
    done = c.task("POST", "/nodes/pve/lxc", vmid=905, ostemplate=newest_backup(c, 200), restore=1, cmode="shell", **more)
    same("start with a restore: container on 8 only", done == "OK", not NINE)
    if not NINE:
        time.sleep(20)
        same("start with a restore: may not start", c("POST", "/nodes/pve/lxc/905/status/stop")[0], 403)
        same("start with a restore: is root in the copy", "uid=0(root)" in c.shell("/nodes/pve/lxc/905", [("id\n", 5)]), True)
    done = c.task("POST", "/nodes/pve/qemu", vmid=906, archive=newest_backup(c, 100), cipassword="restored-password", **more)
    same("start with a restore: machine on 8 only", done == "OK", not NINE)
    if not NINE:
        same("start with a restore: machine runs", "running" in node("qm status 906"), True)
    node("pct stop 905; pct destroy 905; qm stop 906; qm destroy 906", check=False)


def clone_needs_more():
    """The storage for its memory, the CD drive of the node, and on version 8 a card without a network."""
    role("CtClone", "VM.Audit VM.Clone VM.PowerMgmt")
    role("PoolMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options")
    role("RealDrive", "Sys.Console")
    role("NetUse", "SDN.Use")
    node("pvesh create /pools --poolid farm 2>/dev/null; qm stop 101", check=False)
    settle()
    me = user("clerk4", ("/vms/101", "CtClone"), ("/pool/farm", "PoolMaker"), ("/storage/disks", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork", "PVESDNUser"))
    c, want = Client(*me), ["clone it as a new guest in the pool farm and open that"]
    given = {"newid": 907, "pool": "farm", "full": 1, "storage": "disks"}
    for what, setting, remove, path, right in (
        ("memory", "--vmstatestorage local", "vmstatestorage", "/storage/local", "PVEDatastoreUser"),
        ("drive", "--ide3 cdrom", "ide3", "/", "RealDrive"),
        ("card", "--net1 virtio", "net1", "/sdn/zones", "NetUse"),
    ):
        node(f"qm set 101 {setting}")
        free = what == "card" and NINE
        # 101 is off, so on version 8 its backup can go into the pool of the account.
        into = [] if NINE or what == "card" else ["restore its backup over itself in the pool farm, which deletes everything newer than the backup, and open that"]
        same(f"clone, {what}: claimed", ways(look(*me), 101), want if free else into)
        if into:
            same(f"clone, {what}: no console before", c("POST", "/nodes/pve/qemu/101/termproxy")[0], 403)
            node("vzdump 101 --storage nightly --compress zstd --mode stop")
            old = {"archive": newest_backup(Client(*ROOT), 101), "force": 1, "storage": "disks", "pool": "farm"}
            same(f"clone, {what}: restores it into the pool", c.task("POST", "/nodes/pve/qemu", vmid=101, **old), "OK")
            same(f"clone, {what}: starts it", c.task("POST", "/nodes/pve/qemu/101/status/start"), "OK")
            same(f"clone, {what}: has a console now", c("POST", "/nodes/pve/qemu/101/termproxy")[0], 200)
            node("sleep 5; qm stop 101; pvesh set /pools --poolid farm --vms 101 --delete 1", check=False)
            settle()
        if not free:
            same(f"clone, {what}: refused", c.task("POST", "/nodes/pve/qemu/101/clone", **given) == "OK", False)
            node(f"pveum acl modify {path} --propagate 0 --users clerk4@pve --roles {right}")
            works = what != "card"  # on version 8, only root may use it
            same(f"clone, {what}: claimed with the right", ways(look(*me), 101), want if works else [])
            if not works:
                same(f"clone, {what}: still refused", c.task("POST", "/nodes/pve/qemu/101/clone", **given) == "OK", False)
                node(f"qm set 101 --delete {remove}", check=False)
                continue
        same(f"clone, {what}: clones it", c.task("POST", "/nodes/pve/qemu/101/clone", **given), "OK")
        node(f"qm destroy 907; qm set 101 --delete {remove}", check=False)


def start_command():
    """Without the console, another start command makes the account root in a container."""
    role("NoConsole", "VM.Audit VM.Config.Options VM.PowerMgmt")
    me = user("noconsole", ("/vms/200", "NoConsole"))
    r, c = look(*me), Client(*me)
    want = "give it another start command, which runs as root, and restart it"
    same("start command: claimed on 9 only", ways(r, 200), [want] if NINE else [])
    base = "/nodes/pve/lxc/200"
    same("start command: no console", c("POST", base + "/termproxy")[0], 403)
    status = c("PUT", base + "/config", entrypoint="/bin/sh -c 'id > /made-by-lab; exec /sbin/init'")[0]
    same("start command: sets it on 9 only", status == 200, NINE)
    if NINE:
        same("start command: stops", c.task("POST", base + "/status/stop"), "OK")
        same("start command: starts", c.task("POST", base + "/status/start"), "OK")
        time.sleep(15)
        same("start command: ran as root", "uid=0(root)" in node("pct exec 200 -- cat /made-by-lab", check=False), True)
        same("start command: the guest works", "running" in node("pct status 200"), True)
        node("pct exec 200 -- rm -f /made-by-lab; pct set 200 --delete entrypoint; pct stop 200; pct start 200", check=False)


OWN_CD = r"""
set -eu
export DEBIAN_FRONTEND=noninteractive
command -v xorriso >/dev/null || { apt-get update -q; apt-get install -qy xorriso; } >/dev/null 2>&1
rm -rf /root/own; mkdir -p /root/own/etc/runlevels/default /root/own/etc/local.d; cd /root/own
ln -s /etc/init.d/local etc/runlevels/default/local; touch etc/.default_boot_services
cat > etc/local.d/lab.start <<'END'
#!/bin/sh
mkdir -p /disk; modprobe ext4
for d in /dev/sda /dev/sda[0-9]*; do
  mount -t ext4 $d /disk 2>/dev/null || continue
  [ -f /disk/etc/shadow ] && id > /disk/etc/made-by-lab
  umount /disk
done
sync; poweroff
END
chmod +x etc/local.d/lab.start
tar czf /root/lab.apkovl.tar.gz etc; rm -f /var/lib/vz/template/iso/own.iso
xorriso -indev /var/lib/vz/template/iso/alpine-virt.iso -outdev /var/lib/vz/template/iso/own.iso -map /root/lab.apkovl.tar.gz /lab.apkovl.tar.gz -boot_image any replay 2>&1 | tail -3
"""


READ_DISK = ("modprobe nbd max_part=8; file=$(pvesm path $(qm config 101 | sed -n 's/^scsi0: \\([^,]*\\).*/\\1/p')); "
             "qemu-nbd --read-only -f $(qemu-img info $file | sed -n 's/^file format: //p') --connect=/dev/nbd1 $file; sleep 3; "
             "for d in /dev/nbd1 /dev/nbd1p*; do mount -o ro,noload $d /mnt 2>/dev/null || continue; cat /mnt/etc/made-by-lab; umount /mnt; done; "
             "qemu-nbd --disconnect /dev/nbd1")


def own_cd():
    """A CD of the account opens the disk without anybody at the console."""
    subprocess.run(["bash", "lab/vm.sh", "run", "bash -s"], input=OWN_CD, text=True, check=True, timeout=600)
    role("NoConsoleVm", "VM.Audit VM.PowerMgmt VM.Config.CDROM VM.Config.Disk")
    role("NoConsoleVm2", "VM.Audit VM.PowerMgmt VM.Config.CDROM")
    role("CdMaker", "Datastore.AllocateTemplate Datastore.Audit")
    me = user("nocd", ("/vms/101", "NoConsoleVm2"), ("/storage/local", "CdMaker"))
    r, c = look(*me), Client(*me)
    base = "/nodes/pve/qemu/101"
    order = "order=ide2;scsi0"
    seed = "upload a CD image with cloud-init settings, attach it"
    seed_only = "if cloud-init in it accepts settings from that CD"
    same("own CD: only data CD without the boot order", ways(r, 101),
         [seed + " and restart it"])
    same("own CD: puts it in", c("PUT", base + "/config", ide2="local:iso/own.iso,media=cdrom")[0], 200)
    same("own CD: may not change the order", c("PUT", base + "/config", boot=order)[0], 403)
    node(f"qm set 101 --boot '{order}'")
    want = ["upload a CD image that opens the disk by itself and start it from that"]
    same("own CD: claimed if the CD is first", ways(look(*me), 101),
         [*want, seed + " and restart it"])
    node("qm set 101 --boot order=scsi0 --delete ide2; qm stop 101")
    settle()
    role("NoConsoleVm3", "VM.Audit VM.Config.CDROM VM.Config.Disk")
    me = user("nocd3", ("/vms/101", "NoConsoleVm3"), ("/storage/local", "CdMaker"))
    r, c = look(*me), Client(*me)
    same("own CD: once somebody starts it", (ways(r, 101), conditions(r, 101)),
         ([*want, seed], "if its disk is not encrypted and once somebody starts it / " +
          seed_only + " and once somebody starts it"))
    same("own CD: puts it in without starting", c("PUT", base + "/config", ide2="local:iso/own.iso,media=cdrom")[0], 200)
    same("own CD: changes the order without starting", c("PUT", base + "/config", boot=order)[0], 200)
    same("own CD: may not start it", c("POST", base + "/status/start")[0], 403)
    node("qm set 101 --boot order=scsi0 --delete ide2")
    me = user("nocd2", ("/vms/101", "NoConsoleVm"), ("/storage/local", "CdMaker"))
    r, c = look(*me), Client(*me)
    same("own CD: claimed", ways(r, 101), [*want, seed + " and restart it"])
    same("own CD: no console", c("POST", base + "/termproxy")[0], 403)
    same("own CD: uploads one", upload(c, "local", "tiny.iso", b"x" * 4096), 200)
    same("own CD: puts it in again", c("PUT", base + "/config", ide2="local:iso/own.iso,media=cdrom")[0], 200)
    same("own CD: changes the order", c("PUT", base + "/config", boot=order)[0], 200)
    same("own CD: starts it", c.task("POST", base + "/status/start"), "OK")
    end = time.time() + 900
    while "stopped" not in node("qm status 101") and time.time() < end:
        time.sleep(10)
    same("own CD: did its work and stopped", "stopped" in node("qm status 101"), True)
    shown = node(READ_DISK, check=False)
    same("own CD: was root on the disk", "uid=0(root)" in shown, True)
    node("qm stop 101; qm set 101 --boot order=scsi0 --delete ide2; rm -f /var/lib/vz/template/iso/tiny.iso", check=False)

    # The same without VM.PowerMgmt, while the machine runs. A backup restarts it from the CD.
    node("qm set 101 --agent 1; qm start 101")
    same("own CD: runs again", agent_up(101), True)
    node("qm guest exec 101 -- rm -f /etc/made-by-lab; qm guest exec 101 -- sync")
    role("CdByBackup", "VM.Audit VM.Backup VM.Config.CDROM VM.Config.Disk")
    me = user("cdbackup", ("/vms/101", "CdByBackup"), ("/storage/local", "CdMaker"), ("/storage/nightly", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    same("own CD: claimed with a backup", (ways(r, 101), conditions(r, 101)),
         ([want[0] + " with a backup, which restarts it",
           seed + " and restart it with a backup"], "if its disk is not encrypted / " + seed_only))
    same("own CD: may not stop it", c("POST", base + "/status/stop")[0], 403)
    same("own CD: puts it in while it runs", c("PUT", base + "/config", ide2="local:iso/own.iso,media=cdrom")[0], 200)
    same("own CD: changes the order while it runs", c("PUT", base + "/config", boot=order)[0], 200)
    # The CD switches the machine off when it is done, maybe before the backup is.
    print("  the backup:", c.task("POST", "/nodes/pve/vzdump", vmid=101, storage="nightly", mode="stop"))
    end = time.time() + 900
    while "stopped" not in node("qm status 101") and time.time() < end:
        time.sleep(10)
    shown = node(READ_DISK, check=False)
    same("own CD: was root on the disk after a backup", "uid=0(root)" in shown, True)
    node("qm unlock 101; qm stop 101; qm set 101 --boot order=scsi0 --delete ide2,agent", check=False)


def upload(c, storage, name, data, content="iso"):
    line = "----lab" + str(int(time.time()))
    part = f'--{line}\r\nContent-Disposition: form-data; name="content"\r\n\r\n{content}\r\n'
    part += f'--{line}\r\nContent-Disposition: form-data; name="filename"; filename="{name}"\r\n'
    part += "Content-Type: application/octet-stream\r\n\r\n"
    body = part.encode() + data + f"\r\n--{line}--\r\n".encode()
    head = {**c.head, "Content-Type": f"multipart/form-data; boundary={line}"}
    ask = urllib.request.Request(f"https://{HOST}:{PORT}/api2/json/nodes/pve/storage/{storage}/upload", body, head)
    try:
        with urllib.request.urlopen(ask, context=TLS, timeout=120) as answer:
            return answer.status
    except urllib.error.HTTPError as error:
        return error.code


def balancer():
    """What a load balancer for Proxmox asks for. It can send guests to another cluster, here to the same node."""
    node("qm start 101", check=False)
    settle()
    role("Balancer", "Datastore.Audit Sys.Audit VM.Audit VM.Migrate")
    me = user("balancer", ("/", "Balancer"))
    r, c = look(*me), Client(*me)
    how = "migrate it to a Proxmox VE that you control, which stops it here, and open it there"
    same("balancer: claimed on 8 only", (ways(r, 200), ways(r, 100)), ([], []) if NINE else ([how], [how]))
    print_ = node("openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256").strip().split("=")[1]
    end = f"apitoken=PVEAPIToken={ROOT[0]}={ROOT[1]},host=127.0.0.1,fingerprint={print_}"
    given = {"target_endpoint": end, "target_storage": "disks", "target_bridge": "vmbr0"}
    if NINE:  # the guest that stays has the same identity, which would not matter in another cluster
        given["allow_new_uid"] = 1
    box = {"target_vmid": 930, "restart": 1, "timeout": 20, **given}
    if NINE:
        same("balancer: refused", c("POST", "/nodes/pve/lxc/200/remote_migrate", **box)[0], 403)
        node("pveum role modify Balancer --privs 'Datastore.Audit Sys.Audit VM.Audit VM.Migrate VM.Config.Disk'")
        r = look(*me)
        same("balancer: claimed with VM.Config.Disk", (ways(r, 200), has(r, 101, "migrate it to a Proxmox VE that you control")), ([how], True))
        same("balancer: 100 has a password for cloud-init", ways(r, 100), [])
        same("balancer: 100 refused", c("POST", "/nodes/pve/qemu/100/remote_migrate", target_vmid=931, online=1, **given)[0], 403)
    before = node("pct exec 200 -- grep ^root: /etc/shadow")
    same("balancer: sends the container", c.task("POST", "/nodes/pve/lxc/200/remote_migrate", **box), "OK")
    print(node("pct list; pct status 930; pct start 930; sleep 5", check=False))
    same("balancer: it is there", node("pct exec 930 -- grep ^root: /etc/shadow", check=False), before)
    same("balancer: it is stopped here", "stopped" in node("pct status 200"), True)
    print(node("pct stop 930; pct destroy 930; pct unlock 200; pct start 200", check=False))

    # A drive that somebody adds to a running machine only counts after its next start.
    node("qm stop 101; qm set 101 --ide2 local:iso/alpine-virt.iso,media=cdrom; qm start 101")
    settle()
    machine = {"target_vmid": 931, "online": 1, **given}
    same("balancer: not with a CD: no claim", ways(look(*me), 101), [])
    same("balancer: not with a CD", c.task("POST", "/nodes/pve/qemu/101/remote_migrate", **machine) == "OK", False)
    node("qm unlock 101; qm destroy 931", check=False)
    node("qm stop 101; qm set 101 --delete ide2; qm start 101")
    settle()
    same("balancer: claims the machine", ways(look(*me), 101), [how])
    done = c.task("POST", "/nodes/pve/qemu/101/remote_migrate", **machine)
    same("balancer: sends the machine", done, "OK")
    print(node("qm list; qm status 931; ls -l /srv/disks/images/931", check=False))
    same("balancer: the machine is there", "running" in node("qm status 931", check=False), True)
    same("balancer: the machine is stopped here", "stopped" in node("qm status 101"), True)
    print(node("qm stop 931; qm destroy 931; qm unlock 101; qm config 101", check=False))


def sent_elsewhere():
    """What the other cluster refuses, although it gets a token of root@pam."""
    role("Sender", "Datastore.Audit Sys.Audit VM.Audit VM.Migrate VM.Config.Disk")
    me = user("sender", ("/", "Sender"))
    c = Client(*me)
    node("pct stop 200; pct clone 200 346 --full 1; pct start 200; qm create 347 --memory 64 --scsi0 disks:1; mkdir -p /var/lib/vz/snippets; "
         "printf '#!/bin/sh\n' > /var/lib/vz/snippets/hook.sh; chmod +x /var/lib/vz/snippets/hook.sh; pvesm set local --content iso,vztmpl,backup,snippets")
    settle()
    print_ = node("openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256").strip().split("=")[1]
    given = {"target_endpoint": f"apitoken=PVEAPIToken={ROOT[0]}={ROOT[1]},host=127.0.0.1,fingerprint={print_}",
             "target_storage": "disks", "target_bridge": "vmbr0", **({"allow_new_uid": 1} if NINE else {})}
    how = "migrate it to a Proxmox VE that you control and open it there"
    for kind, tool, number, settings in (
        ("lxc", "pct", 346, (("features", "nesting=1,keyctl=1"), ("hookscript", "local:snippets/hook.sh"), ("dev0", "/dev/null"), ("features", "nesting=1"))),
        ("qemu", "qm", 347, (("args", "-name other"), ("hookscript", "local:snippets/hook.sh"), ("affinity", "0"), ("spice_enhancements", "foldersharing=1"), ("description", "x"))),
    ):
        for name, value in settings:
            fine = value in ("nesting=1", "x")
            node(f"{tool} set {number} --{name} '{value}'")
            same(f"sent elsewhere: {number} with {name} {value}: claimed", ways(look(*me), number), [how] if fine else [])
            done = c.task("POST", f"/nodes/pve/{kind}/{number}/remote_migrate", target_vmid=932, **given)
            print("   ", done)
            same(f"sent elsewhere: {number} with {name} {value}: works", done == "OK", fine)
            same(f"sent elsewhere: {number} with {name} {value}: is there", "932" in node(f"{tool} list"), fine)
            node(f"{tool} unlock {number}; {tool} unlock 932; {tool} destroy 932; {tool} set {number} --delete {name}", check=False)
        node(f"{tool} destroy {number}", check=False)


def token_of_root():
    """A limited token of root@pam with a role of its own on / that has little, but all rights on /access."""
    role("Auto", "VM.Audit Group.Allocate")
    t = token("root@pam", "auto", 1, ("/", "Auto"), ("/access", "Administrator"))
    r, c = look(*t), Client(*t)
    same("token of root: claimed", full(r), [OWN_ROLE])
    same("token of root: not yet", c("PUT", "/access/acl", path="/", roles="Administrator", tokens=t[0])[0], 403)
    grows("token of root", c, "Auto", t[0])
    node("pveum user token remove root@pam auto")


def network_of_the_old_pool():
    """While a backup goes over the guest itself, its old pool still counts. That is enough for its network."""
    no_pools()
    node("pvesh create /pools --poolid zoo; pvesh create /pools --poolid lab; ip link add vmbr9 type bridge; ip link set vmbr9 up; "
         "qm clone 100 348 --full 1 --name again; pvesh set /pools --poolid zoo --vms 348", check=False)
    settle()
    role("OldPool", "Pool.Audit VM.Audit VM.Backup VM.Config.Network")
    role("OldPool2", "Pool.Audit VM.Audit VM.Backup")
    role("NewPool", f"Pool.Audit VM.Audit VM.PowerMgmt {AGENT}")
    want = "back it up, restore it over itself in the pool lab and open that"
    archive = None
    for name in ("OldPool2", "OldPool"):
        me = user("netless", ("/pool/zoo", name), ("/pool/lab", "NewPool"), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork/vmbr9", "PVESDNUser"))
        status, current = Client(*me)("GET", "/nodes/pve/qemu/348/status/current")
        same(f"old pool: {name}: reads current state", status, 200)
        same(f"old pool: {name}: node says stopped", current.get("status"), "stopped")
        r, c = look(*me), Client(*me)
        same(f"old pool: {name}: claimed", has(r, 348, want), name == "OldPool")
        archive = archive or (same("old pool: backup", c.task("POST", "/nodes/pve/vzdump", vmid=348, storage="nightly", mode="stop"), "OK") or newest_backup(c, 348))
        given = {"archive": archive, "force": 1, "storage": "disks", "pool": "lab"}
        same(f"old pool: {name}: not with its network", c.task("POST", "/nodes/pve/qemu", vmid=348, **given) == "OK", False)
        net = "virtio" if NINE else "virtio,bridge=vmbr9"
        done = c.task("POST", "/nodes/pve/qemu", vmid=348, net0=net, **given)
        same(f"old pool: {name}: restores it", done == "OK", name == "OldPool")
    same("old pool: the right is gone", c("PUT", "/nodes/pve/qemu/348/config", net0="virtio")[0], 403)
    same("old pool: starts it", c.task("POST", "/nodes/pve/qemu/348/status/start") in ("OK", "WARNINGS: 1"), True)
    same("old pool: agent answers", agent_up(348), True)
    same("old pool: is root in it", "uid=0(root)" in run_in(c, 348), True)
    # The same with a container. With unique=1 it gets its old card back, and starts.
    # A container that runs can only be copied from a snapshot.
    node("pct stop 200; pct clone 200 349 --full 1 --hostname again; pct start 200; pct set 349 --cmode shell; pvesh set /pools --poolid zoo --vms 349")
    settle()
    role("NewPool", f"Pool.Audit VM.Audit VM.PowerMgmt VM.Console")
    archive = None
    for name in ("OldPool2", "OldPool"):
        me = user("netless2", ("/pool/zoo", name), ("/pool/lab", "NewPool"), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork/vmbr9", "PVESDNUser"))
        r, c = look(*me), Client(*me)
        same(f"old pool: container, {name}: claimed", has(r, 349, want), name == "OldPool")
        archive = archive or (same("old pool: container backup", c.task("POST", "/nodes/pve/vzdump", vmid=349, storage="nightly", mode="stop"), "OK") or newest_backup(c, 349))
        given = {"ostemplate": archive, "restore": 1, "force": 1, "storage": "disks", "pool": "lab", "unique": 1}
        same(f"old pool: container, {name}: not with its network", c.task("POST", "/nodes/pve/lxc", vmid=349, **given) == "OK", False)
        net = "name=eth0" if NINE else "name=eth0,bridge=vmbr9"
        done = c.task("POST", "/nodes/pve/lxc", vmid=349, net0=net, **given)
        same(f"old pool: container, {name}: restores it", done == "OK", name == "OldPool")
        print("  its network:", node("pct config 349 | grep ^net", check=False).strip())
    same("old pool: container: the right is gone", c("PUT", "/nodes/pve/lxc/349/config", delete="net0")[0], 403)
    same("old pool: container: is root in it", open_copy("old pool: container", c, 349), True)
    node("pct stop 349; pct destroy 349 --purge 1", check=False)
    node("qm stop 348; qm destroy 348 --purge 1; ip link delete vmbr9; pvesh delete /pools --poolid zoo; pvesh delete /pools --poolid lab", check=False)


def disk_of_another():
    """The limit in the README: a disk of one guest goes into another one."""
    node("qm create 350 --memory 64 --scsi0 disks:1; qm create 351 --memory 64; "
         "pct restore 352 $(pvesm list nightly --vmid 200 | awk 'NR==2{print $1}') --storage disks")
    settle()
    disks = {n: node(f"{tool} config {n} | awk '/^{key}:/{{print $2}}'").strip().split(",")[0] for n, tool, key in ((350, "qm", "scsi0"), (352, "pct", "rootfs"))}
    role("Csi", "VM.Audit VM.Config.Disk Datastore.Allocate Datastore.AllocateSpace Datastore.Audit")
    role("Own", "VM.Audit VM.Config.Disk")
    role("Look", "VM.Audit")
    for what, rights, fine in (
        ("role for Kubernetes", (("/", "Csi"),), True),
        ("both guests", (("/vms", "Own"), ("/storage", "PVEAuditor")), True),
        ("storage admin", (("/vms/351", "Own"), ("/storage", "PVEDatastoreAdmin")), True),
        ("own guest only", (("/vms/351", "Own"), ("/vms/350", "Look"), ("/vms/352", "Look"), ("/storage", "PVEDatastoreUser")), False),
    ):
        c = Client(*user("disks", *rights))
        for number, disk in disks.items():
            status, data = c("PUT", "/nodes/pve/qemu/351/config", scsi5=disk)
            print("   ", status, data, node("qm config 351 | grep ^scsi5", check=False).strip())
            same(f"disk of another: {what}: takes the one of {number}", status == 200, fine)
            node("sed -i '/^scsi5:/d' /etc/pve/qemu-server/351.conf")
    node("qm destroy 351; qm destroy 350; pct destroy 352", check=False)


def in_guest(number, command):
    """What a command prints in a guest, for whoever already is root in there."""
    out = node(f"qm guest exec {number} --timeout 60 -- sh -c '{command}'", check=False)
    try:
        return json.loads(out).get("out-data", "").strip()
    except ValueError:
        return out


# The first bytes of all disks but the one that the guest starts from
FIRST = 'for d in /dev/sd[b-z]; do dd if=$d bs=8 count=1 2>/dev/null; echo; done'
READING = "ABCDEFGH"


def disks_of_others():
    """Read the disks of other guests in 100, on which somebody already is root."""
    def make(number, *more):
        node(f"qm create {number} --memory 64 --kvm 0 --cpu qemu64 --name d{number} {' '.join(more)}", check=False)

    def fill(volume, text=READING):
        node(f"f=$(pvesm path {volume}) && qemu-io -c 'write 0 64k' $f >/dev/null && printf '{text}' > /root/first && "
             f"qemu-nbd --connect=/dev/nbd2 $f && sleep 1 && dd if=/root/first of=/dev/nbd2 conv=notrunc,fsync 2>/dev/null; qemu-nbd --disconnect /dev/nbd2")

    node("modprobe nbd max_part=8; qm set 100 --delete scsi5", check=False)
    make(360, "--scsi0", "disks:1,format=qcow2", "--scsi1", "disks:1,format=qcow2")
    make(361, "--scsi0", "disks:1,format=qcow2")
    make(362)
    make(364, "--scsi0", "disks:1,format=qcow2")
    fill("disks:360/vm-360-disk-0.qcow2")
    fill("disks:360/vm-360-disk-1.qcow2")
    fill("disks:361/vm-361-disk-0.qcow2")
    fill("disks:364/vm-364-disk-0.qcow2")
    node("qm set 360 --delete scsi1; qm template 361; d=/srv/disks/images; mkdir -p $d/362 $d/363; "
         "cp $d/360/vm-360-disk-0.qcow2 $d/362/vm-362-disk-vm-100-0.qcow2; cp $d/360/vm-360-disk-0.qcow2 $d/362/imported.qcow2; "
         "cp $d/360/vm-360-disk-0.qcow2 $d/363/vm-363-disk-0.qcow2; "
         "qm set 362 --scsi0 disks:362/vm-362-disk-vm-100-0.qcow2 --scsi1 disks:362/imported.qcow2; qm start 360")
    settle()
    print(node("qm config 360; qm config 361; qm config 362; pvesm list disks"))
    name = {n: node(f"qm config {n} | sed -n 's/^scsi0: \\([^,]*\\).*/\\1/p'").strip() for n in (360, 361, 362, 364)}
    base = "/nodes/pve/qemu/100/config"

    def reads(c, what, want, **given):
        status, data = c("PUT", base, **given)
        time.sleep(4)
        got = in_guest(100, FIRST) if status == 200 else ""
        if not want or READING not in got:
            print("   ", status, str(data)[:200], repr(got), node("qm config 100 | grep ^scsi5; qm pending 100 | grep scsi5", check=False).strip())
        same(f"disks: {what}", READING in got, want)
        node("qm set 100 --delete scsi5; sleep 2; qm set 100 --delete unused0,unused1", check=False)
        same(f"disks: {what}: gone again", READING in in_guest(100, FIRST), False)

    on = "guest 100 and open it there"
    # Everything in the storage, but nothing on the other guests
    role("Target", f"VM.Audit VM.Config.Disk {AGENT}")
    role("Look", "VM.Audit")
    me = user("diskadmin", ("/vms/100", "Target"), ("/vms/360", "Look"), ("/storage/disks", "PVEDatastoreAdmin"))
    r, c = look(*me), Client(*me)
    same("disks: claimed for a running guest", sorted(ways(r, 360)), [f"attach its disk read-only to {on}", f"attach its disk unused0 to {on}"])
    same("disks: the one in use needs no stop", "somebody stops" in conditions(r, 360), False)
    same("disks: the one in use is only read", [w.get("reads") for w in next(g["ways"] for g in r["guests"] if g["id"] == 360) if "read-only" in w["how"]], [True])
    reads(c, "one in use", True, scsi5=name[360] + ",ro=1")
    reads(c, "one that is not in use", True, scsi5="disks:360/vm-360-disk-1.qcow2")
    node("qm stop 360")
    reads(c, "one of a guest that is off", True, scsi5=name[360])
    same("disks: claimed for a hidden guest", ways(r, 364), [f"attach its disk read-only to {on}"])
    reads(c, "one of a hidden guest", True, scsi5=name[364])
    same("disks: claimed for a deleted guest", ways(r, 363), [f"attach its disk to {on}"])
    reads(c, "one of a deleted guest", True, scsi5="disks:363/vm-363-disk-0.qcow2")
    reads(c, "one of a template", False, scsi5=name[361])
    reads(c, "one of a template, read-only", True, scsi5=name[361] + ",ro=1")
    me = user("disktpl", ("/vms/100", "Target"), ("/vms/361", "Look"), ("/storage/disks", "PVEDatastoreAdmin"))
    same("disks: a template: claimed", ways(look(*me), 361), [f"attach its disk read-only to {on}"])
    # The name of a file does not say whose it is.
    for rights, fine in (("Look", False), ("Target", True)):
        me = user("disknames", ("/vms/100", "Target"), ("/vms/362", rights), ("/storage/disks", "PVEAuditor"))
        r, c = look(*me), Client(*me)
        same(f"disks: named like another guest: {rights}", ways(r, 362), [f"attach its disk to {on}"] if fine else [])
        for file in ("vm-362-disk-vm-100-0.qcow2", "imported.qcow2"):
            reads(c, f"{file} with {rights}", fine, scsi5=f"disks:362/{file}")
    # Copies need no right on the storage of the other guest.
    role("CloneOnly", "VM.Audit VM.Clone")
    node("qm start 360")
    for rights, fine in (("Look", False), ("CloneOnly", True)):
        me = user("diskcopy", ("/vms/100", "Target"), ("/vms/360", rights), ("/vms/361", rights), ("/vms/364", rights), ("/storage/disks", "PVEDatastoreUser"))
        r, c = look(*me), Client(*me)
        for number, what in ((360, "a running guest"), (361, "a template"), (364, "a guest that is off")):
            both = [f"copy its disk to {on}", *([f"copy its disk unused0 to {on}"] if number == 360 else [])]
            same(f"disks: copy of {what} with {rights}: claimed", sorted(ways(r, number)), both if fine else [])
            reads(c, f"copy of {what} with {rights}", fine, scsi5=f"disks:0,import-from={name[number]}")
    # The server lists the disks of guests whose disks it may change, although it does not see the guest.
    role("DiskOnly", "VM.Config.Disk")
    me = user("disklist", ("/vms/100", "Target"), ("/vms/364", "DiskOnly"), ("/storage/disks", "PVEAuditor"))
    r, c = look(*me), Client(*me)
    same("disks: listed only", ways(r, 364), [f"attach its disk read-only to {on}"])
    reads(c, "listed only", True, scsi5=name[364])
    node("for i in 360 361 362 364; do qm stop $i; qm destroy $i --purge 1; done; rm -rf /srv/disks/images/362 /srv/disks/images/363", check=False)


def changes_in_a_row():
    """Several changes, one after the other, and each of them is made."""
    # It may only change some groups, or version 8 makes a token for root@pam.
    node("for g in ctools cbig cagent coff cin; do pveum group add $g; done", check=False)
    role("StepUsers", "User.Modify Realm.AllocateUser")

    def may(*groups):
        return [("/access", "PVEAuditor"), *((f"/access/groups/{group}", "StepUsers") for group in groups)]

    role("StepRoles", "Sys.Modify Sys.Audit")
    role("StepSee", "VM.Audit")
    role("StepAgent", f"VM.Audit {AGENT}")
    node("pveum acl modify /access --groups ctools --roles StepRoles; pveum acl modify / --groups cbig --roles StepSee")
    me = user("steps", *may("ctools", "cbig"), ("/access/realm/pve", "StepUsers"))
    r, c = look(*me), Client(*me)
    want = ('create a new user in the groups "cbig" and "ctools" and put every right into the roles '
            'StepRoles and StepSee, which gives it every right')
    same("steps: claimed", want in full(r), True)
    same("steps: makes a user", c("POST", "/access/users", userid="stepped@pve", password="stepped-password", groups="cbig,ctools")[0], 200)
    made = Client("stepped@pve", "stepped-password")
    same("steps: may not hand out rights yet", made("PUT", "/access/acl", path="/", roles="Administrator", users="stepped@pve")[0], 403)
    every = c("GET", "/access/roles/Administrator")[1]
    for name in ("StepRoles", "StepSee"):
        same(f"steps: fills {name}", made("PUT", f"/access/roles/{name}", privs=",".join(sorted(every)))[0], 200)
    same("steps: is admin", admin_now(made), True)
    node("pveum user delete stepped@pve; pveum group delete ctools; pveum group delete cbig", check=False)

    # A group that takes the rights away, and one that gives them
    run = "run commands or set a password as root or SYSTEM with the guest agent"
    node("pveum acl modify /vms/100 --groups cagent --roles StepAgent; pveum acl modify /vms/100 --groups coff --roles NoAccess")
    me = user("leaver", *may("cagent", "coff"), groups="cagent,coff")
    r, c = look(*me), Client(*me)
    same("steps: leave a group: claimed", f'take leaver@pve out of the group "coff" and {run}' in ways(r, 100), True)
    same("steps: leave a group: not yet", "uid=0(root)" in run_in(c, 100), False)
    same("steps: leave a group: leaves", c("PUT", "/access/users/leaver@pve", groups="cagent")[0], 200)
    same("steps: leave a group: is root", "uid=0(root)" in run_in(c, 100), True)

    # A pool that the account does not see takes away what the group gives.
    node("pvesh create /pools --poolid dark; pvesh set /pools --poolid dark --vms 100", check=False)
    settle()
    me = user("joiner", *may("cin", "cagent"), ("/pool/dark", "NoAccess"), groups="cin")
    r, c = look(*me), Client(*me)
    if NINE:
        same("steps: hidden pool: says so", (f'add joiner@pve to the group "cagent" and {run}' in ways(r, 100), "if it is not in the pool dark" in conditions(r, 100)), (True, True))
    else:  # another member of the group is already allowed to do it
        same("steps: hidden pool: takes another user", (ways(r, 100), conditions(r, 100)), ([f"make an API token for leaver@pve and {run}"],
             "if it is a virtual machine that runs and if the agent runs in the guest and allows it and if its settings, which could not be read, "
             "neither prevent it nor need another right"))
        same("steps: hidden pool: that one is root", "uid=0(root)" in run_in(Client(*token("leaver@pve", "taken", 0)), 100), True)
    same("steps: hidden pool: joins", c("PUT", "/access/users/joiner@pve", groups="cagent", append=1)[0], 200)
    same("steps: hidden pool: denied", "uid=0(root)" in run_in(c, 100), False)
    same("steps: hidden pool: not claimed any more", ways(look(*me), 100), [] if NINE else [f"make an API token for leaver@pve and {run}"])
    node("pvesh set /pools --poolid dark --vms 100 --delete 1; pvesh delete /pools --poolid dark", check=False)
    settle()
    same("steps: without the pool: is root", "uid=0(root)" in run_in(c, 100), True)
    same("steps: without the pool: claimed", has(look(*me), 100, run), True)

    # A right on a guest that only counts there, given by the account to itself
    role("StepAll", "VM.Audit Permissions.Modify")
    node("pveum acl modify /vms/100 --groups cagent --roles StepAll; pveum acl delete /vms/100 --groups cagent --roles StepAgent")
    me = user("giver", *may("cin", "cagent"), groups="cin")
    r, c = look(*me), Client(*me)
    same("steps: give itself all: claimed", 'add giver@pve to the group "cagent" and give itself every right on it' in ways(r, 100), True)
    same("steps: give itself all: joins", c("PUT", "/access/users/giver@pve", groups="cagent", append=1)[0], 200)
    same("steps: give itself all: takes it", c("PUT", "/access/acl", path="/vms/100", roles="Administrator", users="giver@pve")[0], 200)
    same("steps: give itself all: is root", "uid=0(root)" in run_in(c, 100), True)
    node("for g in cagent coff cin; do pveum group delete $g; done; for n in steps leaver joiner giver; do pveum user delete $n@pve; done", check=False)


def monitor():
    """The monitor of a guest, with Sys.Modify on / that does not go down to /access."""
    node("rm -f /root/by-monitor")
    role("OnlyModify", "Sys.Modify")
    role("Monitor", "VM.Audit Sys.Audit" if NINE else "VM.Audit VM.Monitor")
    me = user("monitor", ("/vms/102", "Monitor"))
    c = Client(*me)
    base = "/nodes/pve/qemu/102/monitor"
    for step in ("without Sys.Modify", "with Sys.Modify on / only"):
        print("  ---", step)
        if step.startswith("with "):
            node("pveum acl modify / --users monitor@pve --roles OnlyModify --propagate 0")
            print(look(*me)["full_control"])
        for command in ("info version", "xp /16xb 0x7c00", "migrate -d \"exec:id > /root/by-monitor\"", "sendkey a"):
            print("   ", command, "->", str(c("POST", base, command=command))[:300])
        time.sleep(5)
        print("    on the node:", node("cat /root/by-monitor; qm status 102 --verbose | grep -E '^(status|qmpstatus)'", check=False).strip())
    print("    goes on:", c("POST", base, command="cont"), node("qm status 102 --verbose | grep qmpstatus", check=False))
    r = look(*me)
    if NINE:
        same("monitor: claimed", (full(r), ways(r, 102)), ([], ["read its memory with the monitor of QEMU", "reset it and type a root shell into its boot menu with the monitor of QEMU"]))
        same("monitor: reads memory", c("POST", base, command="xp /4xb 0x7c00")[1].startswith("00007c00: 0x"), True)
    else:
        same("monitor: claimed", full(r), ["run commands as root on node pve with the monitor of guest 102"])
        same("monitor: was root on the node", "uid=0(root)" in node("cat /root/by-monitor"), True)
    # With a guest of its own, which needs no disk
    node("rm -f /root/by-monitor; pveum acl delete /vms/102 --users monitor@pve --roles Monitor; pvesh create /pools --poolid farm", check=False)
    role("OwnMonitor", "VM.Allocate VM.PowerMgmt VM.Audit Sys.Audit" if NINE else "VM.Allocate VM.PowerMgmt VM.Monitor")
    node("pveum acl modify /pool/farm --users monitor@pve --roles OwnMonitor")
    r = look(*me)
    same("monitor: with a new guest: claimed", full(r), [] if NINE else ["run commands as root on node pve with the monitor of a new guest"])
    same("monitor: makes a guest", c.task("POST", "/nodes/pve/qemu", vmid=930, pool="farm"), "OK")
    node("qm set 930 --kvm 0 --cpu qemu64")  # the test node has no hardware virtualisation
    same("monitor: starts it", c.task("POST", "/nodes/pve/qemu/930/status/start"), "OK")
    print("   ", c("POST", "/nodes/pve/qemu/930/monitor", command="migrate -d \"exec:id > /root/by-monitor\""))
    time.sleep(5)
    same("monitor: with a new guest: is root on the node", "uid=0(root)" in node("cat /root/by-monitor", check=False), not NINE)
    node("qm stop 930; qm destroy 930 --purge 1; qm stop 102; qm start 102; pveum user delete monitor@pve; rm -f /root/by-monitor", check=False)
    same("monitor: guest 102 is up again", agent_up(102), True)


def folder_of_the_node():
    """Give a guest a folder of the node, as the account that may make or change such mappings."""
    share = "share a folder of node pve, such as /etc, with {} and change it as root in there"
    role("FolderVm", f"VM.Audit VM.PowerMgmt VM.Config.Disk {AGENT}")
    role("OneFolder", "Mapping.Audit Mapping.Modify Mapping.Use")
    role("AddsFolders", "Mapping.Modify")
    node("mkdir -p /srv/docs; pvesh create /cluster/mapping/dir --id docs --map node=pve,path=/srv/docs")
    allows = "guest 100, restart it"
    inside = "modprobe virtiofs; mkdir -p /mnt/n; mount -t virtiofs {0} /mnt/n && head -c 60 /mnt/n/shadow; id > /mnt/n/by-lab; umount /mnt/n"
    for what, rights, fine, name in (
        ("user of mappings", ("/mapping", "PVEMappingUser"), False, "lab4"),
        ("changes one that is gone", ("/mapping/dir/gone", "OneFolder"), False, "gone"),
        ("makes one", ("/mapping", "PVEMappingAdmin"), True, "lab4"),
        ("changes one", ("/mapping/dir/docs", "OneFolder"), True, "docs"),
        ("makes one again", ("/mapping/dir/docs", "PVEMappingUser"), True, "docs"),
        ("makes the one that it may use", ("/mapping/dir/share", "PVEMappingUser"), True, "share"),
    ):
        me = user("folders", ("/vms/100", "FolderVm"), rights)
        again = what.startswith("makes") and rights[0] != "/mapping"
        if again:
            node("pveum acl modify /mapping/dir --users folders@pve --roles AddsFolders")
        r, c = look(*me), Client(*me)
        same(f"folder: {what}: claimed", [how.replace(", start it", ", restart it") for how in full(r)], [share.format(allows)] if fine else [])
        if name == "gone":
            same(f"folder: {what}: cannot", c("PUT", "/cluster/mapping/dir/gone", map="node=pve,path=/etc")[0] == 200, False)
        if again and name == "docs":
            same(f"folder: {what}: may not change it", c("PUT", "/cluster/mapping/dir/docs", map="node=pve,path=/etc")[0], 403)
            same(f"folder: {what}: deletes it", c("DELETE", "/cluster/mapping/dir/docs")[0], 200)
        if name == "docs" and not again:
            same(f"folder: {what}: cannot make one", c("POST", "/cluster/mapping/dir", id="lab5", map="node=pve,path=/etc")[0], 403)
            done = c("PUT", "/cluster/mapping/dir/docs", map="node=pve,path=/etc")
        else:
            done = c("POST", "/cluster/mapping/dir", id=name, map="node=pve,path=/etc")
        print("   ", done)
        same(f"folder: {what}: may do it", done[0], 200 if fine else 403)
        if not fine:
            continue
        same(f"folder: {what}: gives it to the guest", c("PUT", "/nodes/pve/qemu/100/config", virtiofs0=f"dirid={name}")[0], 200)
        same(f"folder: {what}: restarts it", (c.task("POST", "/nodes/pve/qemu/100/status/stop"), c.task("POST", "/nodes/pve/qemu/100/status/start")), ("OK", "OK"))
        same(f"folder: {what}: up", agent_up(100), True)
        print("    in the guest:", in_guest(100, inside.format(name)))
        same(f"folder: {what}: was root on the node", "uid=0(root)" in node("cat /etc/by-lab", check=False), True)
        node("rm -f /etc/by-lab; qm stop 100; qm set 100 --delete virtiofs0", check=False)
    node("qm start 100; for i in lab4 docs share; do pvesh delete /cluster/mapping/dir/$i; done; pveum user delete folders@pve", check=False)
    same("folder: guest 100 is up again", agent_up(100), True)


def folder_with_a_new_guest():
    """The same with a new guest: from a CD or an image of its own, and from one that is there."""
    share = "share a folder of node pve, such as /etc, with {} and change it as root in there"
    subprocess.run(["bash", "lab/vm.sh", "run", "bash -s"], input=OWN_CD.replace("own", "folder").replace(
        "mkdir -p /disk; modprobe ext4", "mkdir -p /n; modprobe virtiofs; mount -t virtiofs lab4 /n && id > /n/by-lab; umount /n; sync; poweroff"),
        text=True, check=True, timeout=600)
    node("mkdir -p /var/lib/vz/import; cp /var/lib/vz/template/iso/folder.iso /var/lib/vz/import/folder.raw; pvesm set local --content iso,vztmpl,backup,snippets,import; "
         "pvesh create /pools --poolid farm", check=False)
    settle()
    role("Files", "Datastore.AllocateTemplate Datastore.Audit")
    # Version 8 only starts such a guest if its settings have the size of its memory.
    size, memory = (" with memory=2048", {"memory": 2048}) if not NINE else ("", {})
    more = "" if NINE else " VM.Config.Memory"
    role("NewCd", "VM.Allocate VM.PowerMgmt VM.Audit VM.Config.Disk VM.Config.CDROM" + more)
    role("NewDisk", "VM.Allocate VM.PowerMgmt VM.Audit VM.Config.Disk" + more)
    role("NewConsole", "VM.Allocate VM.PowerMgmt VM.Audit VM.Config.Disk VM.Config.CDROM VM.Console" + more)
    new, hidden = share.format("a new guest in the pool farm" + size), FARM
    same("folder: makes the mapping", node("pvesh create /cluster/mapping/dir --id lab4 --map node=pve,path=/etc && echo done").strip().endswith("done"), True)
    for what, rights, files, given, only in (
        ("own CD", "NewCd", "Files", {"ide2": "local:iso/folder.iso,media=cdrom"}, hidden),
        ("own image", "NewDisk", "Files", {"ide0": "disks:0,import-from=local:import/folder.raw", "boot": "order=ide0"}, hidden),
        ("other CD", "NewConsole", "PVEAuditor", {"ide2": "local:iso/alpine-virt.iso,media=cdrom"}, hidden + " and if one of the CD images starts Linux"),
        ("no CD", "NewDisk", "PVEAuditor", None, None),
    ):
        me = user("folders", ("/pool/farm", rights), ("/mapping", "PVEMappingAdmin"), ("/storage/local", files), ("/storage/disks", "PVEDatastoreUser"))
        r, c = look(*me), Client(*me)
        same(f"folder: new guest, {what}: claimed", [(w["how"], w.get("only")) for w in r["full_control"]], [(new, only)] if given else [])
        if not given:
            continue
        same(f"folder: new guest, {what}: makes it", c.task("POST", "/nodes/pve/qemu", vmid=931, pool="farm", virtiofs0="dirid=lab4", **memory, **given), "OK")
        node("qm set 931 --kvm 0 --cpu qemu64 --serial0 socket")  # the test node has no hardware virtualisation
        same(f"folder: new guest, {what}: starts it", c.task("POST", "/nodes/pve/qemu/931/status/start"), "OK")
        if what == "other CD":
            time.sleep(240)
            shown = c.shell("/nodes/pve/qemu/931", [("\n", 5), ("root\n", 8), ("modprobe virtiofs; mount -t virtiofs lab4 /mnt && id > /mnt/by-lab; umount /mnt; sync\n", 15)])
            print(shown[-500:])
        end = time.time() + 500
        while "uid=0(root)" not in node("cat /etc/by-lab", check=False) and time.time() < end:
            time.sleep(10)
        same(f"folder: new guest, {what}: was root on the node", "uid=0(root)" in node("cat /etc/by-lab", check=False), True)
        node("rm -f /etc/by-lab; qm stop 931; qm destroy 931 --purge 1", check=False)
    node("pvesh delete /cluster/mapping/dir/lab4; rm -f /var/lib/vz/import/folder.raw /var/lib/vz/template/iso/folder.iso; pveum user delete folders@pve", check=False)


LDAP = r"""
import socketserver
def tlv(tag, data): return bytes([tag]) + (bytes([len(data)]) if len(data) < 128 else b"\x82" + len(data).to_bytes(2, "big")) + data
class Yes(socketserver.BaseRequestHandler):
    "Says yes to every password, and knows every user."
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data: return
            at = 2 if data[1] < 128 else 2 + (data[1] & 127)
            size = data[at + 1]; number = data[at:at + 2 + size]; kind = data[at + 2 + size]
            done = tlv(10, b"\0") + tlv(4, b"") + tlv(4, b"")
            if kind == 0x60: self.request.sendall(tlv(0x30, number + tlv(0x61, done)))
            elif kind == 0x63:
                self.request.sendall(tlv(0x30, number + tlv(0x64, tlv(4, b"uid=x,dc=lab") + tlv(0x30, b""))))
                self.request.sendall(tlv(0x30, number + tlv(0x65, done)))
            else: return
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer(("127.0.0.1", 3890), Yes).serve_forever()
"""


OPENID = r"""
import base64, http.server, json, subprocess, time, urllib.parse
url = "http://127.0.0.1:3901"
subprocess.run("openssl genrsa -out /root/oid.pem 2048", shell=True, check=True, stderr=subprocess.DEVNULL)
size = subprocess.run("openssl rsa -in /root/oid.pem -noout -modulus", shell=True, capture_output=True, text=True).stdout.strip().split("=")[1]
def b64(data): return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
class Yes(http.server.BaseHTTPRequestHandler):
    "Says that whoever asks is the user that the code names."
    def send(self, what):
        body = json.dumps(what).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if "userinfo" in self.path:
            self.send(self.claims(self.headers["Authorization"].split()[-1]))
        elif "well-known" in self.path:
            self.send({"issuer": url, "authorization_endpoint": url + "/auth", "token_endpoint": url + "/token", "jwks_uri": url + "/keys", "userinfo_endpoint": url + "/userinfo",
                       "response_types_supported": ["code"], "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"]})
        else:
            self.send({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k", "n": b64(bytes.fromhex(size)), "e": "AQAB"}]})
    def claims(self, text):
        "Such as sue, or sue+staff+boss with the groups"
        who, *groups = text.split("+")
        return {"sub": who, "groups": groups}
    def do_POST(self):
        code = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())["code"][0]
        who, _, nonce = code.partition(":"); now = int(time.time())
        head = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "k"}).encode())
        text = head + "." + b64(json.dumps({"iss": url, "aud": "mine", **self.claims(who), "iat": now, "exp": now + 600, "nonce": nonce}).encode())
        sign = subprocess.run("openssl dgst -sha256 -sign /root/oid.pem", shell=True, input=text.encode(), capture_output=True).stdout
        self.send({"access_token": who, "token_type": "Bearer", "expires_in": 600, "id_token": text + "." + b64(sign)})
http.server.ThreadingHTTPServer(("127.0.0.1", 3901), Yes).serve_forever()
"""


def servers_of_its_own():
    """An LDAP server that says yes to everybody, and an OpenID provider."""
    for name, text in (("yes", LDAP), ("oid", OPENID)):
        subprocess.run(["bash", "lab/vm.sh", "run", f"cat > /root/{name}.py; (setsid python3 /root/{name}.py >/root/{name}.log 2>&1 &)"], input=text, text=True, check=True, timeout=60)
    time.sleep(5)


OWN_PROVIDER = {"issuer_url": "http://127.0.0.1:3901", "client_id": "mine"}


def by_provider(realm, who):
    """Log in with the code that the provider of the account gives out. who is a name, and maybe
    groups, such as sue+staff. Returns a client, or what the server said."""
    nobody = Client.__new__(Client)
    nobody.user, nobody.head = "nobody", {}
    back = f"https://{HOST}:{PORT}"
    status, asked = nobody("POST", "/access/openid/auth-url", realm=realm, redirect_url=back)
    if status != 200:
        return str(asked)[:200]
    given = urllib.parse.parse_qs(urllib.parse.urlsplit(asked).query)
    status, data = nobody("POST", "/access/openid/login", state=given["state"][0], code=f"{who}:{given['nonce'][0]}", redirect_url=back)
    if status != 200:
        print(node("journalctl -n 12 --no-pager -u pvedaemon -u pveproxy; tail -5 /root/oid.log", check=False))
        return str(data)[:200]
    nobody.user, nobody.head = data["username"], {"Cookie": "PVEAuthCookie=" + urllib.parse.quote(data["ticket"], safe=""), "CSRFPreventionToken": data["CSRFPreventionToken"]}
    print("    is now", nobody.user)
    return nobody


def is_admin(client):
    return isinstance(client, Client) and admin_now(client)


def realm_of_others():
    """Send the logins of a realm to a server of the account."""
    servers_of_its_own()
    print(node("pveum realm add corp --type ldap --server1 127.0.0.1 --port 3891 --base_dn dc=lab --user_attr uid; pveum realm add sso --type openid --issuer-url http://127.0.0.1:3899 --client-id theirs; "
               "pveum user add ann@corp; pveum user add sue@sso; pveum acl modify / --users ann@corp,sue@sso --roles Administrator; pveum realm list"))
    role("Realms", "Realm.Allocate")

    def ann():
        try:
            return admin_now(Client("ann@corp", "no-password-of-hers"))
        except AssertionError as error:
            return str(error)[:200]

    same("realm: not yet", (ann() is True, is_admin(by_provider("sso", "sue"))), (False, False))
    want = [f"send the logins of the realm {realm} to an {server} of its own and log in as {who}, which gives it every right"
            for realm, server, who in (("corp", "LDAP server", "ann@corp"), ("sso", "OpenID provider", "sue@sso"))]
    me = user("realms", ("/access/realm/corp", "Realms"), ("/access", "PVEAuditor"))
    r, c = look(*me), Client(*me)
    same("realm: a right on one realm: claimed", full(r), [])
    same("realm: a right on one realm: changes it", c("PUT", "/access/domains/corp", server1="127.0.0.1", port=3890)[0], 403)
    me = user("realms", ("/access/realm", "Realms"), ("/access", "PVEAuditor"))
    for what, me in (("user", me), ("token", token(me[0], "tok", 1, ("/access/realm", "Realms"), ("/access", "PVEAuditor")))):
        node("pveum realm modify corp --port 3891; pveum realm modify sso --issuer-url http://127.0.0.1:3899 --client-id theirs; pveum acl modify / --users ann@corp,sue@sso --roles Administrator")
        c = Client(*me)
        # It names the first way that is sure, so one after the other.
        same(f"realm: {what}: claimed", full(look(*me)), want[:1])
        node("pveum acl delete / --users ann@corp --roles Administrator")
        same(f"realm: {what}: claimed without ann", full(look(*me)), want[1:])
        node("pveum acl modify / --users ann@corp --roles Administrator")
        same(f"realm: {what}: changes the LDAP server", c("PUT", "/access/domains/corp", server1="127.0.0.1", port=3890)[0], 200)
        same(f"realm: {what}: is ann", ann(), True)
        done = c("PUT", "/access/domains/sso", **OWN_PROVIDER)
        same(f"realm: {what}: changes the OpenID provider", done[0], 200)
        same(f"realm: {what}: is sue", is_admin(by_provider("sso", "sue")), True)
    # A second factor in Proxmox counts for the LDAP server, but not for OpenID.
    keys = {name: base64.b32encode(os.urandom(20)).decode() for name in ("ann@corp", "sue@sso")}
    for name, key in keys.items():
        node(f"pvesh create /access/tfa/{name} --type totp --description lab --totp 'otpauth://totp/lab:x?secret={key}&digits=6&period=30&algorithm=SHA1&issuer=lab' --value {code_of(key)}")
    r = look(*me)
    print("    with factors:", [(w["how"], w.get("only")) for w in r["full_control"]])
    same("realm: with a factor of the user: only OpenID is sure", [("OpenID" in w["how"], w.get("only")) for w in r["full_control"]][:1], [(True, None)])
    same("realm: with a factor of the user: is not ann, but sue", (ann() is True, is_admin(by_provider("sso", "sue"))), (False, True))
    # The realm of ann can be made again as one with OpenID, and then nobody asks for a factor.
    node("pveum acl delete / --users sue@sso --roles Administrator")
    again = "delete the realm corp, add it again with an OpenID provider of its own and log in as ann@corp, which gives it every right"
    same("realm: made again: claimed", again in full(look(*me)), True)
    same("realm: made again: deletes it", c("DELETE", "/access/domains/corp")[0], 200)
    done = c("POST", "/access/domains", realm="corp", type="openid", **OWN_PROVIDER)
    same("realm: made again: adds it", done[0], 200)
    same("realm: made again: is ann", is_admin(by_provider("corp", "ann")), True)
    node("; ".join(f"for i in $(pvesh get /access/tfa/{name} --output-format json | python3 -c 'import json,sys; print(*[e[\"id\"] for e in json.load(sys.stdin)])'); do pvesh delete /access/tfa/{name}/$i; done" for name in keys))
    # The realm asks for a second factor
    print(node("pveum realm delete corp; pveum realm add corp --type ldap --server1 127.0.0.1 --port 3891 --base_dn dc=lab --user_attr uid --tfa type=oath; pveum user list | grep corp"))
    same("realm: with a second factor: claimed", full(look(*me)) in ([again], ["switch off the second factor of the realm corp, " + want[0]]), True)
    same("realm: with a second factor: changes both", c("PUT", "/access/domains/corp", server1="127.0.0.1", port=3890, delete="tfa")[0], 200)
    same("realm: with a second factor: is ann", ann(), True)
    # Without the permissions of the others
    me = user("realms", ("/access/realm", "Realms"))
    r = look(*me)
    same("realm: without the permissions: maybe", (full(r), r["maybe"]["users"]), ([], ["*"]))
    node("pkill -f yes.py; pkill -f oid.py; pveum user delete ann@corp; pveum user delete sue@sso; pveum realm delete corp; pveum realm delete sso; pveum user delete realms@pve; rm -f /root/oid.pem", check=False)


def groups_of_a_provider():
    """The provider of the account says in which groups a user is, also in a realm that is new."""
    servers_of_its_own()
    role("Realms", "Realm.Allocate")
    role("Edits", "Sys.Modify")
    node("pveum group add boss-sso; pveum acl modify / --groups boss-sso --roles Administrator")
    me = user("realms", ("/access/realm", "Realms"), ("/access", "PVEAuditor"))
    c = Client(*me)
    new = 'log in as a new user in the group "boss-sso", which gives it every right'
    same("provider: a new realm: claimed", full(look(*me)), [f"add the realm sso with an OpenID provider of its own and {new}"])
    done = c("POST", "/access/domains", realm="sso", type="openid", autocreate=1, groups_claim="groups", **OWN_PROVIDER)
    same("provider: a new realm: adds it", done[0], 200)
    same("provider: a new realm: no group", is_admin(by_provider("sso", "nobody")), False)
    same("provider: a new realm: is in the group", is_admin(by_provider("sso", "newone+boss")), True)
    print(node("pveum user list; pveum group list"))
    # A user of the realm that a group holds back
    node("pveum user delete nobody@sso; pveum user delete newone@sso; pveum group delete boss-sso; pveum group add deny; pveum acl modify /access --groups deny --roles NoAccess; "
         "pveum user add sue@sso --groups deny; pveum acl modify / --users sue@sso --roles Edits; pveum realm delete sso; pveum realm add sso --type openid --issuer-url http://127.0.0.1:3899 --client-id theirs")
    want = "send the logins of the realm sso to an OpenID provider of its own that takes sue@sso out of all groups and log in as sue@sso and put every right into the role Edits, which gives it every right"
    same("provider: out of all groups: claimed", full(look(*me)), [want])
    every = ",".join(sorted(c("GET", "/access/roles/Administrator")[1]))
    same("provider: out of all groups: changes the realm", c("PUT", "/access/domains/sso", **OWN_PROVIDER)[0], 200)
    sue = by_provider("sso", "sue")
    same("provider: the group holds it back", sue("PUT", "/access/roles/Edits", privs=every)[0], 403)
    same("provider: out of all groups: changes the realm again", c("PUT", "/access/domains/sso", groups_claim="groups", groups_overwrite=1)[0], 200)
    sue = by_provider("sso", "sue")
    same("provider: out of all groups: fills the role", sue("PUT", "/access/roles/Edits", privs=every)[0], 200)
    same("provider: out of all groups: is admin", is_admin(sue), True)
    # Users and groups that are gone, but whose permissions are not
    node("pveum acl delete / --users sue@sso --roles Edits; pveum user delete sue@sso; pveum group delete deny; pveum realm modify sso --issuer-url http://127.0.0.1:3899 --client-id theirs --delete groups-claim,groups-overwrite")
    for kind, entry, what, who, more in (
        ("user", "gone@sso", "let it create gone@sso again and log in as this user", "gone", {}),
        ("group", "@old-sso", 'let it create the group "old-sso" again and log in as a new user in the group "old-sso"', "other+old", {"groups_claim": "groups", "groups_autocreate": 1}),
    ):
        node(f"echo 'acl:1:/:{entry}:Administrator:' >> /etc/pve/user.cfg; sleep 3")
        print(node("cat /etc/pve/user.cfg | grep ^acl"))
        found = full(look(*me))
        same(f"provider: a {kind} that is gone: claimed", len(found) == 1 and what in found[0], True)
        same(f"provider: a {kind} that is gone: changes the realm", c("PUT", "/access/domains/sso", autocreate=1, **OWN_PROVIDER, **more)[0], 200)
        same(f"provider: a {kind} that is gone: is admin", is_admin(by_provider("sso", who)), True)
        node(f"pveum user delete gone@sso; pveum user delete other@sso; pveum group delete old-sso; sed -i '/^acl:1:.:{entry}:/d' /etc/pve/user.cfg; sleep 3; pveum realm modify sso --issuer-url http://127.0.0.1:3899 --client-id theirs", check=False)
    node("pkill -f yes.py; pkill -f oid.py; pveum realm delete sso; pveum user delete realms@pve; pveum role delete Edits; rm -f /root/oid.pem", check=False)


def linux_accounts():
    """Set the password of an account of the node's Linux while making a user."""
    node("useradd -m -s /bin/bash linuxadm; useradd -m -s /bin/bash linuxadm2; pveum group add pamgroup")
    role("PamUsers", "Realm.AllocateUser User.Modify")
    rights = ("/access/groups/pamgroup", "PamUsers"), ("/access/realm/pam", "PamUsers")
    me = user("pam", *rights)
    r = look(*me)
    said = [(w["how"], w.get("only")) for w in r["others"] if "Linux account" in w["how"]]
    how = "set the password of a Linux account of the node that is no user of Proxmox yet"
    same("linux: claimed", said, [(how, "with libpve-access-control older than 9.2.4" if NINE else None)])
    t = token(me[0], "tok", 1, *rights)
    for number, (what, me) in enumerate((("user", me), ("token", t))):
        name, c = "linuxadm" + ("2" if number else ""), Client(*me)
        done = c("POST", "/access/users", userid=f"{name}@pam", password="set-by-lab-1", groups="pamgroup")
        print("    makes the user:", done)
        same(f"linux: {what}: sets a password", done[0], 403 if NINE else 200)
        try:
            entered = Client(f"{name}@pam", "set-by-lab-1").user
        except AssertionError as error:
            entered = str(error)[:120]
        same(f"linux: {what}: the password works", entered == f"{name}@pam", not NINE)
    me = user("pam", *rights, ("/nodes/pve", "PVEAuditor"))
    said = [w["how"] for w in look(*me)["others"] if "Linux account" in w["how"]]
    same("linux: claimed if it knows the version", said, [] if NINE else [how])
    node("pveum user delete linuxadm@pam; pveum user delete linuxadm2@pam; userdel -r linuxadm; userdel -r linuxadm2; pveum user delete pam@pve; pveum group delete pamgroup", check=False)


def template_back():
    """Turn a template back into a guest and start it, in a storage with files and in one with ZFS."""
    print(node("modprobe zfs; truncate -s 6G /root/z.img; zpool create -f labz /root/z.img; pvesm add zfspool labz --pool labz --content images,rootdir; zpool status labz | head -5", check=False))
    role("Back", "VM.Audit VM.PowerMgmt VM.Allocate VM.Config.Options VM.Console " + AGENT)
    role("BackDisk", "VM.Audit VM.PowerMgmt VM.Allocate VM.Config.Options VM.Config.Disk VM.Console " + AGENT)
    turned, moved = "turn it back into a normal guest, start it and ", "turn it back into a normal guest, move its disk"

    def make(storage):
        print(node(f"qm clone 102 370 --full 1 --name tpl --storage {storage}; qm set 370 --delete ide2; qm template 370; pct stop 200; "
                   f"pct clone 200 371 --full 1 --hostname tplc --storage {storage}; pct template 371; pct start 200; qm config 370; pct config 371", check=False)[-900:])
        settle()

    def back(c, storage, fine, move=None):
        for kind, number in (("qemu", 370), ("lxc", 371)):
            base = f"/nodes/pve/{kind}/{number}"
            more = {"cmode": "shell"} if kind == "lxc" else {}
            same(f"template on {storage}: {number} is none any more", c("PUT", base + "/config", template=0, **more)[0], 200)
            if move and kind == "qemu":
                same(f"template on {storage}: moves the disk of {number}", c.task("POST", base + "/move_disk", disk="scsi0", storage=move, format="qcow2" if move == "disks" else "raw"), "OK")
            elif move:
                same(f"template on {storage}: moves the disk of {number}", c.task("POST", base + "/move_volume", volume="rootfs", storage=move), "OK")
            same(f"template on {storage}: {number} starts", c.task("POST", base + "/status/start") == "OK", fine)
        if fine:
            same("template: the agent answers", agent_up(370, 400), True)
            same("template: is root in it", "uid=0(root)" in run_in(c, 370), True)
            shown = c.shell("/nodes/pve/lxc/371", [("\n", 5), ("id\n", 4)])
            same("template: is root in the container", "uid=0(root)" in shown, True)

    gone = "qm stop 370; pct stop 371; chattr -i /srv/disks/images/37*/*; qm destroy 370 --purge 1; pct destroy 371 --purge 1"
    for storage in ("disks", "labz"):
        make(storage)
        if storage == "labz":  # it does not see what kind of storage this is
            hidden = look(*user("backblind", ("/vms/370", "Back"), ("/vms/371", "Back")))
            for number, able in ((370, "ZFS or Ceph RBD"), (371, "ZFS")):
                same(f"template on a hidden storage: {number}: claimed", ([how.startswith(turned) for how in ways(hidden, number)],
                     f"if the storage labz, which it may not list, is one with {able}" in conditions(hidden, number)), ([True], True))
        me = user("back", ("/vms/370", "Back"), ("/vms/371", "Back"), ("/storage", "PVEAuditor"))
        r, c = look(*me), Client(*me)
        fine = storage == "labz"
        same(f"template on {storage}: claimed", [[how.startswith(turned) for how in ways(r, n)] for n in (370, 371)], [[True]] * 2 if fine else [[], []])
        same(f"template on {storage}: without a condition for the storage", "storage" in conditions(r, 370) + conditions(r, 371), False)
        back(c, storage, fine)
        node(gone, check=False)
    # A copy of a disk that is read-only is not.
    make("disks")
    me = user("back", ("/vms/370", "BackDisk"), ("/vms/371", "BackDisk"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    same("template: claimed with a move", [[how.startswith(moved) for how in ways(r, n)] for n in (370, 371)], [[True]] * 2)
    back(c, "disks, moved to ZFS", True, "labz")
    node(gone, check=False)
    # A folder on another server cannot keep root from writing.
    print(node("apt-get install -qy nfs-kernel-server >/dev/null 2>&1; mkdir -p /srv/nfs; echo '/srv/nfs 127.0.0.1(rw,no_root_squash,no_subtree_check,insecure)' > /etc/exports; exportfs -ra; systemctl restart nfs-server; "
               "pvesm add nfs labn --server 127.0.0.1 --export /srv/nfs --content images,rootdir; sleep 5; pvesm status", check=False)[-900:])
    if "active" in node("pvesm status --storage labn | grep labn", check=False):
        make("labn")
        me = user("back", ("/vms/370", "Back"), ("/vms/371", "Back"), ("/storage", "PVEAuditor"))
        r, c = look(*me), Client(*me)
        print("    claimed on a folder of a server:", [(ways(r, n), conditions(r, n)) for n in (370, 371)])
        print(node("ls -la /srv/nfs/images/37*; lsattr /srv/nfs/images/37*/*", check=False))
        same("template on NFS: has a condition", "if the storage labn lets root write to the disk of a template" in conditions(r, 370), True)
        for kind, number in (("qemu", 370), ("lxc", 371)):
            base = f"/nodes/pve/{kind}/{number}"
            print("   ", c("PUT", base + "/config", template=0)[0], "starts:", c.task("POST", base + "/status/start"))
        print("    the agent answers:", agent_up(370, 300))
        node("chattr -i /srv/nfs/images/37*/*; " + gone, check=False)
    node("pvesm remove labn; umount /mnt/pve/labn; systemctl stop nfs-server; rm -rf /srv/nfs; pvesm remove labz; zpool destroy labz; rm -f /root/z.img; pveum user delete back@pve; pveum user delete backblind@pve", check=False)


def own_entry():
    """An entry of its own gives it less than those above, and it may remove it."""
    role("Less", "VM.Audit VM.Allocate")
    role("More", f"VM.Audit VM.Allocate {AGENT}")
    run = "run commands or set a password as root or SYSTEM with the guest agent"
    me = user("lesser", ("/access", "PVEAuditor"), ("/vms", "More"), ("/vms/100", "Less"), ("/vms/102", "PVEVMUser"))
    r, c = look(*me), Client(*me)
    same("own entry: claimed", ways(r, 100), [f"remove the permissions of lesser@pve on /vms/100 and {run}"])
    same("own entry: not where it holds less", any("remove the permissions" in how for how in ways(r, 102)), False)
    same("own entry: not yet", "uid=0(root)" in run_in(c, 100), False)
    same("own entry: may not give itself more", c("PUT", "/access/acl", path="/vms/100", roles="Administrator", users="lesser@pve")[0] == 200, False)
    same("own entry: removes it", c("PUT", "/access/acl", path="/vms/100", roles="Less", users="lesser@pve", delete=1)[0], 200)
    same("own entry: is root", "uid=0(root)" in run_in(c, 100), True)
    same("own entry: cannot remove the other one", c("PUT", "/access/acl", path="/vms/102", roles="PVEVMUser", users="lesser@pve", delete=1)[0], 403)
    node("pveum user delete lesser@pve", check=False)


def locked_guest():
    """A guest with a lock: nobody but root changes, copies, starts or stops it."""
    role("Opens", "VM.Audit VM.PowerMgmt VM.Console VM.Config.Options VM.Clone VM.Backup")
    me = user("waiter", ("/vms/200", "Opens"), ("/vms/100", "PVEVMAdmin"), ("/storage", "PVEDatastoreUser"))
    node("pct set 200 --lock backup; qm set 100 --lock backup")
    settle()
    r, c = look(*me), Client(*me)
    gone = "once it is not locked any more (backup)"
    print("    claimed:", [(ways(r, n), conditions(r, n)) for n in (100, 200)])
    only = [w.get("only", "") for g in r["guests"] if g["id"] == 200 for w in g["ways"]]
    same("locked: every way into the container waits", (bool(only), all(gone in text for text in only)), (True, True))
    same("locked: the agent does not wait", [gone in w.get("only", "") for g in r["guests"] if g["id"] == 100 for w in g["ways"] if "agent" in w["how"] and "restart" not in w["how"]], [False])
    same("locked: not changed", c("PUT", "/nodes/pve/lxc/200/config", cmode="shell")[0] == 200, False)
    same("locked: not stopped", c.task("POST", "/nodes/pve/lxc/200/status/stop") == "OK", False)
    same("locked: no backup", c.task("POST", "/nodes/pve/vzdump", vmid=200, storage="nightly") == "OK", False)
    same("locked: the agent still runs commands", "uid=0(root)" in run_in(c, 100), True)
    node("pct unlock 200; qm unlock 100; pveum user delete waiter@pve", check=False)


def started_by_a_restore():
    """Version 8: start a guest that is off by restoring its own backup over it."""
    node("qm stop 101; pct stop 201; pct set 201 --cmode shell; qm set 101 --agent 1", check=False)
    settle()
    role("Copier", f"VM.Audit VM.Backup VM.Console {AGENT}")
    me = user("overself", ("/vms/101", "Copier"), ("/vms/201", "Copier"), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    for kind, number, key in (("qemu", 101, "archive"), ("lxc", 201, "ostemplate")):
        want = "back it up, restore it over itself and open that"
        same(f"start by a restore: {number}: claimed", want in ways(r, number), not NINE)
        same(f"start by a restore: {number}: may not start it", c("POST", f"/nodes/pve/{kind}/{number}/status/start")[0], 403)
        same(f"start by a restore: {number}: backs it up", c.task("POST", "/nodes/pve/vzdump", vmid=number, storage="nightly", mode="stop"), "OK")
        more = {"restore": 1} if kind == "lxc" else {}
        done = c.task("POST", f"/nodes/pve/{kind}", vmid=number, force=1, start=1, storage="disks", **{key: newest_backup(c, number)}, **more)
        print("    restores it over itself:", done)
        time.sleep(15)
        runs = "running" in node(f"{'pct' if kind == 'lxc' else 'qm'} status {number}", check=False)
        same(f"start by a restore: {number}: runs", runs, not NINE)
        if runs and kind == "lxc":
            same("start by a restore: is root", "uid=0(root)" in c.shell("/nodes/pve/lxc/201", [("\n", 5), ("id\n", 4)]), True)
        elif runs:
            same("start by a restore: the agent answers", agent_up(101, 600), True)
            same("start by a restore: is root", "uid=0(root)" in run_in(c, 101), True)
    node("qm stop 101; qm set 101 --delete agent; pct stop 201; pct set 201 --delete cmode; pct start 201; pveum user delete overself@pve", check=False)


def older_settings_of_itself():
    """A guest that is restored over itself gets the settings back that it had in the backup."""
    node("qm stop 101; qm set 101 --agent 1; for f in $(pvesm list nightly --vmid 101 | awk 'NR>1{print $1}'); do pvesm free $f; done; "
         "vzdump 101 --storage nightly --compress zstd --mode stop; qm set 101 --delete agent; qm start 101", check=False)
    settle()
    role("Renews", f"VM.Audit VM.Backup VM.PowerMgmt {AGENT}")
    me = user("renews", ("/vms/101", "Renews"), ("/storage/disks", "PVEDatastoreUser"), ("/storage/nightly", "PVEDatastoreUser"), ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    want = "restore its backup over itself, which deletes everything newer than the backup, and open that"
    same("settings of itself: claimed", (ways(r, 101), conditions(r, 101)), ([want], "if the agent runs in the guest and allows it"))
    same("settings of itself: no agent now", c("POST", "/nodes/pve/qemu/101/agent/exec", command="id")[0] == 200, False)
    same("settings of itself: may not switch it on", c("PUT", "/nodes/pve/qemu/101/config", agent=1)[0], 403)
    same("settings of itself: stops it", c.task("POST", "/nodes/pve/qemu/101/status/stop"), "OK")
    same("settings of itself: restores it", c.task("POST", "/nodes/pve/qemu", vmid=101, force=1, storage="disks", archive=newest_backup(c, 101)), "OK")
    same("settings of itself: the agent is on", str(c("GET", "/nodes/pve/qemu/101/config")[1].get("agent")), "1")
    same("settings of itself: starts it", c.task("POST", "/nodes/pve/qemu/101/status/start"), "OK")
    same("settings of itself: the agent answers", agent_up(101, 600), True)
    same("settings of itself: is root in it", "uid=0(root)" in run_in(c, 101), True)
    # The same rights, but the backup has no agent either
    node("qm stop 101; qm set 101 --delete agent; for f in $(pvesm list nightly --vmid 101 | awk 'NR>1{print $1}'); do pvesm free $f; done; "
         "vzdump 101 --storage nightly --compress zstd --mode stop", check=False)
    same("settings of itself: not with a backup without them", ways(look(*me), 101), [])
    node("pveum user delete renews@pve", check=False)


def own_disk_image():
    """Start a guest from an uploaded disk image, which opens the disk by itself. It may not change the CD drive."""
    subprocess.run(["bash", "lab/vm.sh", "run", "bash -s"], input=OWN_CD, text=True, check=True, timeout=600)
    node("mkdir -p /var/lib/vz/import; cp /var/lib/vz/template/iso/own.iso /var/lib/vz/import/own.raw; pvesm set local --content iso,vztmpl,backup,snippets,import; qm stop 101; "
         "qm set 101 --delete agent", check=False)
    settle()
    role("NoCdVm", "VM.Audit VM.PowerMgmt VM.Config.Disk")
    role("CdMaker", "Datastore.AllocateTemplate Datastore.Audit")
    me = user("ownimage", ("/vms/101", "NoCdVm"), ("/storage/local", "CdMaker"), ("/storage/disks", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    print("    claimed:", ways(r, 101), conditions(r, 101))
    same("own image: claimed", any("disk image" in how for how in ways(r, 101)), True)
    base = "/nodes/pve/qemu/101"
    print("    uploads one:", upload(c, "local", "tiny.raw", b"x" * 4096, "import"))
    print("    takes it:", c("PUT", base + "/config", scsi3="disks:0,import-from=local:import/own.raw"))
    for _ in range(60):
        if "scsi3" in node("qm config 101 | grep -v ^lock", check=False) and "lock" not in node("qm config 101"):
            break
        time.sleep(3)
    print("    order:", c("PUT", base + "/config", boot="order=scsi3;scsi0"))
    print("    starts:", c.task("POST", base + "/status/start"))
    end = time.time() + 600
    while "stopped" not in node("qm status 101") and time.time() < end:
        time.sleep(10)
    same("own image: was root on the disk", "uid=0(root)" in node(READ_DISK, check=False), True)
    node("qm stop 101; qm set 101 --boot order=scsi0 --delete scsi3; qm set 101 --delete unused0; rm -f /var/lib/vz/import/tiny.raw; pveum user delete ownimage@pve", check=False)


def scheduled_backups():
    """Get at a guest with a backup job, which runs as root and asks for no right on the guest."""
    node("pvesh create /pools --poolid farm 2>/dev/null; pveum acl delete / --users jobber@pve --roles OnlyModify 2>/dev/null; true", check=False)
    settle()
    role("OnlyModify", "Sys.Modify")
    role("Look", "VM.Audit")
    role("Opens", f"VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options {AGENT}")
    me = user("jobber", ("/vms/102", "Look"), ("/pool/farm", "Opens"), ("/storage/nightly", "PVEDatastoreAdmin"), ("/storage/disks", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork", "PVESDNUser"))
    c = Client(*me)
    job = {"id": "labjob", "schedule": "*:0/1", "vmid": 102, "storage": "nightly", "mode": "snapshot", "enabled": 1}
    same("job: not without Sys.Modify", c("POST", "/cluster/backup", **job)[0], 403)
    before = {f["volid"] for f in c("GET", "/nodes/pve/storage/nightly/content", content="backup", vmid=102)[1]}
    node("pveum acl modify / --users jobber@pve --roles OnlyModify --propagate 0")
    r = look(*me)
    print("    claimed:", ways(r, 102), conditions(r, 102))
    same("job: claimed", "back it up with a scheduled job, restore it as a new guest in the pool farm and open that" in ways(r, 102), True)
    print("    direct backup:", str(c("POST", "/nodes/pve/vzdump", vmid=102, storage="nightly"))[:200])
    print("    other storage:", str(c("POST", "/cluster/backup", **{**job, "storage": "disks"}))[:200])
    same("job: makes one", c("POST", "/cluster/backup", **job)[0], 200)
    new, end = set(), time.time() + 400
    while not new and time.time() < end:
        time.sleep(15)
        files = c("GET", "/nodes/pve/storage/nightly/content", content="backup", vmid=102)[1]
        new = {f["volid"] for f in files} - before
    c("DELETE", "/cluster/backup/labjob")
    time.sleep(60)
    same("job: there is a backup", bool(new), True)
    print(node("pvesh get /nodes/pve/tasks --limit 4 --output-format json | cut -c1-900", check=False))
    if new:
        done = c.task("POST", "/nodes/pve/qemu", vmid=920, archive=min(new), storage="disks", pool="farm", unique=1)
        same("job: restores it", done, "OK")
        same("job: starts it", c.task("POST", "/nodes/pve/qemu/920/status/start"), "OK")
        same("job: agent is up", agent_up(920, 400), True)
        same("job: is root in the copy", "uid=0(root)" in run_in(c, 920), True)
    node("qm stop 920; qm destroy 920 --purge 1; pveum user delete jobber@pve", check=False)


def what_the_agent_allows():
    """The agent says itself which commands it allows."""
    role("Asks", f"VM.Audit {AGENT}")
    me = user("asker", ("/vms/100", "Asks"))
    c = Client(*me)
    base = "/nodes/pve/qemu/100/agent"
    run = "run commands or set a password as root or SYSTEM with the guest agent"
    r = look(*me)
    same("agent: allows all", (ways(r, 100), conditions(r, 100)), ([run], ""))
    same("agent: is root", "uid=0(root)" in run_in(c, 100), True)
    # The way that Red Hat Enterprise Linux sets it up
    writes, sets = "write any file as root or SYSTEM with the guest agent", "set a password for root or an administrator with the guest agent"
    login = "if it accepts a login with a password"
    listed = "guest-file-open,guest-file-close,guest-file-read,guest-file-write,guest-file-seek,guest-file-flush,guest-exec,guest-exec-status"
    print(in_guest(100, "ls /etc/conf.d/qemu-guest-agent /etc/qemu; qemu-ga --help | grep -iE \"block|allow\"; grep -v ^# /etc/conf.d/qemu-guest-agent; ps | grep qemu-ga"))
    for commands, want, only in (
            (listed, [sets], login),
            ("guest-exec", [writes, sets], " / " + login),
            ("guest-exec,guest-set-user-password", [writes], ""),
            ("guest-exec,guest-set-user-password,guest-file-close", ["read any file with the guest agent"], ""),
            ("guest-set-user-password", ["run commands as root or SYSTEM with the guest agent"], "")):
        node("qm guest exec 100 -- sh -c 'mkdir -p /etc/qemu; printf \"[general]\\nblock-rpcs=" + commands + "\\nblacklist=" + commands
             + "\\n\" > /etc/qemu/qemu-ga.conf; (sleep 3; rc-service qemu-guest-agent restart) >/dev/null 2>&1 &'", check=False)
        time.sleep(12)
        r = look(*me)
        same(f"agent: without {commands[:24]}", (ways(r, 100), conditions(r, 100)), (want, only))
        same("agent: may run commands", c("POST", base + "/exec", command="id")[0] == 200, "guest-exec" not in commands)
        same("agent: may set a password", c("POST", base + "/set-user-password", username="root", password="set-by-lab")[0] == 200, "password" not in commands)
        same("agent: may write files", c("POST", base + "/file-write", file="/etc/by-lab", content="x")[0] == 200, "file-write" not in commands and "file-close" not in commands)
        status, data = c("GET", base + "/file-read", file="/etc/shadow")
        same("agent: may read files", status == 200 and "root:" in str(data), "file-read" not in commands)
        # Back to an agent that allows all, with what is left
        if "guest-exec" not in commands:
            node("qm guest exec 100 -- sh -c 'rm /etc/qemu/qemu-ga.conf; (sleep 3; rc-service qemu-guest-agent restart) >/dev/null 2>&1 &'", check=False)
            time.sleep(12)
        else:
            node("qm stop 100; losetup -D; modprobe nbd max_part=8; f=$(pvesm path $(qm config 100 | sed -n 's/^scsi0: \\([^,]*\\).*/\\1/p')); qemu-nbd --connect=/dev/nbd2 $f; sleep 2; "
                 "for p in /dev/nbd2 /dev/nbd2p*; do mount $p /mnt 2>/dev/null && { rm -f /mnt/etc/qemu/qemu-ga.conf; umount /mnt; }; done; qemu-nbd --disconnect /dev/nbd2; sleep 1; qm start 100", check=False)
            same("agent: is up again", agent_up(100), True)
    # Nobody answers
    node("qm guest exec 100 -- sh -c '(sleep 2; rc-service qemu-guest-agent stop) >/dev/null 2>&1 &'", check=False)
    time.sleep(10)
    began = time.time()
    r = look(*me)
    print("    it took", round(time.time() - began, 1), "seconds")
    same("agent: does not answer", (ways(r, 100), "which it does not now" in conditions(r, 100)), ([run], True))
    node("qm stop 100; qm start 100; pveum user delete asker@pve", check=False)
    same("agent: guest 100 is up again", agent_up(100), True)


def code_of(key):
    """The code that an authenticator app shows now."""
    mac = hmac.new(base64.b32decode(key), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7FFFFFFF) % 10**6:06}"


def with_code(user, password, key):
    """Log in with a second factor. Returns a client, or what the server said."""
    nobody = Client.__new__(Client)
    nobody.user, nobody.head = user, {}
    status, data = nobody("POST", "/access/ticket", username=user, password=password)
    if status != 200:
        return f"{status} {data}"[:150]
    if not data.get("NeedTFA") and "!tfa!" not in data["ticket"]:
        return "no second factor asked for"
    status, data = nobody("POST", "/access/ticket", username=user, password="totp:" + code_of(key), tfa_challenge=data["ticket"])
    if status != 200:
        return f"{status} {data}"[:150]
    nobody.head = {"Cookie": "PVEAuthCookie=" + urllib.parse.quote(data["ticket"], safe=""), "CSRFPreventionToken": data["CSRFPreventionToken"]}
    return nobody


def realm_with_second_factor():
    """The realm pve asks for a second factor: give one to another user, and to a new one."""
    node("pveum group add chiefs; pveum acl modify / --groups chiefs --roles Administrator", check=False)
    chief = user("chief", groups="chiefs")
    keys = [base64.b32encode(os.urandom(20)).decode() for _ in range(3)]
    short = [base64.b32encode(os.urandom(10)).decode() for _ in range(3)]  # the older format, for a new user
    uri = "otpauth://totp/lab:chief?secret={}&digits=6&period=30&algorithm=SHA1&issuer=lab"
    me = user("keys", ("/access/groups/chiefs", "PVEUserAdmin"), ("/access/realm/pve", "PVEUserAdmin"), ("/access", "PVEAuditor"))
    c = Client(*me)
    api = quenvelt.Api(HOST, PORT, True)
    api.login(*me, None)

    def claimed():
        r = quenvelt.examine(api, me[0])
        print("    claimed:", full(r), [w.get("only") for w in r["full_control"]])
        return {w["how"]: w.get("only") for w in r["full_control"]}

    node("pveum realm modify pve --tfa type=oath")
    try:
        found = claimed()
        same("strict realm: a new user: claimed", any(how.startswith('create a new user with a second factor in the group "chiefs"') and not only for how, only in found.items()), True)
        if NINE:
            same("strict realm: another user: claimed", {how: only for how, only in found.items() if "chief@pve" in how}, {"add a second factor to chief@pve and set a new password for this user, who can do everything": None})
        same("strict realm: sets a password", c("PUT", "/access/password", userid="chief@pve", password="set-by-keys", confirmation_password=me[1])[0], 200)
        got = with_code("chief@pve", "set-by-keys", keys[0])
        same("strict realm: not without a second factor", isinstance(got, Client), False)
        print("   ", got)
        done = c("POST", "/access/tfa/chief@pve", type="totp", description="mine", totp=uri.format(keys[0]), value=code_of(keys[0]), password=me[1])
        same("strict realm: adds a second factor", done[0], 200)
        time.sleep(31)
        got = with_code("chief@pve", "set-by-keys", keys[0])
        same("strict realm: is the other user", isinstance(got, Client) and admin_now(got), True)
        # It has one now, so there is one to replace.
        if NINE:
            same("strict realm: with one: claimed", [how for how in claimed() if "chief@pve" in how], ["replace the second factor of chief@pve and set a new password for this user, who can do everything"])
        # A new user gets one together with the account, also from a token, which may not add one later.
        for number, who in enumerate((c, Client(*token(me[0], "tok", 0))), 1):
            done = who("POST", "/access/users", userid=f"new{number}@pve", password="set-by-keys", groups="chiefs", keys=short[number])
            same(f"strict realm: new user {number}: makes it", done[0], 200)
            got = with_code(f"new{number}@pve", "set-by-keys", short[number])
            same(f"strict realm: new user {number}: is admin", isinstance(got, Client) and admin_now(got), True)
            if not isinstance(got, Client):
                print("   ", done, got)
        # One that is switched off does not count without such a realm.
        node("pveum realm modify pve --delete tfa")
        for entry in [e for u in c("GET", "/access/tfa")[1] if u["userid"] == "chief@pve" for e in u["entries"]]:
            same("disabled factor: switches it off", c("PUT", f"/access/tfa/chief@pve/{entry['id']}", enable=0, password=me[1])[0], 200)
        print("   ", c("GET", "/access/tfa"))
        try:
            same("disabled factor: logs in without it", admin_now(Client("chief@pve", "set-by-keys")), True)
        except Exception as error:
            same("disabled factor: logs in without it", str(error)[:150], True)
        if NINE:
            same("disabled factor: claimed", [how for how in claimed() if "chief@pve" in how], ["set a new password for chief@pve, who can do everything"])
    finally:
        node("pveum realm modify pve --delete tfa; pveum user delete chief@pve; pveum user delete keys@pve; pveum user delete new1@pve; pveum user delete new2@pve; pveum group delete chiefs", check=False)


def second_factor_of_another():
    """Take away the second factor of an administrator, and log in with a new password."""
    key = base64.b32encode(os.urandom(20)).decode()
    uri = f"otpauth://totp/lab:chief?secret={key}&digits=6&period=30&algorithm=SHA1&issuer=lab"
    code = code_of(key)
    node("pveum group add chiefs", check=False)
    chief = user("chief", ("/", "Administrator"), groups="chiefs")
    node(f"pvesh create /access/tfa/chief@pve --type totp --description lab --totp '{uri}' --value {code}")
    me = user("keys", ("/access/groups/chiefs", "PVEUserAdmin"), ("/access/realm/pve", "PVEUserAdmin"))
    r, c = look(*me), Client(*me)
    want = "remove the second factor of chief@pve and set a new password for this user" if NINE else "make an API token for chief@pve"
    same("second factor of another: claimed", (r["full_control"], r["maybe"]["users"]), ([], ["chief@pve"]))
    me = user("keys", ("/access/groups/chiefs", "PVEUserAdmin"), ("/access/realm/pve", "PVEUserAdmin"), ("/access", "PVEAuditor"))
    r, c = look(*me), Client(*me)
    print("   ", full(r))
    same("second factor of another: claimed with all rights seen", any(want in how for how in full(r)), True)
    entries = [e for u in c("GET", "/access/tfa")[1] if u["userid"] == "chief@pve" for e in u["entries"]]
    same("second factor of another: sets a password", c("PUT", "/access/password", userid="chief@pve", password="set-by-keys", **{"confirmation-password": me[1]})[0], 200)

    def logs_in():
        try:
            return admin_now(Client("chief@pve", "set-by-keys"))
        except Exception as error:
            return str(error)[:120]

    same("second factor of another: is still asked for it", logs_in() is True, False)
    for entry in entries:
        same("second factor of another: removes it", c("DELETE", f"/access/tfa/chief@pve/{entry['id']}", password=me[1])[0], 200)
    same("second factor of another: is admin", logs_in(), True)
    node("pveum user delete chief@pve; pveum user delete keys@pve; pveum group delete chiefs", check=False)




def long_trunk():
    """A clone needs the right on every VLAN of a trunk."""
    node("qm set 101 --net0 virtio,bridge=vmbr0,tag=1,trunks=2-4094")
    role("CtClone", "VM.Audit VM.Clone VM.PowerMgmt")
    role("PoolMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options")
    node("pvesh create /pools --poolid farm 2>/dev/null", check=False)
    net = "/sdn/zones/localnetwork/vmbr0"
    rights = [("/vms/101", "CtClone"), ("/pool/farm", "PoolMaker"), ("/storage/disks", "PVEDatastoreUser"), (net, "PVESDNUser")]
    want = ["clone it as a new guest in the pool farm and open that"]
    unsure = "if no permission takes the right to one of these VLANs of vmbr0 away"
    for sees in (False, True):
        for denied in (False, True):
            me = user("trunks", *rights, *[("/access", "PVEAuditor")] * sees, *[(net + "/25", "NoAccess")] * denied)
            began = time.time()
            r, c = look(*me), Client(*me)
            print("    seconds:", round(time.time() - began, 1))
            what = f"long trunk: {'sees all' if sees else 'does not see all'}, {'denied' if denied else 'fine'}"
            same(f"{what}: claimed", ways(r, 101), [] if sees and denied else want)
            same(f"{what}: says what it does not know", unsure in conditions(r, 101), not sees)
            same(f"{what}: clones", c.task("POST", "/nodes/pve/qemu/101/clone", newid=916, pool="farm", full=1) == "OK", not denied)
            node("qm destroy 916", check=False)
    node("qm set 101 --net0 virtio,bridge=vmbr0; pveum user delete trunks@pve")


def waiting_drive():
    """The agent allows nothing that helps, but a cloud-init drive waits for the next start."""
    node("qm clone 102 380 --full 1 --name waits; qm set 380 --delete ide2,cipassword; qm start 380")
    same("waiting drive: the guest is up", agent_up(380), True)
    names = "guest-exec,guest-set-user-password,guest-file-open"
    node(f"qm guest exec 380 -- sh -c 'mkdir -p /etc/qemu; printf \"[general]\\nblock-rpcs={names}\\nblacklist={names}\\n\" > /etc/qemu/qemu-ga.conf; sync; (sleep 3; rc-service qemu-guest-agent restart) >/dev/null 2>&1 &'", check=False)
    time.sleep(12)
    settle()
    role("Waits", f"VM.Audit VM.PowerMgmt VM.Config.Cloudinit {AGENT}")
    me = user("waits", ("/vms/380", "Waits"))
    same("waiting drive: not without it", ways(look(*me), 380), [])
    node("qm set 380 --ide2 disks:cloudinit")
    print(node("qm pending 380 | grep -E 'ide2|cur'"))
    r, c = look(*me), Client(*me)
    same("waiting drive: claimed", (len(ways(r, 380)), has(r, 380, "cloud-init"), has(r, 380, "restart it")), (1, True, True))
    same("waiting drive: the agent refuses", c("POST", "/nodes/pve/qemu/380/agent/exec", command="id")[0] == 200, False)
    secret = node("openssl passwd -6 -salt labsalt set-by-waits").strip()
    same("waiting drive: sets a password", c("PUT", "/nodes/pve/qemu/380/config", cipassword=secret, ciuser="alpine")[0], 200)
    same("waiting drive: restarts it", (c.task("POST", "/nodes/pve/qemu/380/status/stop"), c.task("POST", "/nodes/pve/qemu/380/status/start")), ("OK", "OK"))
    same("waiting drive: is up again", agent_up(380), True)
    time.sleep(60)
    node("qm stop 380")
    shadow = node("modprobe nbd max_part=8; f=$(pvesm path $(qm config 380 | sed -n 's/^scsi0: \\([^,]*\\).*/\\1/p')); qemu-nbd --read-only -f raw --connect=/dev/nbd3 $f; sleep 3; "
                  "for d in /dev/nbd3 /dev/nbd3p*; do mount -o ro,noload $d /mnt 2>/dev/null || continue; grep ^alpine: /mnt/etc/shadow; umount /mnt; done; qemu-nbd --disconnect /dev/nbd3", check=False)
    same("waiting drive: has the new password", secret in shadow, True)
    node("qm destroy 380 --purge 1; pveum user delete waits@pve", check=False)


def older_settings():
    """A snapshot has the settings of its time, and its clone gets these."""
    node("pvesh create /pools --poolid farm 2>/dev/null; "
         "qm create 381 --memory 256 --kvm 0 --cpu qemu64 --name old --agent 1 --serial0 socket --scsihw virtio-scsi-pci; "
         "f=$(pvesm path $(qm config 102 | sed -n 's/^scsi0: \\([^,]*\\).*/\\1/p')); qm stop 102; qm importdisk 381 $f disks --format qcow2 >/dev/null; "
         "qm set 381 --scsi0 disks:381/vm-381-disk-0.qcow2 --boot order=scsi0; qm snapshot 381 before; qm start 102; "
         "qm set 381 --net0 virtio,bridge=vmbr0 --delete agent", check=False)
    settle()
    print(node("qm config 381; qm config 381 --snapshot before; pvesh create /pools --poolid farm 2>&1 | head -1", check=False))
    role("CloneIt", "VM.Audit VM.Clone")
    role("OpensIt", f"VM.Allocate VM.PowerMgmt {AGENT}")
    me = user("oldset", ("/vms/381", "CloneIt"), ("/pool/farm", "OpensIt"), ("/storage/disks", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    # It has no right on the network that the guest has now, and no agent is switched on now.
    same("older settings: claimed", ways(r, 381), ["clone its snapshot before as a new guest in the pool farm and open that"])
    given = {"newid": 382, "pool": "farm", "full": 1, "storage": "disks"}
    done = c("POST", "/nodes/pve/qemu/381/clone", **given)
    print("   ", done)
    same("older settings: not the guest of now", done[0], 403)
    same("older settings: clones the snapshot", c.task("POST", "/nodes/pve/qemu/381/clone", snapname="before", **given), "OK")
    same("older settings: starts it", c.task("POST", "/nodes/pve/qemu/382/status/start"), "OK")
    same("older settings: the agent answers", agent_up(382, 600), True)
    same("older settings: is root in it", "uid=0(root)" in run_in(c, 382), True)
    node("qm stop 382; qm destroy 382 --purge 1; qm destroy 381 --purge 1; pveum user delete oldset@pve", check=False)
    same("older settings: guest 102 is up again", agent_up(102), True)


def hidden_pool_of_backups():
    """A pool that the account does not see takes away what a group gives on a guest, and so on its backups."""
    role("StepUsers", "User.Modify Realm.AllocateUser")
    role("SeeGuest", "VM.Audit")
    role("BackGuest", "VM.Backup")
    node("pveum group add cclean; pveum group add cin; pvesh create /pools --poolid dark; qm create 383 --memory 64 --scsi0 disks:1; pvesh set /pools --poolid dark --vms 383; "
         "pveum acl modify /vms/383 --groups cin --roles SeeGuest; pveum acl modify /vms/383 --groups cclean --roles BackGuest", check=False)
    node("vzdump 383 --storage nightly --mode stop; sleep 1; vzdump 383 --storage nightly --mode stop")
    settle()
    for hidden in (True, False):
        node(f"pveum acl {'modify' if hidden else 'delete'} /pool/dark --groups cclean --roles NoAccess")
        me = user("cleaner", ("/access", "PVEAuditor"), ("/access/groups/cclean", "StepUsers"), ("/access/groups/cin", "StepUsers"),
                  ("/storage/nightly", "PVEDatastoreAdmin"), groups="cin")
        r, c = look(*me), Client(*me)
        entry = next(b for b in r["backups"] if b["storage"] == "nightly")
        said = [w.get("only") for w in entry["ways"] if "cclean" in w["how"]]
        same(f"hidden pool of backups: {hidden}: says so", ["pool dark" in str(only) for only in said], [hidden])
        spot = "/nodes/pve/storage/nightly/content/" + urllib.parse.quote(newest_backup(c, 383), safe="")
        same(f"hidden pool of backups: {hidden}: not yet", c.task("DELETE", spot) == "OK", False)
        same(f"hidden pool of backups: {hidden}: joins", c("PUT", "/access/users/cleaner@pve", groups="cclean", append=1)[0], 200)
        done = c.task("DELETE", spot)
        print("   ", done)
        same(f"hidden pool of backups: {hidden}: deletes it", done == "OK", not hidden)
    node("for f in $(pvesm list nightly --vmid 383 | awk 'NR>1{print $1}'); do pvesm free $f; done; pvesh set /pools --poolid dark --vms 383 --delete 1; pvesh delete /pools --poolid dark; qm destroy 383; "
         "for g in cclean cin; do pveum group delete $g; done; pveum user delete cleaner@pve", check=False)


def replaced_devices():
    """A USB stick of the node, as home automation uses it, keeps others from the copy, but not from a restore."""
    role("Copier", "VM.Audit VM.Backup VM.Clone")
    role("StickMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options VM.Config.HWType")
    node("pvesh create /pools --poolid farm 2>/dev/null; qm stop 101; qm set 101 --usb0 host=1234:5678 --rng0 source=/dev/hwrng", check=False)
    settle()
    me = user("sticky", ("/vms/101", "Copier"), ("/pool/farm", "StickMaker"), ("/storage", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("devices: claimed", best(r, 101)[0], "back it up, restore it with rng0=/dev/urandom and usb0=spice as a new guest in the pool farm and open that")
    same("devices: no clone", c.task("POST", "/nodes/pve/qemu/101/clone", newid=932, pool="farm", full=1) == "OK", False)
    node("qm destroy 932", check=False)
    same("devices: backup", c.task("POST", "/nodes/pve/vzdump", vmid=101, storage="nightly", mode="stop"), "OK")
    again = {"archive": newest_backup(c, 101), "storage": "disks", "pool": "farm", "unique": 1}
    for more in ({}, {"usb0": "spice"}, {"rng0": "/dev/urandom"}):
        same(f"devices: not with {more}", c.task("POST", "/nodes/pve/qemu", vmid=932, **more, **again) == "OK", False)
        node("qm destroy 932", check=False)
    same("devices: restores it", c.task("POST", "/nodes/pve/qemu", vmid=932, usb0="spice", rng0="/dev/urandom", **again), "OK")
    same("devices: starts it", c.task("POST", "/nodes/pve/qemu/932/status/start"), "OK")
    same("devices: has a console", c("POST", "/nodes/pve/qemu/932/termproxy")[0], 200)
    node("qm stop 932; qm destroy 932; qm set 101 --delete usb0,rng0")


def target_that_runs():
    """A restore over a guest that runs. On version 8, the right to stop it is not always needed."""
    node("qm create 206 --name busy --memory 256 --kvm 0 --cpu qemu64 --serial0 socket; qm start 206; "
         "vzdump 101 --storage nightly --compress zstd --mode stop")  # the newest one may have a device of the node
    settle()
    role("Owner", "VM.Audit VM.Allocate VM.Console VM.Config.Options VM.Config.Network VM.Config.Cloudinit")
    me = user("owner", ("/vms/206", "Owner"), ("/storage", "PVEDatastoreAdmin"), ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    over = "restore its backup over guest 206, which is then lost, and open that"
    step = next(g["ways"] for g in r["guests"] if g["id"] == 101)
    same("runs: claimed on 8 only", [w["how"] for w in step], [] if NINE else [over])
    if not NINE:
        same("runs: with a condition", step[0]["only"].startswith("once somebody stops 206"), True)
    given = {"archive": newest_backup(c, 101), "storage": "disks", "net0": "virtio,bridge=vmbr0", "force": 1, "start": 1}
    same("runs: not while it runs", c.task("POST", "/nodes/pve/qemu", vmid=206, **given) == "OK", False)
    same("runs: may not stop it", c("POST", "/nodes/pve/qemu/206/status/stop")[0], 403)
    node("qm stop 206")
    if not NINE:
        same("runs: restores and starts it", c.task("POST", "/nodes/pve/qemu", vmid=206, **given), "OK")
        same("runs: has a console", c("POST", "/nodes/pve/qemu/206/termproxy")[0], 200)
    node("qm stop 206; qm destroy 206", check=False)


def later():
    """Cloud-init works without the right to restart the guest, but only once somebody does it, or a backup does."""
    role("CloudOnly", "VM.Audit VM.Config.Cloudinit VM.Backup")
    me = user("cloudy", ("/vms/102", "CloudOnly"), ("/storage/nightly", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    step = r["guests"][0]["ways"]
    same("later: claimed", [(w["how"], w.get("only")) for w in step], [("set a new password or SSH key with cloud-init and restart it with a backup", CLOUD)])
    before = node("qm guest exec 102 -- grep ^alpine: /etc/shadow")
    same("later: sets a password", c("PUT", "/nodes/pve/qemu/102/config", cipassword="later-password")[0], 200)
    same("later: may not restart it", c("POST", "/nodes/pve/qemu/102/status/stop")[0], 403)
    same("later: a backup restarts it", c.task("POST", "/nodes/pve/vzdump", vmid=102, storage="nightly", mode="stop"), "OK")
    same("later: guest is back", agent_up(102), True)
    after, end = before, time.time() + 600
    while after == before and time.time() < end:
        time.sleep(10)
        after = node("qm guest exec 102 -- grep ^alpine: /etc/shadow", check=False) or before
    same("later: the password in the guest changed", after != before, True)


def snapshots():
    """The clone of a container that runs, from a snapshot that somebody made, on two kinds of storage."""
    role("CtClone2", "VM.Audit VM.Clone")
    role("PoolMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Options")
    print(node("pvesh create /pools --poolid farm 2>/dev/null; truncate -s 3G /srv/thin.img /srv/zfs.img; loop=$(losetup -f --show /srv/thin.img); "
               "pvcreate -f $loop && vgcreate labthin $loop && lvcreate -L 2G -T labthin/pool && pvesm add lvmthin thin --vgname labthin --thinpool pool --content rootdir,images; "
               "modprobe zfs; zpool create -f labzfs /srv/zfs.img && pvesm add zfspool tank --pool labzfs --content rootdir,images; "
               "pct stop 200; for p in '940 thin' '941 tank'; do set -- $p; pct clone 200 $1 --full 1 --storage $2 --hostname snap$1; pct start $1; pct snapshot $1 before; done; "
               "pct start 200; pct list; pvesm status", check=False))
    settle()
    for number, storage in ((940, "thin"), (941, "tank")):
        me = user("snapper", (f"/vms/{number}", "CtClone2"), ("/pool/farm", "PoolMaker"), ("/storage/disks", "PVEDatastoreUser"),
                  ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
        r, c = look(*me), Client(*me)
        step = next(g["ways"] for g in r["guests"] if g["id"] == number)
        same(f"snapshot on {storage}: claimed", [(w["how"], w["only"]) for w in step],
             [("clone its snapshot before as a new guest in the pool farm and open that", "if its storage can copy a snapshot and " + FARM)])
        given = {"newid": 942, "pool": "farm", "full": 1, "storage": "disks"}
        same(f"snapshot on {storage}: not without it", c.task("POST", f"/nodes/pve/lxc/{number}/clone", **given) == "OK", False)
        node("pct destroy 942", check=False)
        done = c.task("POST", f"/nodes/pve/lxc/{number}/clone", snapname="before", **given)
        same(f"snapshot on {storage}: clones it", done, "OK")
        if done == "OK":
            same("snapshot: switches the console", c("PUT", "/nodes/pve/lxc/942/config", cmode="shell")[0], 200)
            same("snapshot: is root in the clone", open_copy("snapshot", c, 942), True)
        node(f"pct stop 942; pct destroy 942; pct stop {number}; pct destroy {number}", check=False)
    node("pvesm remove thin; pvesm remove tank; zpool destroy labzfs; vgremove -fy labthin; losetup -D; rm -f /srv/thin.img /srv/zfs.img", check=False)


def kinds_of_disks():
    """Take a snapshot of every kind of disk, and clone a guest from it, on every kind of storage."""
    print(node("truncate -s 4G /srv/kinds-1.img /srv/kinds-2.img /srv/kinds-3.img /srv/kinds-4.img; "
               "one=$(losetup -f --show /srv/kinds-1.img); vgcreate labthin $one && lvcreate -L 3G -T labthin/pool && "
               "pvesm add lvmthin thin --vgname labthin --thinpool pool --content rootdir,images; "
               "two=$(losetup -f --show /srv/kinds-2.img); vgcreate labthick $two && pvesm add lvm thick --vgname labthick --content rootdir,images"
               + (" --snapshot-as-volume-chain 1" if NINE else "") + "; "
               "modprobe zfs; zpool create -f labzfs /srv/kinds-3.img && pvesm add zfspool tank --pool labzfs --content rootdir,images --sparse 1; "
               "which mkfs.btrfs || apt-get install -qy btrfs-progs 2>&1 | tail -2; mkfs.btrfs -f /srv/kinds-4.img && mkdir -p /mnt/tree && mount -o loop /srv/kinds-4.img /mnt/tree && "
               "pvesm add btrfs tree --path /mnt/tree --is_mountpoint 1 --content rootdir,images; pvesm status 2>&1", check=False))
    root_ = Client(*ROOT)
    stores = {s["storage"]: {**s, "content": set(s["content"].split(","))} for s in root_("GET", "/nodes/pve/storage")[1]}
    says = object.__new__(quenvelt.Guests)
    says.storages, says.release = stores, lambda _: (9, 3) if NINE else (8, 4)

    def agrees_with(what, answer, works):
        print("   ", what, "| the program says", answer, "| works", works)
        same(f"kinds: {what}", answer if answer in (None, False) else "unsure", None if works else False)

    machines = [("disks", kind) for kind in ("raw", "qcow2", "vmdk")] + [("thin", "raw"), ("thick", "raw"), ("tank", "raw")]
    machines += [("thick", "qcow2")] * NINE + [("tree", kind) for kind in ("raw", "qcow2", "vmdk")]
    for storage, kind in machines:
        for drive in ("", "disks", "thin", "tank"):
            if storage not in stores or drive and (storage, kind) not in (("thin", "raw"), ("disks", "qcow2")):
                continue
            node("qm destroy 961 --purge 1; qm destroy 960 --purge 1", check=False)
            made = node(f"qm create 960 --name kinds --memory 256 --scsi0 {storage}:1,format={kind} 2>&1 && echo MADE", check=False)
            if drive:
                made = node(f"qm set 960 --ide2 {drive}:cloudinit 2>&1 && echo MADE", check=False)
            if "MADE" not in made:
                print("    not made:", storage, kind, drive, made[-300:])
                continue
            config, what = root_("GET", "/nodes/pve/qemu/960/config")[1], f"machine {storage} {kind}" + (f", cloud-init on {drive}" if drive else "")
            takes = "TAKEN" in node("qm snapshot 960 before 2>&1 && echo TAKEN", check=False)
            agrees_with(f"{what}: snapshot", says.takes_snapshots("qemu", "pve", config), takes)
            if takes:
                out = node("qm clone 960 961 --snapname before --full 1 --storage disks 2>&1 && echo CLONED", check=False)
                agrees_with(f"{what}: clone of it", says.copies_snapshots("qemu", "pve", config), "CLONED" in out)
                if "CLONED" not in out:
                    print("     ", out[-300:])
    node("qm destroy 961 --purge 1; qm destroy 960 --purge 1; pct stop 200", check=False)
    # quenvelt says of a container only if a clone of the snapshot works, together with taking one.
    for storage in ("disks", "thin", "thick", "tank", "tree"):
        if storage not in stores:
            continue
        node(f"pct destroy 963; pct destroy 962; pct clone 200 962 --full 1 --storage {storage} --hostname kinds", check=False)
        status, config = root_("GET", "/nodes/pve/lxc/962/config")
        if status != 200:
            print("    not made:", storage)
            continue
        takes = "TAKEN" in node("pct snapshot 962 before 2>&1 && echo TAKEN", check=False)
        agrees_with(f"container on {storage}: snapshot", says.takes_snapshots("lxc", "pve", config), takes)
        if takes:
            out = node("pct clone 962 963 --snapname before --full 1 --storage disks 2>&1 && echo CLONED", check=False)
            agrees_with(f"container on {storage}: clone of it", says.copies_snapshots("lxc", "pve", config), "CLONED" in out)
            if "CLONED" not in out:
                print("     ", out[-300:])
    node("pct destroy 963; pct destroy 962; pct start 200; for s in thin thick tank tree; do pvesm remove $s; done; umount /mnt/tree; "
         "zpool destroy labzfs; vgremove -fy labthin labthick; losetup -D; rm -f /srv/kinds-*.img", check=False)
    settle()


def small_rules():
    """Rules of the server that only a few results rely on."""
    # A folder with zeros in front: the server asks for the right on this path as it is written.
    print(node("d=$(dirname $(dirname $(pvesm path disks:100/x.raw))); mkdir -p $d/00944 $d/944; "
               "for i in 00944 944; do qemu-img create -f raw $d/$i/vm-944-disk-7.raw 8M; done; ls -R $d/00944 $d/944", check=False)[-300:])
    role("NewVm", "VM.Audit VM.Allocate VM.Config.Disk VM.Config.HWType VM.Config.CPU VM.Config.Memory VM.Config.Options VM.Config.Network")
    role("OnlyClone", "VM.Audit VM.Clone")
    me = user("zeros", ("/vms/945", "NewVm"), ("/vms/944", "OnlyClone"), ("/storage/disks", "PVEDatastoreUser"))
    c = Client(*me)
    for above in (False, True):
        for folder in ("944", "00944"):
            # The end of a guest also takes the entries for it away.
            node("pveum acl modify /vms/945 --users zeros@pve --roles NewVm" + ("; pveum acl modify /vms --users zeros@pve --roles OnlyClone" if above else ""))
            done = c.task("POST", "/nodes/pve/qemu", vmid=945, scsi0=f"disks:0,import-from=disks:{folder}/vm-944-disk-7.raw")
            print("   ", folder, above, done)
            same(f"zeros: copies from {folder}{', with the right on /vms' * above}", done == "OK", above or folder == "944")
            same(f"zeros: {folder}: refused for the right", f"/vms/{folder}, VM.Clone" in done, not (above or folder == "944"))
            node("qm destroy 945 --purge 1", check=False)
    node("d=$(dirname $(dirname $(pvesm path disks:100/x.raw))); rm -f $d/00944/vm-944-disk-7.raw $d/944/vm-944-disk-7.raw; rmdir $d/00944 $d/944", check=False)

    # What changes at once in a virtual machine that runs, and what waits
    at_once = {"ciuser": "lab", "cipassword": "lab-secret", "ipconfig0": "ip=dhcp", "searchdomain": "lab.test"}
    waits = {"vga": "std", "boot": "order=scsi0;ide2", "agent": "enabled=0"}
    root_ = Client(*ROOT)
    before = root_("GET", "/nodes/pve/qemu/102/config")[1]
    same("at once: 102 runs", "running" in node("qm status 102"), True)
    for name, value in {**at_once, **waits}.items():
        same(f"at once: sets {name}", root_("PUT", "/nodes/pve/qemu/102/config", **{name: value})[0], 200)
        entry = next((e for e in root_("GET", "/nodes/pve/qemu/102/pending")[1] if e["key"] == name), {})
        same(f"at once: {name} waits", "pending" in entry, name in waits)
        old = before.get(name)
        if name in waits:
            root_("PUT", "/nodes/pve/qemu/102/config", revert=name)
        elif name != "cipassword":
            root_("PUT", "/nodes/pve/qemu/102/config", **({name: old} if old else {"delete": name}))

    # The backup of a privileged container, in place of one that is not
    print(node("pct stop 201; pct clone 201 946 --full 1 --hostname older; pct start 201; pct set 946 --delete net0; pct set 946 --cmode shell; "
               "vzdump 946 --storage nightly --compress zstd --mode stop; f=$(pvesm list nightly --vmid 946 | awk 'NR==2{print $1}'); "
               "pct restore 946 $f --storage disks --unprivileged 1 --force 1; pct set 946 --cmode tty; pct config 946", check=False)[-500:])
    settle()
    role("Older", "VM.Audit VM.Backup VM.PowerMgmt VM.Console")
    me = user("older", ("/vms/946", "Older"), ("/storage", "PVEDatastoreUser"))
    r, c, base = look(*me), Client(*me), "/nodes/pve/lxc/946"
    print("   ", [w for g in r["guests"] if g["id"] == 946 for w in g["ways"]])
    claims = [how for how in ways(r, 946) if "restore its backup" in how]
    # Newer versions have an easier way: a new backup, and then a new password.
    same("privileged before: claimed", ["restore its backup" in how for how in ways(r, 946)], [not NINE])
    same("privileged before: with the option", all("unprivileged=1" in how for how in claims), True)
    given = {"vmid": 946, "ostemplate": newest_backup(Client(*ROOT), 946), "restore": 1, "force": 1, "storage": "disks"}
    done = c.task("POST", "/nodes/pve/lxc", **given)
    print("   ", done)
    same("privileged before: not without the option", done == "OK", False)
    same("privileged before: with it", c.task("POST", "/nodes/pve/lxc", unprivileged=1, **given), "OK")
    same("privileged before: is root in it", open_copy("privileged before", c, 946), True)
    node("pct stop 946; pct destroy 946 --purge 1; for f in $(pvesm list nightly --vmid 946 | awk 'NR>1{print $1}'); do pvesm free $f; done", check=False)


def odd_names():
    """Letters that a header cannot have, and a name that looks like a token."""
    me = user("jörg", ("/", "PVEAuditor"))
    c = Client(*me)
    ticket, works = c("POST", "/access/ticket", username=me[0], password=me[1])[1]["ticket"], {}
    for code in ("utf-8", "latin-1"):
        c.head = {"Cookie": "PVEAuthCookie=" + urllib.parse.quote(ticket, safe="", encoding=code)}
        works["password", code] = c("GET", "/version")[0]
    t = token(me[0], "part", 0)
    for code in ("utf-8", "latin-1"):
        name = urllib.parse.quote(t[0], safe="@!", encoding=code)
        c.head = {"Authorization": f"PVEAPIToken={name}={t[1]}"}
        works["token", code] = c("GET", "/version")[0]
    print("  ", works, node("grep -a rg@pve /etc/pve/user.cfg | od -c | head -5"))
    for what, account in (("password", me), ("token", t)):
        possible = 200 in (works[what, "utf-8"], works[what, "latin-1"])
        try:
            got = len(look(*account)["guests"]) > 4
        except quenvelt.Failure as error:
            got = f"failure: {error}"
        except quenvelt.Refused as error:
            got = f"refused: {error}"
        same(f"names: {what}, if the node accepts it at all", got if possible else got is not True, True)
    me = user("a!b", ("/", "PVEAuditor"))
    same("names: no token", len(look(*me)["guests"]) > 4, True)
    node("pveum user delete 'jörg@pve'; pveum user delete 'a!b@pve'")


def slow_storage():
    """The backup server is there, but does not answer."""
    me = user("patient", ("/vms", "PVEVMUser"), ("/storage", "PVEDatastoreUser"))
    before = look(*me)
    node("systemctl kill -s STOP proxmox-backup-proxy")
    try:
        began = time.time()
        after = look(*me)
        print(f"  {int(time.time() - began)} seconds")
    finally:
        node("systemctl kill -s CONT proxmox-backup-proxy")
    same("slow storage: said", any("vault" in note for note in after["notes"]), True)
    same("slow storage: the settings are read", any("the settings of" in note for note in after["notes"]), False)
    same("slow storage: same ways into 100", ways(after, 100), ways(before, 100))


KNOWS = "if it knows the name of a backup"


def conditions(report, number):
    return " / ".join(w.get("only", "") for g in report["guests"] if g["id"] == number for w in g["ways"])


def known_name():
    """The server asks for no right on a backup that goes back to its old number."""
    no_pools()
    node("pvesh create /pools --poolid lab; pct stop 200; "
         "for i in 341 342; do pct clone 200 $i --full 1 --hostname copy$i; done; "
         "for i in 341 342; do vzdump $i --storage nightly --compress zstd --mode stop; done; pct destroy 341; pct start 200; "
         "pct set 342 --delete cmode 2>/dev/null; pct stop 342 2>/dev/null; true")
    settle()
    root_ = Client(*ROOT)
    me = user("customer3", ("/pool/lab", "PVEVMAdmin"), ("/storage/disks", "PVEDatastoreUser"), ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    note = [n for n in r["notes"] if "name of the backup" in n]
    same("known name: said", len(note), 1)
    same("known name: which guests", "off, not protected" in str(note), not NINE)
    old = {"ostemplate": newest_backup(root_, 341), "restore": 1, "storage": "disks", "pool": "lab"}
    same("known name: not listed", c("GET", "/nodes/pve/storage/nightly/content")[0], 403)
    same("known name: not with a new number", c("POST", "/nodes/pve/lxc", vmid=945, **old)[0], 403)
    same("known name: restores the deleted guest", c.task("POST", "/nodes/pve/lxc", vmid=341, **old), "OK")
    same("known name: switches the console", c("PUT", "/nodes/pve/lxc/341/config", cmode="shell")[0], 200)
    same("known name: is root in the deleted guest", open_copy("known name", c, 341), True)
    node("pct stop 341; pct destroy 341")

    # The same over a guest that is still there, which version 9 refuses
    me = user("customer4", ("/pool/lab", "PVEVMAdmin"), ("/vms", "PVEAuditor"), ("/storage/disks", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("into its pool: claimed on 8 only", [w["how"].startswith("restore its backup over itself in the pool lab") for g in r["guests"]
                                               if g["id"] == 342 for w in g["ways"]], [] if NINE else [True])
    same("into its pool: with the name", KNOWS in conditions(r, 342), not NINE)
    old = {"ostemplate": newest_backup(root_, 342), "restore": 1, "force": 1, "storage": "disks", "pool": "lab"}
    before = c("PUT", "/nodes/pve/lxc/342/config", cmode="shell")[0]
    same("into its pool: not before", before, 403)
    done = c.task("POST", "/nodes/pve/lxc", vmid=342, **old)
    same("into its pool: restores it on 8 only", (done == "OK", done.startswith("403")), (not NINE, NINE))
    if not NINE:
        same("into its pool: switches the console", c("PUT", "/nodes/pve/lxc/342/config", cmode="shell")[0], 200)
        same("into its pool: is root in it", open_copy("into its pool", c, 342), True)
        # In two pools, the first one in the alphabet counts.
        for other, wins in (("zoo", True), ("aaa", False)):
            node(f"pct stop 342; pct set 342 --delete cmode; pvesh set /pools --poolid lab --vms 342 --delete 1; "
                 f"pvesh create /pools --poolid {other}; pvesh set /pools --poolid {other} --vms 342", check=False)
            settle()
            r = look(*me)
            same(f"from the pool {other}: claimed", any(h.startswith("restore its backup over itself in the pool lab") for h in ways(r, 342)), True)
            same(f"from the pool {other}: with a condition", "if it is in no other pool" in conditions(r, 342), True)
            same(f"from the pool {other}: not before", c("PUT", "/nodes/pve/lxc/342/config", cmode="shell")[0], 403)
            same(f"from the pool {other}: restores it", c.task("POST", "/nodes/pve/lxc", vmid=342, **old), "OK")
            time.sleep(3)
            same(f"from the pool {other}: has it", c("PUT", "/nodes/pve/lxc/342/config", cmode="shell")[0] == 200, wins)
            node(f"pvesh set /pools --poolid {other} --vms 342 --delete 1; pvesh delete /pools --poolid {other}", check=False)
        node("pct stop 342; pct set 342 --delete cmode; pvesh set /pools --poolid lab --vms 342 --delete 1", check=False)

    # Over itself, without any right on the storage with the backups
    key = node("rm -f /root/labkey*; ssh-keygen -q -t ed25519 -N '' -C of-nobody -f /root/labkey; cat /root/labkey.pub").strip()
    role("Renewer3", "VM.Audit VM.Backup VM.PowerMgmt VM.Console")
    role("Renewer4", "VM.Audit VM.Allocate VM.PowerMgmt")
    for name, given, want in (("Renewer3", {"password": "a-new-password"}, "a new root password"),
                              ("Renewer4", {"ssh_public_keys": key}, "a new SSH key for root")):
        me = user(name.lower(), ("/vms/342", name), ("/storage/disks", "PVEDatastoreUser"), ("/sdn/zones/localnetwork", "PVESDNUser"))
        node("pct stop 342", check=False)
        r, c = look(*me), Client(*me)
        full_way = f"restore its backup over itself with {want} and unprivileged=1, which deletes everything newer than the backup"
        same(f"over itself with {want}: claimed on 9 only", ways(r, 342), [full_way] if NINE else [])
        same(f"over itself with {want}: with the name", KNOWS in conditions(r, 342), NINE)
        old = {"ostemplate": newest_backup(root_, 342), "restore": 1, "force": 1, "storage": "disks", **given}
        same(f"over itself with {want}: restores it", c.task("POST", "/nodes/pve/lxc", vmid=342, **old), "OK")
        if name == "Renewer3":
            same(f"over itself with {want}: is root", open_copy(name, c, 342, "a-new-password"), NINE)
        else:
            same(f"over itself with {want}: starts it", c.task("POST", "/nodes/pve/lxc/342/status/start"), "OK")
            keys = node("pct exec 342 -- cat /root/.ssh/authorized_keys", check=False)
            same(f"over itself with {want}: has the key", "of-nobody" in keys, NINE)
    node("pct stop 342; pct destroy 342; pvesh delete /pools --poolid lab")


def settings_of_deleted_guests():
    """What the backup of a deleted guest says about devices counts."""
    node("qm clone 102 351 --full 1 --name stick; qm set 351 --usb0 host=1234:5678; vzdump 351 --storage nightly --compress zstd --mode stop; "
         "vzdump 351 --storage vault --mode stop; qm destroy 351 --purge 1")
    settle()
    role("PlainMaker", "VM.Audit VM.Allocate VM.Backup VM.PowerMgmt VM.Console VM.Config.Options VM.Config.Cloudinit")
    role("StickMaker2", "VM.Audit VM.Allocate VM.Backup VM.PowerMgmt VM.Console VM.Config.Options VM.Config.HWType")
    for name, want in (("PlainMaker", []), ("StickMaker2", ["restore its backup with usb0=spice as a new guest and open that"])):
        me = user(name.lower(), ("/vms", name), ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork", "PVESDNUser"))
        r, c = look(*me), Client(*me)
        same(f"deleted, {name}: claimed", ways(r, 351), want)
        same(f"deleted, {name}: the settings were read", "could not be read" in conditions(r, 351), False)
        again = {"archive": newest_backup(c, 351), "storage": "disks", "unique": 1}
        same(f"deleted, {name}: not as it is", c.task("POST", "/nodes/pve/qemu", vmid=951, **again) == "OK", False)
        node("qm destroy 951", check=False)
        done = c.task("POST", "/nodes/pve/qemu", vmid=951, usb0="spice", **again)
        same(f"deleted, {name}: with another device", done == "OK", bool(want))
        if want:
            same(f"deleted, {name}: starts it", c.task("POST", "/nodes/pve/qemu/951/status/start"), "OK")
        node("qm stop 951; qm destroy 951", check=False)
    # The settings can also be read from the backup server.
    node("for f in $(pvesm list nightly --vmid 351 | awk 'NR>1{print $1}'); do pvesm free $f; done")
    r = look("stickmaker2@pve", "stickmaker2-password")
    same("deleted, backup server: claimed", ways(r, 351), ["restore its backup with usb0=spice as a new guest and open that"])
    same("deleted, backup server: the settings were read", "could not be read" in conditions(r, 351), False)
    node("for f in $(pvesm list vault --vmid 351 | awk 'NR>1{print $1}'); do pvesm free $f; done")


def cloud_drive():
    """A cloud-init drive that the account adds itself. Cloud-init is installed in the image."""
    node("qm clone 102 352 --full 1 --name nodrive; qm set 352 --delete ide2,cipassword")
    settle()
    role("Half", "VM.Audit VM.Config.Cloudinit VM.PowerMgmt")
    me = user("half", ("/vms/352", "Half"))
    r, c = look(*me), Client(*me)
    base = "/nodes/pve/qemu/352"
    new = {"ide2": "disks:cloudinit"}
    same("cloud drive: not claimed without VM.Config.CDROM", ways(r, 352), [])
    same("cloud drive: refused", c("PUT", base + "/config", **new)[0], 403)
    role("Whole", "VM.Audit VM.Config.Cloudinit VM.Config.CDROM VM.PowerMgmt")
    me = user("whole", ("/vms/352", "Whole"))
    r, c = look(*me), Client(*me)
    same("cloud drive: claimed", ways(r, 352), [ADD_DRIVE])
    same("cloud drive: with a condition", conditions(r, 352), CLOUD)
    secret = node("openssl passwd -6 -salt labsalt added-by-lab").strip()
    same("cloud drive: adds it", c("PUT", base + "/config", cipassword=secret, ciuser="alpine", **new)[0], 200)
    same("cloud drive: starts it", c.task("POST", base + "/status/start"), "OK")
    same("cloud drive: the guest is up", agent_up(352), True)
    for _ in range(20):
        shadow = node("qm guest exec 352 -- grep ^alpine: /etc/shadow", check=False)
        if secret in shadow:
            break
        time.sleep(6)
    same("cloud drive: has the new password", secret in shadow, True)
    node("qm stop 352; qm destroy 352 --purge 1", check=False)


def own_pool():
    """Pool.Allocate on /pool is enough to make a pool, also without seeing any."""
    no_pools()
    role("PoolMaker", "Pool.Allocate VM.Audit VM.Allocate VM.Console VM.Config.Options VM.PowerMgmt")
    role("Allocator", "VM.Audit VM.Allocate")
    role("Copier", "VM.Audit VM.Backup")
    me = user("poolmaker", ("/pool", "PoolMaker"), ("/vms/200", "Copier"), ("/vms/201", "Allocator"),
              ("/storage", "PVEDatastoreUser"), ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("own pool: claims a copy", ways(r, 200), ["back it up, restore it as a new guest in a new pool and open that"])
    same("own pool: claims to move", ways(r, 201), ["move it into a new pool and switch its console to a root shell and restart it"])
    same("own pool: not before", c("PUT", "/nodes/pve/lxc/201/config", cmode="shell")[0], 403)
    same("own pool: makes it", c("POST", "/pools", poolid="mine")[0], 200)
    same("own pool: moves the guest", c("PUT", "/pools", poolid="mine", vms=201)[0], 200)
    same("own pool: switches the console", c("PUT", "/nodes/pve/lxc/201/config", cmode="shell")[0], 200)
    same("own pool: stops it", c.task("POST", "/nodes/pve/lxc/201/status/stop"), "OK")
    same("own pool: is root", open_copy("own pool", c, 201), True)
    node("pct set 201 --delete cmode; pct stop 201; pct start 201", check=False)
    given = {"restore": 1, "storage": "disks", "unique": 1}
    same("own pool: backup", c.task("POST", "/nodes/pve/vzdump", vmid=200, storage="nightly", mode="stop"), "OK")
    given["ostemplate"] = newest_backup(c, 200)
    same("own pool: no new guest without it", c("POST", "/nodes/pve/lxc", vmid=904, **given)[0], 403)
    same("own pool: restores", c.task("POST", "/nodes/pve/lxc", vmid=904, pool="mine", **given), "OK")
    same("own pool: switches the console of the copy", c("PUT", "/nodes/pve/lxc/904/config", cmode="shell")[0], 200)
    same("own pool: is root in the copy", open_copy("own pool, copy", c, 904), True)
    node("pct stop 904; pct destroy 904", check=False)
    no_pools()


def lost_with_the_pool():
    """On version 8, a guest in two pools has the rights of the first one only."""
    if NINE:
        return
    no_pools()
    node("pct stop 200; pct clone 200 343 --full 1 --hostname two; pct start 200; vzdump 343 --storage nightly --compress zstd --mode stop; "
         "for i in first second; do pvesh create /pools --poolid $i; done; pvesh set /pools --poolid second --vms 343")
    settle()
    role("InFirst", "Pool.Audit VM.Audit VM.Allocate VM.Console")
    role("InSecond", "Pool.Audit VM.Audit VM.Config.Options")
    me = user("twopools", ("/pool/first", "InFirst"), ("/pool/second", "InSecond"), ("/storage/disks", "PVEDatastoreUser"),
              ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("two pools: not claimed", ways(r, 343), [])
    old = {"ostemplate": newest_backup(Client(*ROOT), 343), "restore": 1, "force": 1, "storage": "disks", "pool": "first"}
    same("two pools: restores it", c.task("POST", "/nodes/pve/lxc", vmid=343, **old), "OK")
    time.sleep(3)
    same("two pools: may not change it", c("PUT", "/nodes/pve/lxc/343/config", cmode="shell")[0], 403)
    node("pct stop 343; pct destroy 343 --purge 1", check=False)
    no_pools()


def only_in_the_backup():
    """Ways that only the settings in the backup of a deleted guest show."""
    node("qm clone 102 353 --full 1 --name gone; vzdump 353 --storage nightly --compress zstd --mode stop; qm destroy 353 --purge 1; "
         "pct stop 200; pct clone 200 354 --full 1 --hostname gone2; pct start 200; pct set 354 --cmode shell; "
         "vzdump 354 --storage nightly --compress zstd --mode stop; pct destroy 354 --purge 1")
    settle()
    want = ["restore its backup as a new guest and open that"]
    role("Deployer", "VM.Audit VM.Allocate VM.PowerMgmt VM.Config.Cloudinit")
    me = user("deployer", ("/vms", "Deployer"), ("/storage", "PVEDatastoreAdmin"), ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    # To read the settings in a backup, version 8 always asks for VM.Backup.
    unread = (f"if it has a cloud-init drive and {CLOUD} and if its settings, which could not be read, "
              "neither prevent it nor need another right")
    same("in the backup: cloud-init claimed", (ways(r, 353), conditions(r, 353)), (want, CLOUD if NINE else unread))
    if not NINE:
        node("pveum role modify Deployer --privs 'VM.Audit VM.Allocate VM.PowerMgmt VM.Config.Cloudinit VM.Backup'")
        r = look(*me)
        same("in the backup: cloud-init claimed after reading it", (ways(r, 353), conditions(r, 353)), (want, CLOUD))
    given = {"archive": newest_backup(c, 353), "storage": "disks", "unique": 1}
    same("in the backup: restores the machine", c.task("POST", "/nodes/pve/qemu", vmid=953, **given), "OK")
    secret = node("openssl passwd -6 -salt labsalt in-the-backup").strip()
    same("in the backup: sets a password", c("PUT", "/nodes/pve/qemu/953/config", cipassword=secret)[0], 200)
    same("in the backup: starts it", c.task("POST", "/nodes/pve/qemu/953/status/start"), "OK")
    same("in the backup: the guest is up", agent_up(953), True)
    for _ in range(20):
        shadow = node("qm guest exec 953 -- grep ^alpine: /etc/shadow", check=False)
        if secret in shadow:
            break
        time.sleep(6)
    same("in the backup: has the new password", secret in shadow, True)
    node("qm stop 953; qm destroy 953 --purge 1", check=False)

    role("ShellMaker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console" + ("" if NINE else " VM.Backup"))
    me = user("shellmaker", ("/vms", "ShellMaker"), ("/storage", "PVEDatastoreAdmin"), ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("in the backup: shell claimed", (ways(r, 354), conditions(r, 354)), (want, ""))
    given = {"ostemplate": newest_backup(c, 354), "restore": 1, "storage": "disks", "unique": 1}
    same("in the backup: restores the container", c.task("POST", "/nodes/pve/lxc", vmid=954, **given), "OK")
    same("in the backup: is root", open_copy("in the backup", c, 954), True)
    node("pct stop 954; pct destroy 954", check=False)

    # Nobody can give itself a right on a guest that is gone.
    me = user("vmboss", ("/vms", "Administrator"), ("/storage/nightly", "PVEDatastoreUser"))
    same("in the backup: nothing without a storage for disks", (ways(look(*me), 353), ways(look(*me), 354)), ([], []))
    node("for i in 353 354; do for f in $(pvesm list nightly --vmid $i | awk 'NR>1{print $1}'); do pvesm free $f; done; done")


def older_backup():
    """A backup keeps the settings that the guest had then. Here only the cloud-init drive differs."""
    no_pools()
    node("pvesh create /pools --poolid farm; qm clone 102 356 --full 1 --name older; qm set 356 --delete cipassword; "
         "vzdump 356 --storage nightly --compress zstd --mode stop; qm set 356 --delete ide2")
    settle()
    role("Deployer2", "Pool.Audit VM.Audit VM.Allocate VM.PowerMgmt VM.Config.Cloudinit")
    me = user("deployer2", ("/vms/356", "PVEAuditor"), ("/pool/farm", "Deployer2"), ("/storage", "PVEDatastoreAdmin"), ("/sdn/zones/localnetwork", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    want = ["restore its backup as a new guest in the pool farm and open that"]
    # Version 8 asks for VM.Backup to show the settings in a backup.
    same("older backup: claimed for its settings, not for those of today", best(r, 356), (want[0], f"{UNSEEN} and {CLOUD}") if NINE else ("", ""))
    if not NINE:
        role("Reader", "VM.Audit VM.Backup")
        node("pveum acl modify /vms/356 --users deployer2@pve --roles Reader")
        r = look(*me)
        same("older backup: claimed after reading it", best(r, 356), (want[0], f"{UNSEEN} and {CLOUD}"))
        node("pveum acl delete /vms/356 --users deployer2@pve --roles Reader")
    old = {"archive": newest_backup(c, 356), "storage": "disks", "pool": "farm", "unique": 1}
    base = "/nodes/pve/qemu/956"
    same("older backup: restores it", c.task("POST", "/nodes/pve/qemu", vmid=956, **old), "OK")
    secret = node("openssl passwd -6 -salt labsalt older-backup").strip()
    same("older backup: sets a password", c("PUT", base + "/config", cipassword=secret)[0], 200)
    same("older backup: starts it", c.task("POST", base + "/status/start"), "OK")
    same("older backup: the guest is up", agent_up(956), True)
    for _ in range(20):
        shadow = node("qm guest exec 956 -- grep ^alpine: /etc/shadow", check=False)
        if secret in shadow:
            break
        time.sleep(6)
    same("older backup: has the new password", secret in shadow, True)
    node("qm stop 956; qm destroy 956 --purge 1", check=False)

    # The other way round: the guest has the drive today, but the newest backup does not.
    node("vzdump 356 --storage nightly --compress zstd --mode stop; qm set 356 --ide2 disks:cloudinit")
    settle()
    r = look(*me)
    # If it can read the older one, which has the drive, it takes that. It was restored above.
    same("older backup: without the drive", best(r, 356),
         (want[0].replace("backup", "backup " + old["archive"]), f"{UNSEEN} and {CLOUD}") if NINE
         else (want[0], f"if the backup, which could not be read, has the same settings and {UNSEEN} and {CLOUD}"))
    old["archive"] = newest_backup(c, 356)
    same("older backup: restores it without the drive", c.task("POST", "/nodes/pve/qemu", vmid=956, **old), "OK")
    same("older backup: has no drive", "cloudinit" in str(c("GET", base + "/config")[1]), False)
    same("older backup: may not add one", c("PUT", base + "/config", ide2="disks:cloudinit")[0], 403)
    node("qm destroy 956 --purge 1; qm destroy 356 --purge 1; for f in $(pvesm list nightly --vmid 356 | awk 'NR>1{print $1}'); do pvesm free $f; done", check=False)
    no_pools()


def renamed_backup():
    """The number in the list does not count for a file with another name."""
    node("cd /srv/backups/dump; f=$(ls vzdump-lxc-200-*.tar.zst | tail -1); cp $f nightly-200-old.tar.zst; ls -l")
    listed = [f for f in Client(*ROOT)("GET", "/nodes/pve/storage/nightly/content", content="backup")[1] if "nightly-200" in f["volid"]]
    print("  listed as", listed)
    if not listed:
        return
    path = "/nodes/pve/storage/nightly/content/" + urllib.parse.quote(listed[0]["volid"], safe="")
    role("Copier", "VM.Audit VM.Backup")
    me = user("renamed1", ("/vms/200", "Copier"), ("/storage/nightly", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    found = next(b for b in r["backups"] if b["storage"] == "nightly")
    same("renamed: one is left", found["seen"] - found["deletable"], int("nightly-200" in str(c("GET", "/nodes/pve/storage/nightly/content")[1])))
    same("renamed: refused", c("DELETE", path)[0], 403)
    role("OnlyStore", "Datastore.Allocate Datastore.Audit")
    me = user("renamed2", ("/storage/nightly", "OnlyStore"))
    r, c = look(*me), Client(*me)
    found = next(b for b in r["backups"] if b["storage"] == "nightly")
    same("renamed: claimed", "delete those without a guest number in their name" in [w["how"] for w in found["ways"]], True)
    same("renamed: deletes it", c.task("DELETE", path), "OK")


def member_with_less():
    """In a strong group, but with a weaker entry of its own, and it may not see why."""
    if not NINE:  # there it makes a token for root@pam
        return
    role("OwnEntry", "VM.Audit User.Modify Realm.AllocateUser")
    me = user("lessboss", ("/", "OwnEntry"), groups="admins")
    r, c = look(*me), Client(*me)
    same("member with less: not admin", (admin_now(c), full(r)), (False, []))
    same("member with less: names the group", "admins" in unknown(r)[0], True)
    same("member with less: creates a user", c("POST", "/access/users", userid="made2@pve", password="made-password", groups="admins")[0], 200)
    same("member with less: who is admin", admin_now(Client("made2@pve", "made-password")), True)
    node("pveum user delete made2@pve; pveum user delete lessboss@pve")


def backup_token():
    role("Nightly", "VM.Audit VM.Backup Datastore.Audit Datastore.AllocateSpace Sys.Audit")
    me = user("nightly", ("/", "Nightly"))
    t = token(me[0], "job", 0)
    r, c = look(*t), Client(*t)
    found = {b["storage"]: (b["seen"], b["deletable"]) for b in r["backups"]}
    files = [f["volid"] for f in c("GET", "/nodes/pve/storage/nightly/content", content="backup")[1]]
    same("backup token: all of them", found["nightly"], (len(files), len(files)))
    agrees("backup token", r, c)
    first = next(f for f in files if "-101-" in f)
    same("backup token: deletes one", c.task("DELETE", "/nodes/pve/storage/nightly/content/" + urllib.parse.quote(first, safe="")), "OK")


def withdrawn_change():
    """A change that waits would switch the agent off with the next start. Who may change anything takes it back."""
    role("Revert", f"VM.Audit VM.PowerMgmt VM.Config.CPU {AGENT}")
    me = user("reverter", ("/vms/100", "Revert"))
    c, base = Client(*me), "/nodes/pve/qemu/100"

    def agent():
        """The value now, and the one that waits for the next start."""
        lines = json.loads(node("pvesh get /nodes/pve/qemu/100/pending --output-format json"))
        return next(((str(x.get("value")), str(x.get("pending"))) for x in lines if x["key"] == "agent"), None)

    # The guest stays on: a stop would carry the change out, and then there is nothing to take back.
    node("qm set 100 --agent 0")
    settle()
    if agent() != ("1", "0"):
        same("withdraw: the change waits", agent(), ("1", "0"))
        node("pveum user delete reverter@pve; qm set 100 --agent 1; qm stop 100; qm start 100", check=False)
        return
    r = look(*me)
    same("withdraw: claimed", has(r, 100, "guest agent"), True)
    same("withdraw: may not switch the agent on", c("PUT", base + "/config", agent=1)[0], 403)
    same("withdraw: takes the change back", c("PUT", base + "/config", revert="agent")[0], 200)
    same("withdraw: nothing waits", agent(), ("1", "None"))
    same("withdraw: stops it", c.task("POST", base + "/status/stop"), "OK")
    same("withdraw: starts it", c.task("POST", base + "/status/start"), "OK")
    same("withdraw: the agent is up", agent_up(100), True)
    same("withdraw: is root", "uid=0(root)" in run_in(c, 100), True)
    node("pveum user delete reverter@pve; qm set 100 --agent 1", check=False)


def folder_and_memory():
    """With which settings of the memory a virtual machine starts with a folder of its node."""
    node("mkdir -p /srv/docs; pvesh create /cluster/mapping/dir --id docs --map node=pve,path=/srv/docs", check=False)
    seen = {}
    for given in ("", "--memory 512", "--memory current=512", "--numa 1", "--numa 1 --memory current=512",
                  "--numa 1 --memory 1024 --hotplug memory,disk", "--memory 512 --hotplug disk,network", "--hotplug 1 --memory 512", "--memory 512 --hotplug 0"):
        node(f"qm create 943 --name m --kvm 0 --cpu qemu64 --virtiofs0 dirid=docs {given}")
        out = node("qm start 943 2>&1; sleep 2; qm status 943", check=False)
        config = json.loads(node("pvesh get /nodes/pve/qemu/943/config --output-format json"))
        seen[given] = "status: running" in out
        same(f"folder and memory: {given or 'nothing'}: the tool knows if it starts", not quenvelt.no_folder(config, NINE), seen[given])
        print("   ", out.strip()[-250:])
        node("qm stop 943; qm destroy 943", check=False)
    print("   ", seen)
    node("pvesh delete /cluster/mapping/dir/docs", check=False)


def back_to_a_snapshot():
    """Go back to a snapshot with more open settings, and restart a guest with one."""
    print(node("modprobe zfs; truncate -s 3G /srv/zfs.img; zpool create -f labzfs /srv/zfs.img && pvesm add zfspool tank --pool labzfs --content rootdir,images; "
               "qm stop 101; qm clone 101 950 --full 1 --name back --storage disks --format qcow2; qm set 950 --agent 1; qm snapshot 950 open; qm set 950 --agent 0; qm snapshot 950 shut; "
               "pct stop 200; pct clone 200 951 --full 1 --storage tank --hostname backc; pct start 200; pct set 951 --delete net0; pct set 951 --cmode shell; pct snapshot 951 open; pct set 951 --cmode tty; "
               "qm start 950; pct start 951; qm config 950; pct config 951", check=False)[-1500:])
    settle()
    role("Back", "VM.Audit VM.Console VM.Snapshot.Rollback")
    role("BackAgent", f"VM.Audit VM.Snapshot.Rollback {AGENT}")
    role("BackShot", "VM.Audit VM.Console VM.Snapshot VM.Config.Options")
    lost = "which loses everything newer"
    me = user("backer", ("/vms/950", "BackAgent"), ("/vms/951", "Back"), ("/storage", "PVEAuditor"))
    c, vm, ct = Client(*me), "/nodes/pve/qemu/950", "/nodes/pve/lxc/951"
    r = look(*me)
    shell = f"go back to its snapshot open and start it, {lost}, and open its console, which is a root shell"
    same("back: container: claimed", (ways(r, 951), conditions(r, 951)), ([shell], ""))
    same("back: container: not yet", "uid=0(root)" in c.shell(ct, [("\n", 4), ("id\n", 4)]), False)
    same("back: container: may not stop it", c("POST", ct + "/status/stop")[0], 403)
    same("back: container: goes back", c.task("POST", ct + "/snapshot/open/rollback", start=1), "OK")
    time.sleep(10)
    same("back: container: is root", "uid=0(root)" in c.shell(ct, [("\n", 4), ("id\n", 4)]), True)
    # A newer snapshot is in the way on ZFS.
    # The change of cmode waits while it runs, and the snapshot would keep the old value.
    node("pct stop 951; pct set 951 --cmode tty; pct snapshot 951 later; pct start 951")
    settle()
    kept = {name: json.loads(node(f"pvesh get {ct}/snapshot/{name}/config --output-format json")).get("cmode") for name in ("open", "later")}
    same("back: older one on ZFS: the snapshots", kept, {"open": "shell", "later": "tty"})
    same("back: older one on ZFS: not claimed", has(look(*me), 951, "snapshot"), False)
    done = c.task("POST", ct + "/snapshot/open/rollback", start=1)
    print("   ", done)
    same("back: older one on ZFS: cannot", done == "OK", False)
    more = user("shotter", ("/vms/951", "BackShot"), ("/storage", "PVEAuditor"))
    s = Client(*more)
    print("   ", ways(look(*more), 951))
    same("back: deletes the newer one", s.task("DELETE", ct + "/snapshot/later"), "OK")
    same("back: older one is the newest again", s.task("POST", ct + "/snapshot/open/rollback", start=1), "OK")
    time.sleep(10)
    same("back: older one: is root", "uid=0(root)" in s.shell(ct, [("\n", 4), ("id\n", 4)]), True)

    # The virtual machine, whose files can go back to every snapshot
    run = "run commands or set a password as root or SYSTEM with the guest agent"
    print("    virtual machine:", ways(r, 950), conditions(r, 950))
    same("back: virtual machine: claimed", any("its snapshot open" in how and run in how for how in ways(r, 950)), True)
    same("back: virtual machine: not yet", "uid=0(root)" in run_in(c, 950), False)
    same("back: virtual machine: goes back", c.task("POST", vm + "/snapshot/open/rollback", start=1), "OK")
    same("back: virtual machine: the agent is up", agent_up(950), True)
    same("back: virtual machine: is root", "uid=0(root)" in run_in(c, 950), True)
    # One with its memory goes on by itself. From here on, the guest is off before.
    print(node("qm snapshot 950 ram --vmstate 1; qm stop 950; qm set 950 --agent 0; qm config 950", check=False)[-600:])
    settle()
    r = look(*me)
    found, only = ways(r, 950), conditions(r, 950)
    if NINE:
        same("back: off: only once somebody starts it", ("once somebody starts it" in only, any("snapshot ram" in how for how in found)), (True, False))
    else:
        same("back: off: claimed", any(f"go back to its snapshot ram, {lost}, and {run}" in how for how in found), True)
    done = c.task("POST", vm + "/snapshot/ram/rollback")
    print("   ", done)
    same("back: off: with its memory", (done == "OK", "running" in node("qm status 950")), (not NINE, not NINE))
    node("qm stop 950; qm set 950 --agent 0; qm unlock 950", check=False)
    done = c.task("POST", vm + "/snapshot/open/rollback", start=1)
    print("   ", done)
    same("back: off: with a start", (done == "OK", "running" in node("qm status 950")), (not NINE, not NINE))
    same("back: off: without a start", c.task("POST", vm + "/snapshot/open/rollback"), "OK")

    # A new snapshot restarts a guest: with a change only on version 8, and with none if it runs.
    node("pct stop 951; pct set 951 --cmode tty; pct delsnapshot 951 open; pct start 951")
    settle()
    r = look(*more)
    print("    restart:", ways(r, 951), conditions(r, 951))
    same("restart with a snapshot: claimed", has(r, 951, "restart it with a snapshot"), not NINE)
    same("restart with a snapshot: may not stop it", s("POST", ct + "/status/stop")[0], 403)
    same("restart with a snapshot: makes one", s.task("POST", ct + "/snapshot", snapname="one"), "OK")
    before = node("lxc-info -n 951 -pH")
    same("restart with a snapshot: that runs before", s.task("POST", ct + "/snapshot/one/rollback", start=1), "OK")
    same("restart with a snapshot: it is a new process", node("lxc-info -n 951 -pH", check=False) not in ("", before), True)
    done = s.task("POST", ct + "/snapshot/one/rollback")
    print("   ", done)
    same("restart with a snapshot: stops it", (done == "OK", "running" in node("pct status 951")), (not NINE, NINE))
    node("pct stop 951", check=False)
    same("restart with a snapshot: is off", "stopped" in node("pct status 951"), True)
    same("restart with a snapshot: changes it", s("PUT", ct + "/config", cmode="shell")[0], 200)
    same("restart with a snapshot: makes another", s.task("POST", ct + "/snapshot", snapname="two"), "OK")
    done = s.task("POST", ct + "/snapshot/two/rollback", start=1)
    print("   ", done)
    same("restart with a snapshot: that does not run before", done == "OK", not NINE)
    if not NINE:
        time.sleep(10)
        same("restart with a snapshot: is root", "uid=0(root)" in s.shell(ct, [("\n", 4), ("id\n", 4)]), True)
    node("qm unlock 950; qm stop 950; qm destroy 950 --purge 1; pct stop 951; pct destroy 951 --purge 1; pvesm remove tank; zpool destroy labzfs; rm -f /srv/zfs.img; pveum user delete backer@pve; pveum user delete shotter@pve", check=False)


def copy_opens_all():
    """A clone of a template, which the account controls, opens the disk of another guest and a folder of the node."""
    print(node("qm stop 102; qm clone 102 380 --full 1 --name tpl --storage disks --format qcow2; qm start 102; qm set 380 --delete ide2; qm template 380; "
               "qm create 364 --memory 64 --kvm 0 --cpu qemu64 --name d364 --scsi0 disks:1,format=qcow2; modprobe nbd max_part=8; f=$(pvesm path disks:364/vm-364-disk-0.qcow2); qemu-nbd --connect=/dev/nbd2 $f; sleep 1; "
               f"printf '{READING}' | dd of=/dev/nbd2 conv=notrunc,fsync; qemu-nbd --disconnect /dev/nbd2; pvesh create /pools --poolid farm", check=False)[-600:])
    settle()
    role("Look", "VM.Audit")
    role("Cloner", "VM.Audit VM.Clone")
    role("Farm", f"VM.Audit VM.Allocate VM.Config.Disk VM.PowerMgmt {AGENT}")
    me = user("copier2", ("/vms/380", "Cloner"), ("/vms/364", "Look"), ("/pool/farm", "Farm"), ("/storage/disks", "PVEDatastoreAdmin"),
              ("/mapping", "PVEMappingAdmin"), ("/sdn/zones/localnetwork/vmbr0", "PVESDNUser"))
    r, c = look(*me), Client(*me)
    same("clone: opens a disk: claimed", ways(r, 364), ["attach its disk to a clone of guest 380 in the pool farm and open it there"])
    same("clone: shares a folder: claimed", [how.startswith("share a folder of node pve, such as /etc, with a clone of guest 380") for how in full(r)], [True])
    same("clone: makes it", c.task("POST", "/nodes/pve/qemu/380/clone", newid=381, pool="farm", full=1), "OK")
    same("clone: makes the mapping", c("POST", "/cluster/mapping/dir", id="lab6", map="node=pve,path=/etc")[0], 200)
    same("clone: takes both", c("PUT", "/nodes/pve/qemu/381/config", scsi5="disks:364/vm-364-disk-0.qcow2", virtiofs0="dirid=lab6")[0], 200)
    same("clone: starts it", c.task("POST", "/nodes/pve/qemu/381/status/start"), "OK")
    same("clone: is up", agent_up(381), True)
    same("clone: is root in it", "uid=0(root)" in run_in(c, 381), True)
    same("clone: reads the disk", READING in in_guest(381, FIRST), True)
    in_guest(381, "modprobe virtiofs; mkdir -p /mnt/n; mount -t virtiofs lab6 /mnt/n && id > /mnt/n/by-lab; umount /mnt/n")
    same("clone: was root on the node", "uid=0(root)" in node("cat /etc/by-lab", check=False), True)
    node("rm -f /etc/by-lab; for i in 381 364 380; do qm stop $i; done; qm set 381 --delete scsi5; for i in 381 364 380; do qm destroy $i --purge 1; done; pvesh delete /cluster/mapping/dir/lab6; pveum user delete copier2@pve", check=False)
    same("clone: guest 102 is up again", agent_up(102), True)


def containers_open_disks():
    """A container opens the disk of another one that runs, on the same node."""
    print(node("truncate -s 3G /srv/thin.img /srv/zfs.img; loop=$(losetup -f --show /srv/thin.img); pvcreate -f $loop && vgcreate labthin $loop && lvcreate -L 2G -T labthin/pool && "
               "pvesm add lvmthin thin --vgname labthin --thinpool pool --content rootdir,images; modprobe zfs; zpool create -f labzfs /srv/zfs.img && pvesm add zfspool tank --pool labzfs --content rootdir,images; pct stop 200; "
               "for p in '390 disks' '391 disks' '392 thin' '393 tank'; do set -- $p; pct clone 200 $1 --full 1 --storage $2 --hostname c$1; pct set $1 --delete net0; done; pct start 200; pct set 391 --cmode shell; "
               "pct stop 201; pct clone 201 394 --full 1 --storage disks --hostname c394; pct start 201; for i in 390 391 392 393 394; do pct start $i; done; pct list; pct config 394", check=False)[-1500:])
    settle()
    role("Look", "VM.Audit")
    role("Opener", "VM.Audit VM.Config.Disk VM.Console VM.PowerMgmt")
    others = {390: "", 392: "", 393: "", 394: " with idmap=passthrough"}
    me = user("opener", ("/vms/391", "Opener"), *((f"/vms/{number}", "Look") for number in others), *((f"/storage/{name}", "PVEDatastoreAdmin") for name in ("disks", "thin", "tank")))
    r, c, base = look(*me), Client(*me), "/nodes/pve/lxc/391"
    for number, mapped in others.items():
        able = NINE or not mapped
        want = [f"attach its disk to guest 391{mapped} and open it there"] if able else []
        same(f"containers: {number}: claimed", ways(r, number), want)
        volume = node(f"pct config {number} | sed -n 's/^rootfs: \\([^,]*\\).*/\\1/p'").strip()
        node(f"pct exec {number} -- sh -c 'echo secret-of-{number} > /root/mine; chmod 600 /root/mine; sync'")
        setting = f"{volume},mp=/mnt/x" + (",idmap=passthrough" if mapped and NINE else "")
        done = c("PUT", base + "/config", mp0=setting)
        same(f"containers: {number}: takes the disk", done[0], 200)
        print("   ", done, node(f"pct status {number}; pct config 391 | grep mp0", check=False))
        same(f"containers: {number}: restarts", (c.task("POST", base + "/status/stop"), c.task("POST", base + "/status/start")), ("OK", "OK"))
        time.sleep(8)
        shown = c.shell(base, [("\n", 4), ("cat /mnt/x/root/mine; echo by-another > /mnt/x/root/new; sync; ls -ln /mnt/x/root\n", 6)])
        print(shown[-500:])
        same(f"containers: {number}: reads a private file", f"secret-of-{number}" in shown, able)
        same(f"containers: {number}: it still runs", "running" in node(f"pct status {number}"), True)
        same(f"containers: {number}: it sees the new file", "by-another" in node(f"pct exec {number} -- cat /root/new", check=False), able)
        node("pct stop 391; pct set 391 --delete mp0; sed -i '/^unused/d' /etc/pve/lxc/391.conf; pct start 391", check=False)

    # The same with a new container of the account
    template = node("pvesm list local --content vztmpl | awk 'NR==2{print $1}'").strip()
    node("pvesh create /pools --poolid farm; pveum acl delete /vms/391 --users opener@pve --roles Opener", check=False)
    role("FarmCt", "VM.Audit VM.Allocate VM.Config.Disk VM.PowerMgmt VM.Console")
    node("pveum acl modify /pool/farm --users opener@pve --roles FarmCt; pveum acl modify /storage/local --users opener@pve --roles PVEAuditor")
    r = look(*me)
    print("    with a new one:", ways(r, 390), ways(r, 394))
    same("new container: claimed", [how.startswith("attach its disk to a new ") for how in ways(r, 390)], [True])
    volume = node("pct config 390 | sed -n 's/^rootfs: \\([^,]*\\).*/\\1/p'").strip()
    done = c.task("POST", "/nodes/pve/lxc", vmid=395, pool="farm", ostemplate=template, rootfs="disks:1", password="new-password", mp0=f"{volume},mp=/mnt/x")
    same("new container: makes it", done, "OK")
    print(node("pct config 395", check=False))
    same("new container: starts it", c.task("POST", "/nodes/pve/lxc/395/status/start"), "OK")
    time.sleep(15)
    shown = c.shell("/nodes/pve/lxc/395", [("\n", 4), ("root\n", 4), ("new-password\n", 5), ("cat /mnt/x/root/mine\n", 5)])
    print(shown[-400:])
    same("new container: reads a private file", "secret-of-390" in shown, True)
    node("pct stop 395; sed -i '/^mp0/d' /etc/pve/lxc/395.conf; for i in 395 390 391 392 393 394; do pct stop $i; pct destroy $i --purge 1; done; pveum user delete opener@pve; "
         "pvesm remove thin; pvesm remove tank; zpool destroy labzfs; vgremove -fy labthin; losetup -D; rm -f /srv/thin.img /srv/zfs.img", check=False)


def new_guest_opens_a_disk():
    """A new virtual machine starts from a CD of the account, which opens the disk of another guest."""
    subprocess.run(["bash", "lab/vm.sh", "run", "bash -s"], input=OWN_CD, text=True, check=True, timeout=600)
    print(node("qm stop 101; qm clone 101 396 --full 1 --name victim --storage disks; pvesh create /pools --poolid farm; qm config 396", check=False)[-500:])
    settle()
    role("Look", "VM.Audit")
    role("FarmCd", "VM.Audit VM.Allocate VM.Config.Disk VM.Config.CDROM VM.PowerMgmt")
    role("CdMaker", "Datastore.AllocateTemplate Datastore.Audit")
    me = user("opener2", ("/vms/396", "Look"), ("/pool/farm", "FarmCd"), ("/storage/disks", "PVEDatastoreAdmin"), ("/storage/local", "CdMaker"))
    r, c = look(*me), Client(*me)
    same("new guest: claimed", ways(r, 396), ["start its disk as a new guest in the pool farm and open that"])
    volume = node("qm config 396 | sed -n 's/^scsi0: \\([^,]*\\).*/\\1/p'").strip()
    memory = {"memory": 512}
    done = c.task("POST", "/nodes/pve/qemu", vmid=397, pool="farm", scsi0=volume, ide2="local:iso/own.iso,media=cdrom", boot="order=ide2", **memory)
    if "OK" not in done:  # it may not say how much memory
        memory = {}
        print("   ", done)
        done = c.task("POST", "/nodes/pve/qemu", vmid=397, pool="farm", scsi0=volume, ide2="local:iso/own.iso,media=cdrom", boot="order=ide2")
    same("new guest: makes it", done, "OK")
    node("qm set 397 --kvm 0 --cpu qemu64 --serial0 socket --scsihw virtio-scsi-pci")  # the test node has no hardware virtualisation
    same("new guest: starts it", c.task("POST", "/nodes/pve/qemu/397/status/start"), "OK")
    end = time.time() + 900
    while "stopped" not in node("qm status 397") and time.time() < end:
        time.sleep(10)
    same("new guest: was root on the disk", "uid=0(root)" in node(READ_DISK.replace("101", "396"), check=False), True)
    node("qm stop 397; sed -i '/^scsi0/d' /etc/pve/qemu-server/397.conf; qm destroy 397; qm destroy 396; pveum user delete opener2@pve", check=False)


KEYNAMES = {" ": "spc", "=": "equal", "/": "slash", "-": "minus", "\r": "ret", ">": "shift-dot", ".": "dot"}


def monitor_keys():
    """Version 9 lets the monitor send keys and read the memory, also that of the screen."""
    if not NINE:
        return
    role("OnlyModify", "Sys.Modify")
    role("MonitorKeys", "VM.Audit Sys.Audit")
    node("qm stop 101; qm start 101")
    settle()
    me = user("typist", ("/vms/101", "MonitorKeys"))
    node("pveum acl modify / --users typist@pve --roles OnlyModify --propagate 0")
    r, c, base = look(*me), Client(*me), "/nodes/pve/qemu/101"
    print("   ", ways(r, 101), conditions(r, 101))
    same("monitor keys: claimed", ways(r, 101)[1:], ["reset it and type a root shell into its boot menu with the monitor of QEMU"])
    same("monitor keys: no console", c("POST", base + "/termproxy")[0], 403)
    same("monitor keys: no other keys", c("PUT", base + "/sendkey", key="esc")[0], 403)
    same("monitor keys: may not reset it otherwise", c("POST", base + "/status/reset")[0], 403)

    def monitor(command):
        status, answer = c("POST", base + "/monitor", command=command)
        if status != 200:
            print("   ", command, status, str(answer)[:200])
        return str(answer)

    def screen():
        """The text on the screen, from the memory of the graphics card. See picture."""
        pages = [monitor(f"xp /2000xh {0xb8000 + 4000 * page:#x}") for page in range(8)]
        words = re.findall(r"0x([0-9a-f]{4})\b", " ".join(pages))
        text = "".join(chr(int(word, 16) & 255) if 32 <= int(word, 16) & 255 < 127 else " " for word in words)
        return "\n".join(line.rstrip() for line in (text[i:i + 80] for i in range(0, len(text), 80)) if line.strip())

    def type_in(text):
        for letter in text:
            monitor("sendkey " + KEYNAMES.get(letter, letter))
            time.sleep(0.15)

    shown = ""
    for attempt in range(3):
        monitor("system_reset")
        for _ in range(40 + 20 * attempt):
            monitor("sendkey esc")
            time.sleep(0.2)
        print("    boot menu:\n" + screen())
        monitor("sendkey ctrl-u")
        type_in("virt init=/bin/sh console=tty0 nomodeset\r")
        time.sleep(100)
        type_in("\rid\r")
        time.sleep(5)
        shown = screen()
        print("    screen:\n" + shown)
        if "uid=0" in shown:
            break
    same("monitor keys: is root", "uid=0" in shown, True)
    node("qm stop 101; pveum user delete typist@pve", check=False)


def passing_on():
    """The account gives rights to a user or token of others, as something holds only itself back."""
    node("pveum group add team; pveum group add shut; pveum acl modify /vms/100 --groups shut --roles NoAccess", check=False)
    role("GivesAll", "VM.Audit Permissions.Modify")
    user("eve", ("/vms", "PVEVMAdmin"), groups="team")
    me = user("passer", ("/access", "PVEAuditor"), ("/access/groups/team", "PVEUserAdmin"), ("/vms", "GivesAll"), groups="shut")
    r, c = look(*me), Client(*me)
    print("   ", ways(r, 100), conditions(r, 100))
    every = "every right on /vms and give itself every right on it"
    want = f"make a limited API token for eve@pve and give it and eve@pve {every}" if NINE else f"make an API token for eve@pve and give this user {every}"
    same("passing on: claimed", ways(r, 100), [want])
    same("passing on: not itself", "uid=0(root)" in run_in(c, 100), False)
    status, made = c("POST", "/access/users/eve@pve/token/full", privsep=0)
    same("passing on: a token with all rights", status == 200, not NINE)
    if NINE:
        status, made = c("POST", "/access/users/eve@pve/token/part", privsep=1)
        same("passing on: a limited token", status, 200)
        t = Client("eve@pve!part", made["value"])
        same("passing on: it has no rights yet", "uid=0(root)" in run_in(t, 100), False)
        same("passing on: gives it some", c("PUT", "/access/acl", path="/vms", roles="Administrator", tokens="eve@pve!part")[0], 200)
    else:
        t = Client("eve@pve!full", made["value"])
    same("passing on: is root", "uid=0(root)" in run_in(t, 100), True)
    node("pveum user delete eve@pve; pveum user delete passer@pve; pveum group delete team; pveum group delete shut", check=False)


def groups_that_a_token_does_not_see():
    """A token does not see the groups of its user, but their permissions count for it as well."""
    role("Moder", "Sys.Modify")
    role("Giver", "Permissions.Modify")
    node("pveum group add hiders", check=False)
    # Without limits. The group takes the right to change a role away on /access.
    user("maker", ("/", "Moder"), groups="hiders")
    node("pveum acl modify /access --groups hiders --roles PVEAuditor --propagate 0")
    me = token("maker@pve", "own", 0)
    r, c = look(*me), Client(*me)
    same("own role: not claimed", full(r), [])
    same("own role: refused", c("PUT", "/access/roles/Moder", privs="Sys.Modify,Sys.Audit")[0], 403)
    node("pveum acl delete /access --groups hiders --roles PVEAuditor")
    # A group that takes all rights on a guest away.
    node("pveum acl modify /vms/101 --groups hiders --roles NoAccess")
    first = "give itself every right on /vms and give itself every right on it"
    for privsep in (0, 1):
        for groups in ("hiders", ""):
            user("maker", groups=groups)
            me = token("maker@pve", "own", privsep)
            for path, name in (("/vms", "Giver"), ("/access", "PVEAuditor")):
                node(f"pveum acl modify {path} --users maker@pve --roles {name} --propagate 0")
                if privsep:
                    node(f"pveum acl modify {path} --tokens '{me[0]}' --roles {name} --propagate 0")
            r, c = look(*me), Client(*me)
            title = f"token, privsep {privsep}, {'in' if groups else 'not in'} the group"
            found = [w for guest in r["guests"] if guest["id"] == 101 for w in guest["ways"]]
            # A token with limits has no right on guest 200 either, so its user could also be in the
            # group staff, which has an entry there. The report names both groups for all guests.
            names = 'groups "hiders" or "staff"' if privsep else 'group "hiders"'
            same(f"{title}: claimed", [(w["how"], w.get("only")) for w in found],
                 [(first, f"if maker@pve is not in the {names}")])
            status, answer = c("PUT", "/access/acl", path="/vms", roles="Administrator", users="maker@pve")
            same(f"{title}: its user", status, 200)
            if privsep:
                status, answer = c("PUT", "/access/acl", path="/vms", roles="Administrator", tokens=me[0])
                same(f"{title}: itself", status, 200)
            rights = (c("GET", "/access/permissions", path="/vms/101")[1] or {}).get("/vms/101", {})
            same(f"{title}: every right on the guest", "Permissions.Modify" in rights, not groups)
            node("pveum acl delete /vms --users maker@pve --roles Administrator", check=False)
    node("pveum user delete maker@pve; pveum group delete hiders", check=False)


def permissions_of_the_gone():
    """A group and a user that are gone, but whose permissions stay in the file."""
    # Without this group, which can do everything: to join it is easier.
    node("pveum acl delete / --groups admins --roles Administrator", check=False)
    me = user("maker", ("/access", "PVEAuditor"), ("/access", "PVEUserAdmin"))
    c = Client(*me)
    for kind, entry, want in (("group", "@ghosts", 'create the group "ghosts" again and create a new user in the group "ghosts", which gives it every right'),
                              ("user", "ghost@pve", "create the user ghost@pve again, which gives it every right")):
        node(f"echo 'acl:1:/:{entry}:Administrator:' >> /etc/pve/user.cfg; sleep 5")
        found = full(look(*me))
        # Version 8 also lets it make a token of root, which takes fewer steps.
        same(f"gone {kind}: claimed", found, [want if NINE else "make an API token for root@pam"])
        if kind == "group":
            same("gone group: not yet", admin_now(c), False)
            same("gone group: makes it", c("POST", "/access/groups", groupid="ghosts")[0], 200)
            print("   ", node("grep -E 'ghost' /etc/pve/user.cfg", check=False))
            same("gone group: joins", c("PUT", "/access/users/maker@pve", groups="ghosts", append=1)[0], 200)
            same("gone group: is admin", admin_now(c), True)
            same("gone group: joining alone retains the access override", full_admin_now(c), False)
            prove_new_administrator(c, "gone group", group="ghosts")
        else:
            same("gone user: makes it", c("POST", "/access/users", userid="ghost@pve", password="ghost-password", groups="staff")[0], 200)
            same("gone user: is admin", admin_now(Client("ghost@pve", "ghost-password")), True)
        node(f"pveum group delete ghosts; pveum user delete ghost@pve; sed -i '/ghost/d' /etc/pve/user.cfg; sleep 5", check=False)
    node("pveum acl modify / --groups admins --roles Administrator")
    # The sync of a realm can also leave the name of a user in a group. Nobody can be this user until somebody makes it again.
    role("OnlyUsers", "User.Modify")
    node("pveum user delete maker@pve; pveum group add keepers; pveum acl modify / --groups keepers --roles Administrator", check=False)
    me = user("maker", ("/access", "PVEAuditor"), ("/access/groups/keepers", "OnlyUsers"))
    c = Client(*me)
    node("sed -i 's/^group:keepers:.*/group:keepers:lost@pve::/' /etc/pve/user.cfg; sleep 5")
    listed = [group.get("users") for group in c("GET", "/access/groups")[1] if group["groupid"] == "keepers"]
    same("gone member: the group still has it", listed, ["lost@pve"])
    r = look(*me)
    same("gone member: not claimed", (full(r), "lost@pve" in str(r["maybe"]) + str(r["unknown"])), ([], False))
    same("gone member: no token", makes_token(c, "lost@pve") in (200, True), False)
    node("pveum user add lost@pve --password lost-password")
    same("gone member: back in the group", admin_now(Client("lost@pve", "lost-password")), True)
    way_in = full(look(*me))
    same("gone member: back: claimed", way_in, [] if NINE else ["make an API token for lost@pve, who can do everything"])
    same("gone member: back: a token on 8 only", makes_token(c, "lost@pve"), 403 if NINE else True)
    node("pveum user delete lost@pve; pveum user delete maker@pve; pveum group delete keepers", check=False)
    # A group that takes rights away can be deleted.
    node("pveum group add shut; pveum acl modify /vms/100 --groups shut --roles NoAccess")
    role("StepAgent", f"VM.Audit {AGENT}")
    role("Deleter", "Group.Allocate")
    me = user("maker", ("/access", "PVEAuditor"), ("/access/groups", "Deleter"), ("/vms", "StepAgent"), groups="shut")
    r, c = look(*me), Client(*me)
    print("   ", ways(r, 100))
    same("group in the way: claimed", len(ways(r, 100)), 1)
    same("group in the way: not yet", "uid=0(root)" in run_in(c, 100), False)
    same("group in the way: deletes it", c("DELETE", "/access/groups/shut")[0], 200)
    same("group in the way: is root", "uid=0(root)" in run_in(c, 100), True)
    node("pveum user delete maker@pve; pveum group delete shut", check=False)



"""Additional cases for lab/check.py, using its disposable-node fixtures and helpers."""


class _PriorGap:
    """Exclusive names, successful-create tracking and checked cleanup for these drafts."""

    def __init__(self, root, numbers, username, roles, stores=("disks",)):
        self.root, self.guests, self.accounts, self.roles = root, {}, [], []
        self.username, self.allowed_roles = username, set(roles)
        userid = username + "@pve"
        for path, field, reserved in (("/access/users", "userid", {userid}),
                                      ("/access/roles", "roleid", set(roles))):
            status, values = root("GET", path)
            assert status == 200 and not reserved & {v[field] for v in values}, (path, reserved)
        status, values = root("GET", "/access/acl")
        assert status == 200, (status, values)
        assert not any(v.get("ugid") == userid or v.get("roleid") in roles
                       or v.get("path") in {f"/vms/{n}" for n in numbers} for v in values), "reserved ACL already exists"
        status, values = root("GET", "/cluster/resources", type="vm")
        assert status == 200 and not set(numbers) & {int(v["vmid"]) for v in values}, "fixture VMID occupied"
        for number in numbers:
            status, available = root("GET", "/cluster/nextid", vmid=number)
            assert status == 200 and int(available) == number, (number, status, available)
            for storage in stores:
                status, volumes = root("GET", f"/nodes/pve/storage/{storage}/content", vmid=number)
                assert status == 200 and not volumes, (number, storage, status, volumes)

    def role(self, name, privileges):
        assert name in self.allowed_roles, name
        method, path = ("PUT", f"/access/roles/{name}") if name in self.roles else ("POST", "/access/roles")
        args = {} if name in self.roles else {"roleid": name}
        status, value = self.root(method, path, privs=privileges, **args)
        assert status == 200, (name, status, value)
        if name not in self.roles:
            self.roles.append(name)

    def user(self, name, *rights):
        import uuid
        assert name == self.username, name
        userid, secret = name + "@pve", "lab-" + uuid.uuid4().hex
        status, value = self.root("POST", "/access/users", userid=userid, password=secret)
        assert status == 200, (status, value)
        self.accounts.append(userid)
        for path, roles in rights:
            status, value = self.root("PUT", "/access/acl", path=path, users=userid, roles=roles, propagate=1)
            assert status == 200, (path, status, value)
        return userid, secret

    @staticmethod
    def identity(config):
        # These cases never change their system disk or guest name after create.
        return {k: str(config[k]).split(",", 1)[0] for k in ("name", "hostname", "rootfs", "scsi0") if k in config}

    def task(self, actor, method, path, kind, number, **params):
        result = actor.task(method, path, **params)
        if result == "OK":
            status, config = self.root("GET", f"/nodes/pve/{kind}/{number}/config")
            assert status == 200, (number, status, config)
            self.guests[kind, number] = self.identity(config)
        return result

    def remove(self, kind, number):
        base = f"/nodes/pve/{kind}/{number}"
        status, config = self.root("GET", base + "/config")
        if status in (404, 500) and "does not exist" in str(config):
            self.guests.pop((kind, number), None)
            return
        assert status == 200, (number, status, config)
        assert (kind, number) in self.guests, f"unclaimed/partial guest {number}; preserve for manual inspection"
        assert self.identity(config) == self.guests[kind, number], f"guest {number} changed identity"
        status, state = self.root("GET", base + "/status/current")
        assert status == 200, (number, status, state)
        if state["status"] != "stopped":
            assert self.root.task("POST", base + "/status/stop") == "OK", number
        assert self.root.task("DELETE", base, purge=1) == "OK", number
        self.guests.pop((kind, number), None)

    def finish(self, remove_guests, archive=None, image=None):
        import shlex
        from urllib.parse import quote
        errors = []
        try:
            remove_guests()
        except Exception as error:
            errors.append(str(error))
        # Keep dependent fixture files if guest cleanup failed; do not hide the failure.
        if not errors:
            for command in (["pvesm", "free", archive] if archive else None,
                            ["rm", "-f", "--", image] if image else None):
                if command:
                    try:
                        node(shlex.join(command))
                    except Exception as error:
                        errors.append(str(error))
        for kind, values in (("users", self.accounts), ("roles", self.roles)):
            for value in reversed(values):
                try:
                    status, result = self.root("DELETE", f"/access/{kind}/{quote(value, safe='')}")
                    assert status == 200, (status, result)
                except Exception as error:
                    errors.append(f"{kind}/{value}: {error}")
        assert not errors, "cleanup incomplete: " + "; ".join(errors)


def split_template_destinations():
    """Restore a template and start its clone with different rights at each destination."""
    import shlex

    root = Client(*ROOT)
    source, restored, final = 1960, 1961, 1962
    ids = {source, restored, final}
    gap = _PriorGap(root, ids, "split-template", ("SplitSource", "SplitRestore", "SplitFinal"),
                    stores=("disks", "nightly"))
    status, templates = root("GET", "/nodes/pve/storage/local/content", content="vztmpl")
    assert status == 200 and templates, "the lab needs a container template"
    template = templates[0]["volid"]
    source_rights = "VM.Audit VM.Backup"
    first_rights = {"VM.Audit", "VM.Allocate", "VM.Clone"}
    last_rights = {"VM.Audit", "VM.Allocate", "VM.PowerMgmt", "VM.Console"}
    archive = None

    def remove_targets():
        for number in (final, restored):
            gap.remove("lxc", number)

    try:
        made = gap.task(root, "POST", "/nodes/pve/lxc", "lxc", source, vmid=source, ostemplate=template,
                         rootfs="disks:1", unprivileged=1, cmode="shell", hostname="split-template")
        assert made == "OK", made
        node(f"pct template {source}")
        status, config = root("GET", f"/nodes/pve/lxc/{source}/config")
        assert status == 200 and config.get("template"), (status, config)
        gap.guests["lxc", source] = gap.identity(config)  # template conversion renamed the volume
        gap.role("SplitSource", source_rights)
        gap.role("SplitRestore", " ".join(sorted(first_rights)))
        gap.role("SplitFinal", " ".join(sorted(last_rights)))
        me = gap.user("split-template", (f"/vms/{source}", "SplitSource"),
                  (f"/vms/{restored}", "SplitRestore"), (f"/vms/{final}", "SplitFinal"),
                  ("/storage/disks", "PVEDatastoreUser"),
                  ("/storage/nightly", "PVEDatastoreUser"))
        c = Client(*me)
        assert c.task("POST", "/nodes/pve/vzdump", vmid=source,
                      storage="nightly", mode="stop") == "OK"
        archive = newest_backup(c, source)
        for stage, missing in ((None, None), ("restore", "VM.Clone"),
                               ("restore", "VM.Allocate"), ("final", "VM.Allocate"),
                               ("final", "VM.PowerMgmt"), ("final", "VM.Console")):
            remove_targets()
            gap.role("SplitRestore", " ".join(sorted(first_rights - {missing if stage == "restore" else None})))
            gap.role("SplitFinal", " ".join(sorted(last_rights - {missing if stage == "final" else None})))
            # Deleting a guest removes its ACL entry, including an entry for its next use.
            for number, name in ((restored, "SplitRestore"), (final, "SplitFinal")):
                node(f"pveum acl modify /vms/{number} --users split-template@pve --roles {name}")
            label = f"split template: {stage or 'complete'} {missing or ''}".strip()
            report = look(*me)
            claimed = any("restore" in how and "clone" in how for how in ways(report, source))
            same(label + ": reported", claimed, missing is None)
            result = gap.task(c, "POST", "/nodes/pve/lxc", "lxc", restored, vmid=restored, restore=1,
                            ostemplate=archive, storage="disks")
            if stage == "restore" and missing == "VM.Allocate":
                same(label + ": restore refused", result.startswith("403 "), True)
                continue
            assert result == "OK", result
            # Restoring the template does not require a console or power at this VMID.
            same(label + ": first destination has no power",
                 c("POST", f"/nodes/pve/lxc/{restored}/status/start")[0], 403)
            result = gap.task(c, "POST", f"/nodes/pve/lxc/{restored}/clone", "lxc", final,
                            newid=final, full=1, storage="disks")
            if missing in ("VM.Clone", "VM.Allocate"):
                same(label + ": clone refused", result.startswith("403 "), True)
                continue
            assert result == "OK", result
            result = c.task("POST", f"/nodes/pve/lxc/{final}/status/start")
            if missing == "VM.PowerMgmt":
                same(label + ": start refused", result.startswith("403 "), True)
                continue
            assert result == "OK", result
            if missing == "VM.Console":
                same(label + ": console refused",
                     c("POST", f"/nodes/pve/lxc/{final}/termproxy")[0], 403)
                continue
            shown = c.shell(f"/nodes/pve/lxc/{final}", [("\n", 3), ("id\n", 5)])
            same(label + ": root in the final clone", "uid=0(root)" in shown, True)
    finally:
        def cleanup_guests():
            remove_targets()
            gap.remove("lxc", source)
        gap.finish(cleanup_guests, archive=archive)


def creation_starts_a_container():
    """Check the older create-and-start permission against a real readable fixture disk."""
    import shlex

    root = Client(*ROOT)
    source, target = 1963, 1964
    gap = _PriorGap(root, {source, target}, "creation-start", ("CreationSource", "CreationStore", "CreationTarget"))
    status, templates = root("GET", "/nodes/pve/storage/local/content", content="vztmpl")
    assert status == 200 and templates, "the lab needs a container template"
    template = templates[0]["volid"]
    package = node("dpkg-query -W -f='${Version}' pve-container").strip()
    old = node("if dpkg --compare-versions " + shlex.quote(package) +
               " lt 6.1.12; then printf old; else printf new; fi").strip() == "old"
    print("    pve-container:", package)
    base = {"VM.Audit", "VM.Allocate", "VM.Config.Disk", "VM.Console"}

    def remove_target():
        # Proxmox's delete_mountpoint_volume checks the volume's owner and
        # leaves a foreign source volume intact; no raw /etc/pve edit is needed.
        gap.remove("lxc", target)

    try:
        result = gap.task(root, "POST", "/nodes/pve/lxc", "lxc", source, vmid=source, ostemplate=template,
                           rootfs="disks:1", unprivileged=1, hostname="creation-source", start=1)
        assert result == "OK", result
        node(f"pct exec {source} -- sh -c 'printf creation-stage-fixture > /root/creation-marker; "
             "chmod 600 /root/creation-marker'")
        assert root.task("POST", f"/nodes/pve/lxc/{source}/status/stop") == "OK"
        status, config = root("GET", f"/nodes/pve/lxc/{source}/config")
        assert status == 200
        volume = config["rootfs"].split(",")[0]
        gap.role("CreationSource", "VM.Audit")
        gap.role("CreationStore", "Datastore.Audit Datastore.Allocate Datastore.AllocateSpace")
        gap.role("CreationTarget", " ".join(sorted(base)))
        me = gap.user("creation-start", (f"/vms/{source}", "CreationSource"),
                  ("/storage/disks", "CreationStore"), ("/storage/local", "PVEAuditor"))
        c = Client(*me)
        cases = [("without power", base, old), ("with power", base | {"VM.PowerMgmt"}, True)]
        cases += [(f"without {missing}", (base | {"VM.PowerMgmt"}) - {missing}, False)
                  for missing in ("VM.Allocate", "VM.Config.Disk", "VM.Console")]
        for label, rights, possible in cases:
            remove_target()
            gap.role("CreationTarget", " ".join(sorted(rights)))
            node(f"pveum acl modify /vms/{target} --users creation-start@pve --roles CreationTarget")
            report = look(*me)
            claimed = any("attach its disk" in how and str(target) in how
                          for how in ways(report, source))
            same(f"creation: {label}: reported", claimed, possible)
            result = gap.task(c, "POST", "/nodes/pve/lxc", "lxc", target, vmid=target, ostemplate=template,
                            rootfs="disks:1", mp0=f"{volume},mp=/mnt/source",
                            password="creation-fixture-password", unprivileged=int(NINE), start=1)
            refused = (not old and "VM.PowerMgmt" not in rights) or not {
                "VM.Allocate", "VM.Config.Disk"} <= rights
            if refused:
                same(f"creation: {label}: create refused", result.startswith("403 "), True)
                continue
            assert result == "OK", result
            status, state = c("GET", f"/nodes/pve/lxc/{target}/status/current")
            same(f"creation: {label}: started in create", (status, state.get("status")), (200, "running"))
            if "VM.Console" not in rights:
                same(f"creation: {label}: console refused",
                     c("POST", f"/nodes/pve/lxc/{target}/termproxy")[0], 403)
                continue
            shown = c.shell(f"/nodes/pve/lxc/{target}", [
                ("\n", 3), ("root\n", 3), ("creation-fixture-password\n", 4),
                ("cat /mnt/source/root/creation-marker\n", 4)])
            same(f"creation: {label}: read the fixture", "creation-stage-fixture" in shown, True)
            if "VM.PowerMgmt" not in rights:
                same("creation: old exception grants no later power",
                     c("POST", f"/nodes/pve/lxc/{target}/status/stop")[0], 403)
                assert root.task("POST", f"/nodes/pve/lxc/{target}/status/stop") == "OK"
                same("creation: old exception grants no later start",
                     c("POST", f"/nodes/pve/lxc/{target}/status/start")[0], 403)
    finally:
        def cleanup_guests():
            remove_target()
            gap.remove("lxc", source)
        gap.finish(cleanup_guests)


def restore_without_a_missing_cd():
    """Restore a disposable Linux backup, remove its lost CD, and explicitly start it."""
    import shlex
    import uuid
    import time

    root = Client(*ROOT)
    source, target = 1965, 1966
    roles = ("RestoreMediaSource", "RestoreMediaTarget", "RestoreMediaBackup")
    gap = _PriorGap(root, {source, target}, "restore-media", roles, stores=("disks", "nightly"))
    status, original = root("GET", "/nodes/pve/qemu/101/status/current")
    assert status == 200 and original.get("status") == "stopped", "lab source 101 must be stopped; it is not changed here"
    image = "local:iso/qvg05-" + uuid.uuid4().hex + ".iso"
    path = node("pvesm path " + shlex.quote(image)).strip()
    assert path.startswith("/") and "\n" not in path
    quoted = shlex.quote(path)
    node(f"test ! -e {quoted}")
    archive = None
    image_owned = False
    base = {"VM.Audit", "VM.Allocate", "VM.Console", "VM.PowerMgmt", "VM.Config.CDROM"}

    def remove(number):
        gap.remove("qemu", number)

    try:
        # Only clone the existing Alpine fixture; all changes are on reserved disposable IDs.
        assert gap.task(root, "POST", "/nodes/pve/qemu/101/clone", "qemu", source, newid=source,
                         full=1, storage="disks") == "OK"
        status, cfg = root("GET", f"/nodes/pve/qemu/{source}/config")
        assert status == 200
        deleted = [key for key in cfg if key.startswith("net") and key[3:].isdigit()]
        deleted += [key for key, value in cfg.items()
                    if key.startswith(("ide", "sata", "scsi")) and "cloudinit" in str(value)]
        if deleted:
            assert root("PUT", f"/nodes/pve/qemu/{source}/config",
                        delete=",".join(deleted))[0] == 200
        node("mkdir -p " + shlex.quote(path.rsplit("/", 1)[0]))
        node(shlex.join(["python3", "-c", "import sys; f=open(sys.argv[1],'xb'); f.truncate(1048576); f.close()", path]))
        image_owned = True
        assert root("PUT", f"/nodes/pve/qemu/{source}/config", agent=0,
                    kvm=0, cpu="qemu64", serial0="socket", ostype="l26", ide2=image + ",media=cdrom")[0] == 200
        assert root.task("POST", "/nodes/pve/vzdump", vmid=source,
                         storage="nightly", mode="stop") == "OK"
        archive = newest_backup(root, source)
        node("rm -- " + quoted)
        image_owned = False
        gap.role(roles[0], "VM.Audit")
        gap.role(roles[1], " ".join(sorted(base)))
        gap.role(roles[2], "Datastore.Audit Datastore.Allocate")
        me = gap.user("restore-media", (f"/vms/{source}", roles[0]),
                  (f"/vms/{target}", roles[1]), ("/storage/nightly", roles[2]),
                  ("/storage/disks", "PVEDatastoreUser"), ("/storage/local", "PVEAuditor"))
        c = Client(*me)
        for missing in (None, "VM.Allocate", "VM.Config.CDROM", "VM.PowerMgmt", "VM.Console"):
            remove(target)
            rights = base - {missing}
            gap.role(roles[1], " ".join(sorted(rights)))
            node(f"pveum acl modify /vms/{target} --users restore-media@pve --roles {roles[1]}")
            label = "restore media: " + ("all rights" if missing is None else "without " + missing)
            report = look(*me)
            claimed = any("restore" in how and "take out its CD" in how
                          and str(target) in how for how in ways(report, source))
            same(label + ": reported", claimed, missing is None)
            result = gap.task(c, "POST", "/nodes/pve/qemu", "qemu", target, vmid=target,
                            archive=archive, storage="disks", unique=1)
            if missing == "VM.Allocate":
                same(label + ": restore refused", result.startswith("403 "), True)
                continue
            assert result == "OK", result
            status, _ = c("PUT", f"/nodes/pve/qemu/{target}/config", ide2="none,media=cdrom")
            if missing == "VM.Config.CDROM":
                same(label + ": cannot take out the medium", status, 403)
                continue
            same(label + ": takes out the medium", status, 200)
            result = c.task("POST", f"/nodes/pve/qemu/{target}/status/start")
            if missing == "VM.PowerMgmt":
                same(label + ": separate start refused", result.startswith("403 "), True)
                continue
            assert result == "OK", result
            if missing == "VM.Console":
                same(label + ": console refused",
                     c("POST", f"/nodes/pve/qemu/{target}/termproxy")[0], 403)
                continue
            # Verify the report's boot-menu condition in the owned Alpine guest.
            base_path = f"/nodes/pve/qemu/{target}"
            shown = ""
            for attempt in range(4):
                assert c.task("POST", base_path + "/status/stop") == "OK"
                assert c.task("POST", base_path + "/status/start") == "OK"
                for _ in range(30 + 20 * attempt):
                    c("PUT", base_path + "/sendkey", key="esc")
                    time.sleep(0.2)
                shown = c.shell(base_path, [("\x15", 1), ("virt init=/bin/sh\r", 90),
                                             ("\r", 3), ("id\r", 8)])
                if "uid=0" in shown:
                    break
            same(label + ": root in restored Linux", "uid=0" in shown, True)
    finally:
        def cleanup_guests():
            remove(target)
            remove(source)
        gap.finish(cleanup_guests, archive=archive, image=path if image_owned else None)


def boot_an_already_attached_cd():
    """Boot the lab ISO without granting image access or permission to replace the CD."""
    import re
    import uuid
    root = Client(*ROOT)
    number = 1967
    gap = _PriorGap(root, {number}, "attached-cd", ("AttachedCd",))
    status, original = root("GET", "/nodes/pve/qemu/101/status/current")
    assert status == 200 and original.get("status") == "stopped", "lab source 101 must be stopped; it is not changed here"
    image = "local:iso/alpine-virt.iso"
    status, images = root("GET", "/nodes/pve/storage/local/content", content="iso")
    assert status == 200 and any(entry["volid"] == image for entry in images)
    base_path = f"/nodes/pve/qemu/{number}"
    rights = {"VM.Audit", "VM.Console", "VM.PowerMgmt"}
    try:
        assert gap.task(root, "POST", "/nodes/pve/qemu/101/clone", "qemu", number, newid=number,
                         full=1, storage="disks") == "OK"
        status, cfg = root("GET", base_path + "/config")
        assert status == 200
        assert cfg.get("scsi0") and "cloudinit" not in cfg["scsi0"], "the fixture needs its real system disk on scsi0"
        deleted = [key for key in cfg if key.startswith("net") and key[3:].isdigit()]
        deleted += [key for key, value in cfg.items()
                    if key.startswith(("ide", "sata", "scsi")) and "cloudinit" in str(value)]
        if deleted:
            assert root("PUT", base_path + "/config", delete=",".join(deleted))[0] == 200
        # The Windows hint removes the unrelated Linux disk boot-menu candidate from the report.
        # The cloned disk is still the lab's Alpine fixture; the test boots the separate ISO.
        # PVE uses strict boot indexes: leave the data disk attached but never boot from it.
        status, result = root("PUT", base_path + "/config", agent=0, ostype="win11",
                              kvm=0, cpu="qemu64", serial0="socket",
                              ide2=image + ",media=cdrom")
        assert status == 200, ("attach CD", status, result)
        # Adding a CD can append it to the old boot order after processing a boot key.
        # Complete that synchronous update before setting the boot order by itself.
        status, result = root("PUT", base_path + "/config", boot="order=ide2")
        assert status == 200, ("set CD-only boot", status, result)
        status, prepared = root("GET", base_path + "/config")
        assert status == 200, (status, prepared)
        print("    G07 prepared boot: " + json.dumps({
            key: prepared.get(key) for key in ("boot", "bios", "ide2", "scsi0")}), flush=True)
        assert prepared.get("boot") == "order=ide2", "attached-CD fixture allows disk fallback"
        assert prepared.get("bios", "seabios") == "seabios", "fixture needs SeaBIOS strict boot"
        medium = prepared.get("ide2", "").split(",")
        assert medium[0] == image and "media=cdrom" in medium, "attached-CD fixture medium changed"
        assert prepared.get("scsi0") == cfg["scsi0"], "attached-CD fixture data disk changed"
        gap.role("AttachedCd", " ".join(sorted(rights)))
        me = gap.user("attached-cd", (f"/vms/{number}", "AttachedCd"))
        c = Client(*me)
        for missing in ("VM.PowerMgmt", "VM.Console", None):
            status, state = root("GET", base_path + "/status/current")
            assert status == 200, (status, state)
            if state.get("status") != "stopped":
                assert root.task("POST", base_path + "/status/stop") == "OK"
            gap.role("AttachedCd", " ".join(sorted(rights - {missing})))
            settle()
            label = "attached CD: " + ("all rights" if missing is None else "without " + missing)
            report = look(*me)
            claim = any("start it from an attached CD" in how for how in ways(report, number))
            same(label + ": reported", claim, missing is None)
            same(label + ": cannot replace medium",
                 c("PUT", base_path + "/config", ide2="none,media=cdrom")[0], 403)
            result = c.task("POST", base_path + "/status/start")
            if missing == "VM.PowerMgmt":
                same(label + ": start refused", result.startswith("403 "), True)
                continue
            assert result == "OK", result
            if missing == "VM.Console":
                same(label + ": console refused", c("POST", base_path + "/termproxy")[0], 403)
                continue
            # A stopped guest starts from its existing boot order; no setting is changed by c.
            finished = uuid.uuid4().hex
            commands = ("printf 'ISO_ROOT='; awk '$2==\"/\"{print $3; exit}' /proc/mounts; "
                        "ls -d /media/*/apks; modprobe ext4; mkdir -p /disk; "
                        "for d in /dev/sda /dev/sda[1-9]; do "
                        "mount -o ro,noload $d /disk 2>/dev/null || continue; "
                        "cat /disk/etc/passwd; umount /disk; done; "
                        f"printf '\\n%s%s\\n' 'G07_DONE_' '{finished}'\n")
            # Input during the ISO countdown stops automatic boot. Wait passively for login.
            # Keep one connection and send each input once, only after its preceding prompt.
            # The completion line is assembled by printf: an echoed command cannot match it.
            try:
                shown = c.shell(base_path, [
                    ("", 300, r"(?:^|[\r\n])[^\r\n]*login:\s*$"),
                    ("root\n", 180, r"(?:^|[\r\n])[^\r\n]*[~/:][^\r\n]*# ?$"),
                    (commands, 180, rf"(?:^|[\r\n])G07_DONE_{finished}\r?\n"),
                ], trace="G07 attached CD")
            except AssertionError as error:
                raise AssertionError(
                    "attached-CD live boot failed; inspect the full console for CD loading "
                    "versus disk root/password prompts: " + str(error)) from error
            shown = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", shown)
            same(label + ": CD system is running",
                 bool(re.search(r"(?:^|[\r\n])/media/[^\s]*/apks[ \t]*[\r\n]", shown)), True)
            # An inserted CD can also be mounted by an installed disk system.
            # Require the live Alpine system's in-memory root, not only /apks.
            same(label + ": live system has a RAM root",
                 bool(re.search(r"(?:^|[\r\n])ISO_ROOT=(?:rootfs|tmpfs)[\r\n]", shown)), True)
            same(label + ": reads its own fixture disk", "root:x:0:0" in shown, True)
    finally:
        gap.finish(lambda: gap.remove("qemu", number))


"""Draft cases for lab-check.py's disposable node; defining these functions runs nothing.

Load with the existing Client, ROOT, node, role, user, look and same helpers after review.
These cases use new names and VM IDs only. G11 checks cloud-init API configuration, not
Windows or Cloudbase-Init inside a real guest. G12 checks login and effective API rights,
not a guest-agent command. Neither function is called by this file.
"""


def _access_gap_free(root, prefix, number):
    """Abort before any write if the reserved namespace or VM ID already exists."""
    for path, field in (("/access/users", "userid"), ("/access/groups", "groupid"),
                        ("/access/roles", "roleid")):
        status, entries = root("GET", path)
        assert status == 200, (path, status, entries)
        assert not any(entry[field].startswith(prefix) for entry in entries), (path, prefix)
    status, entries = root("GET", "/access/acl")
    assert status == 200, (status, entries)
    assert not any(entry.get("ugid", "").startswith(prefix)
                   or entry.get("roleid", "").startswith(prefix)
                   or prefix in entry.get("path", "")
                   or entry.get("path") == f"/vms/{number}" for entry in entries), prefix
    status, entries = root("GET", "/cluster/resources", type="vm")
    assert status == 200 and number not in {int(entry["vmid"]) for entry in entries}, number
    status, available = root("GET", "/cluster/nextid", vmid=number)
    assert status == 200 and int(available) == number, (number, status, available)
    status, volumes = root("GET", "/nodes/pve/storage/disks/content", vmid=number)
    assert status == 200 and not volumes, (number, status, volumes)


def _access_gap_role(root, name, privileges, owned):
    method, path = ("PUT", f"/access/roles/{name}") if name in owned else ("POST", "/access/roles")
    params = {} if name in owned else {"roleid": name}
    status, data = root(method, path, privs=" ".join(sorted(privileges)), **params)
    assert status == 200, (name, status, data)
    if name not in owned:
        owned.append(name)


def _access_gap_user(root, name, owned, *rights, groups=""):
    import uuid
    userid, secret = name + "@pve", "lab-" + uuid.uuid4().hex
    status, data = root("POST", "/access/users", userid=userid, password=secret, groups=groups)
    assert status == 200, (userid, status, data)
    owned.append(userid)
    for path, role_name in rights:
        _access_gap_acl(root, path, userid, role_name)
    return userid, secret


def _access_gap_group(root, name, owned):
    status, data = root("POST", "/access/groups", groupid=name)
    assert status == 200, (name, status, data)
    if name not in owned:
        owned.append(name)


def _access_gap_reset_password(userid):
    # change_password has allowtoken=0, including the runner's ROOT token.
    # Root's local CLI performs fixture reset, never the tested actor's change.
    import shlex
    import uuid
    node(shlex.join(["pvesh", "set", "/access/password", "--userid", userid,
                     "--password", "reset-" + uuid.uuid4().hex]))


def _access_gap_acl(root, path, owner, name, group=False):
    params = {"groups" if group else "users": owner, "roles": name, "propagate": 1}
    status, data = root("PUT", "/access/acl", path=path, **params)
    assert status == 200, (path, owner, name, status, data)


def _access_gap_remove_vm(root, number, name):
    """Only remove the VM created by this case; check its name before cleanup."""
    base = f"/nodes/pve/qemu/{number}"
    status, data = root("GET", base + "/config")
    if status in (404, 500) and "does not exist" in str(data):
        return
    assert status == 200 and data.get("name") == name, (number, status, data)
    status, state = root("GET", base + "/status/current")
    assert status == 200, (status, state)
    if state["status"] != "stopped":
        assert root.task("POST", base + "/status/stop") == "OK"
    # Unreferenced volumes sharing this number may predate this case.
    assert root.task("DELETE", base, purge=1) == "OK"


def _access_gap_cleanup(root, number, name, users, groups, roles):
    """Try every cleanup step even if another one fails, then report all errors."""
    from urllib.parse import quote

    errors = []
    try:
        _access_gap_remove_vm(root, number, name)
    except Exception as error:
        errors.append(str(error))
    for kind, names in (("users", users), ("groups", groups), ("roles", roles)):
        for item in names:
            try:
                status, data = root("DELETE", f"/access/{kind}/{quote(item, safe='')}")
                if status != 200 and "does not exist" not in str(data):
                    errors.append(f"remove {kind}/{item}: {status} {data}")
            except Exception as error:
                errors.append(f"remove {kind}/{item}: {error}")
    assert not errors, "\n".join(errors)


def _access_gap_stopped(root, number, seconds=90):
    """Wait for both views of a rebuilt fixture; never start or stop it here."""
    settle()
    began = time.monotonic()
    while True:
        status, direct = root("GET", f"/nodes/pve/qemu/{number}/status/current")
        listed, resources = root("GET", "/cluster/resources", type="vm")
        matches = [entry for entry in resources if str(entry.get("vmid")) == str(number)] \
            if listed == 200 and isinstance(resources, list) else []
        sample = {"vmid": number, "elapsed": round(time.monotonic() - began, 1),
                  "direct_code": status, "direct": direct,
                  "cluster_code": listed, "cluster": matches if listed == 200 else resources}
        print("    G11 fixture state: " + json.dumps(sample, sort_keys=True), flush=True)
        if (status == 200 and isinstance(direct, dict) and direct.get("status") == "stopped"
                and len(matches) == 1 and matches[0].get("status") == "stopped"
                and matches[0].get("type") == "qemu" and matches[0].get("node") == "pve"):
            return
        left = seconds - (time.monotonic() - began)
        assert left > 0, f"G11 VM {number} did not become stopped in both status views"
        time.sleep(min(5, left))


def complementary_guest_permissions():
    """G11 candidate: one cloud-init API request needs both accounts' combined rights."""
    prefix, number = "qvg11", 1984
    root = Client(*ROOT)
    _access_gap_free(root, prefix, number)
    actor_name, target_name, team = prefix + "-actor", prefix + "-target", prefix + "-team"
    owned = {"users": [], "groups": [], "roles": []}
    names = {name: prefix + name for name in ("Users", "Realm", "Cloud", "Media")}
    rights = {"Users": {"User.Modify"}, "Realm": {"Realm.AllocateUser"},
              "Cloud": {"VM.Audit", "VM.Allocate", "VM.Config.Cloudinit"},
              "Media": {"VM.Audit", "VM.Config.CDROM", "VM.PowerMgmt"}}
    vm_name = prefix + "-api-only"
    base = f"/nodes/pve/qemu/{number}"
    # Older access-control permits an unlimited token for another group member.
    # Missing Realm.AllocateUser is then only a password-route negative.
    import shlex
    package = node("dpkg-query -W -f='${Version}' libpve-access-control").strip()
    legacy_tokens = node("if dpkg --compare-versions " + shlex.quote(package) +
                         " lt 9.2.1; then printf old; else printf new; fi").strip() == "old"
    print("    libpve-access-control:", package)
    try:
        status, data = root("GET", "/nodes/pve/storage/disks/status")
        assert status == 200 and data.get("active"), (status, data)
        _access_gap_group(root, team, owned["groups"])
        for name, privileges in rights.items():
            _access_gap_role(root, names[name], privileges, owned["roles"])
        actor = _access_gap_user(root, actor_name, owned["users"], ("/access", "PVEAuditor"),
                     (f"/access/groups/{team}", names["Users"]),
                     ("/access/realm/pve", names["Realm"]))
        target = _access_gap_user(root, target_name, owned["users"], groups=team)
        c = Client(*actor)
        cases = ((None, None), ("Cloud", "VM.Allocate"), ("Cloud", "VM.Config.Cloudinit"),
                 ("Media", "VM.Config.CDROM"), ("Media", "VM.PowerMgmt"),
                 ("Users", "User.Modify"), ("Realm", "Realm.AllocateUser"))
        for which, missing in cases:
            import uuid
            # A successful earlier case must not leave the next case a known password.
            _access_gap_reset_password(target[0])
            for name, privileges in rights.items():
                _access_gap_role(root, names[name], privileges - {missing if name == which else None}, owned["roles"])
            result = root.task("POST", "/nodes/pve/qemu", vmid=number, name=vm_name,
                               memory=512, kvm=0, cpu="qemu64", ostype="win11", ide2="none,media=cdrom")
            assert result == "OK", result
            try:
                _access_gap_acl(root, f"/vms/{number}", actor[0], names["Cloud"])
                _access_gap_acl(root, f"/vms/{number}", target[0], names["Media"])
                label = "G11 " + (missing or "complete")
                _access_gap_stopped(root, number)
                report = look(*actor)
                guest = next((item for item in report["guests"] if item["id"] == number), {})
                same(label + ": scans the stopped fixture", guest.get("status"), "stopped")
                found = [step for guest in report["guests"] if guest["id"] == number
                         for step in guest["ways"] if "cloud-init drive" in step["how"]]
                waits = ("once somebody", "after its next restart", "once it runs")
                complete = any(not any(wait in step.get("only", "") for wait in waits)
                               for step in found)
                token_alternative = missing == "Realm.AllocateUser" and legacy_tokens
                same(label + ": reported complete sequence", complete, missing is None or token_alternative)
                for step in found:
                    same(label + ": keeps Cloudbase-Init condition",
                         "Cloudbase-Init" in step.get("only", ""), True)
                    if missing == "VM.PowerMgmt":
                        same(label + ": needs somebody to start the stopped fixture",
                             "once somebody starts it" in step.get("only", ""), True)
                secret = "changed-" + uuid.uuid4().hex
                status, data = c("PUT", "/access/password", userid=target[0], password=secret,
                                 confirmation_password=actor[1])
                if missing in ("User.Modify", "Realm.AllocateUser"):
                    same(label + ": password change refused", status, 403)
                    if not token_alternative:
                        continue
                    status, created = c("POST", f"/access/users/{target[0]}/token/legacy", privsep=0)
                    assert status == 200, (status, created)
                    recipient = Client(target[0] + "!legacy", created["value"])
                else:
                    assert status == 200, (status, data)
                    recipient = Client(target[0], secret)
                status, data = c("PUT", "/access/acl", path=f"/vms/{number}", users=target[0],
                                 roles=names["Cloud"], propagate=1)
                if missing == "VM.Allocate":
                    same(label + ": delegation refused", status, 403)
                    continue
                assert status == 200, (status, data)
                status, data = recipient("PUT", base + "/config", ide2="disks:cloudinit")
                if missing in ("VM.Config.Cloudinit", "VM.Config.CDROM"):
                    same(label + ": cloud-init drive rejected", status, 403)
                    continue
                assert status == 200, (status, data)
                same(label + ": sets cloud-init credentials",
                     recipient("PUT", base + "/config", cipassword="G11-owned-fixture-password")[0], 200)
                status, config = root("GET", base + "/config")
                assert status == 200, (status, config)
                same(label + ": cloud-init drive configured", "cloudinit" in config.get("ide2", ""), True)
                status, data = recipient("GET", "/access/permissions", path=f"/vms/{number}")
                assert status == 200, (status, data)
                same(label + ": separate start privilege",
                     "VM.PowerMgmt" in data.get(f"/vms/{number}", {}), missing != "VM.PowerMgmt")
                if missing == "VM.PowerMgmt":
                    same(label + ": start request refused", recipient("POST", base + "/status/start")[0], 403)
                else:
                    # The VM intentionally has no Windows system disk. This
                    # checks API power permission, not Cloudbase-Init execution.
                    same(label + ": start request accepted", recipient.task("POST", base + "/status/start"), "OK")
                print("    G11 checks API configuration only; no Windows guest or Cloudbase-Init execution.")
            finally:
                _access_gap_remove_vm(root, number, vm_name)
    finally:
        # Cleanup also checks the VM name if creation failed after leaving a configuration.
        _access_gap_cleanup(root, number, vm_name, owned["users"], owned["groups"], owned["roles"])


def password_before_group_deletion():
    """G12 candidate: retain the original account through preparation, then use the new login."""
    prefix, number = "qvg12", 1985
    root = Client(*ROOT)
    _access_gap_free(root, prefix, number)
    actor_name, target_name, deny = prefix + "-actor", prefix + "-target", prefix + "-deny"
    owned = {"users": [], "groups": [], "roles": []}
    names = {name: prefix + name for name in ("Users", "Realm", "Groups", "See", "Agent")}
    agent = "VM.GuestAgent.Unrestricted" if NINE else "VM.Monitor"
    rights = {"Users": {"User.Modify"}, "Realm": {"Realm.AllocateUser"},
              "Groups": {"Group.Allocate"}, "See": {"VM.Audit"}, "Agent": {"VM.Audit", agent}}
    vm_name = prefix + "-permissions-only"
    try:
        result = root.task("POST", "/nodes/pve/qemu", vmid=number, name=vm_name,
                           memory=512, kvm=0, cpu="qemu64", ostype="win11", agent=1)
        assert result == "OK", result
        # Running firmware is enough for permission discovery; there is no OS
        # or agent, so every reported guest-agent operation remains conditional.
        assert root.task("POST", f"/nodes/pve/qemu/{number}/status/start") == "OK"
        settle()
        for name, privileges in rights.items():
            _access_gap_role(root, names[name], privileges, owned["roles"])
        actor = _access_gap_user(root, actor_name, owned["users"], ("/access", "PVEAuditor"),
                     (f"/access/groups/{deny}", names["Users"]),
                     ("/access/realm/pve", names["Realm"]),
                     ("/access/groups", names["Groups"]), (f"/vms/{number}", names["See"]))
        target = _access_gap_user(root, target_name, owned["users"])
        _access_gap_acl(root, "/vms", target[0], names["Agent"])
        c = Client(*actor)
        cases = ((None, None), ("Groups", "Group.Allocate"), ("Users", "User.Modify"),
                 ("Realm", "Realm.AllocateUser"), ("Agent", agent), (None, "own NoAccess"))
        for which, missing in cases:
            import uuid
            _access_gap_reset_password(target[0])
            for name, privileges in rights.items():
                _access_gap_role(root, names[name], privileges - {missing if name == which else None}, owned["roles"])
            _access_gap_group(root, deny, owned["groups"])
            try:
                status, data = root("PUT", "/access/users/" + target[0], groups=deny)
                assert status == 200, (status, data)
                _access_gap_acl(root, f"/vms/{number}", deny, "NoAccess", group=True)
                if missing == "own NoAccess":
                    _access_gap_acl(root, f"/vms/{number}", target[0], "NoAccess")
                label = "G12 " + (missing or "complete")
                report = look(*actor)
                found = [step for guest in report["guests"] if guest["id"] == number
                         for step in guest["ways"] if "guest agent" in step["how"]
                         and "set a new password" in step["how"] and "delete the group" in step["how"]]
                same(label + ": reported sequence", bool(found), missing is None)
                same(label + ": clearing groups is not an alternative",
                     c("PUT", "/access/users/" + target[0], groups="")[0], 403)
                secret = "changed-" + uuid.uuid4().hex
                status, data = c("PUT", "/access/password", userid=target[0], password=secret,
                                 confirmation_password=actor[1])
                if missing in ("User.Modify", "Realm.AllocateUser"):
                    same(label + ": password change refused", status, 403)
                    continue
                assert status == 200, (status, data)
                before = Client(target[0], secret)
                status, prior = before("GET", "/access/permissions", path=f"/vms/{number}")
                assert status == 200, (status, prior)
                same(label + ": target blocked before group deletion", agent in prior.get(f"/vms/{number}", {}), False)
                status, data = c("DELETE", "/access/groups/" + deny)
                if missing == "Group.Allocate":
                    same(label + ": deletion refused", status, 403)
                    continue
                assert status == 200, (status, data)
                same(label + ": password change after deletion is no longer allowed",
                     c("PUT", "/access/password", userid=target[0], password=secret,
                       confirmation_password=actor[1])[0], 403)
                recipient = Client(target[0], secret)
                status, data = recipient("GET", "/access/permissions", path=f"/vms/{number}")
                assert status == 200, (status, data)
                same(label + ": rights after actual login",
                     agent in data.get(f"/vms/{number}", {}), missing is None)
                print("    G12 checks password preparation, deletion, login and API rights; no guest-agent execution.")
            finally:
                status, data = root("DELETE", "/access/groups/" + deny)
                assert status == 200 or "does not exist" in str(data), (status, data)
                if missing == "own NoAccess":
                    status, data = root("PUT", "/access/acl", path=f"/vms/{number}", users=target[0],
                                        roles="NoAccess", delete=1)
                    assert status == 200, (status, data)
    finally:
        _access_gap_cleanup(root, number, vm_name, owned["users"], owned["groups"], owned["roles"])


# Extra acceptance cases share the runner's existing clients and fixtures.
def missing_realm_accounts():
    from lab.gap_realms import realm_gap_cases_with_provider
    realm_gap_cases_with_provider(sys.modules[__name__])


def disk_reassignment_paths():
    from lab.gap_reassignment import disk_reassignment_with_storage
    disk_reassignment_with_storage(sys.modules[__name__], Client(*ROOT), qemu_seed=102)


def fixed_disk_helpers():
    from lab.gap_disk_helpers import disk_helper_gap_cases
    disk_helper_gap_cases(sys.modules[__name__])


def settings_across_pools():
    from lab.gap_pool_settings import pool_setting_stages
    pool_setting_stages(sys.modules[__name__])


def disk_copy_folder_helper():
    from lab.gap_disk_helpers import disk_folder_helper_gap_cases
    disk_folder_helper_gap_cases(sys.modules[__name__])


def midnight_pool_donation():
    import midnight_release
    midnight_release.pool_donation(globals())


def midnight_root_denial():
    import midnight_release
    midnight_release.root_denial(globals())


def midnight_empty_properties():
    import midnight_release
    midnight_release.empty_properties(globals())


def midnight_prune_names():
    import midnight_release
    midnight_release.prune_names(globals())


def next_restore_pool_start():
    import next_release
    next_release.restore_pool_start(globals())


def next_restore_protection():
    import next_release
    next_release.restore_protection(globals())


def next_managed_cloud_slots():
    import next_release
    next_release.managed_cloud_slots(globals())
    next_release.cloud_seed_cd(globals(), full=True)


def next_cloud_seed_cd():
    import next_release
    next_release.cloud_seed_cd(globals())


def next_attached_boot_disk():
    import next_release
    next_release.attached_boot_disk(globals())


def next_current_template_config():
    import next_release
    next_release.current_template_config(globals())


def next_current_guest_state():
    import next_release
    next_release.current_guest_state(globals())


def next_current_guest_lock():
    import next_release
    next_release.current_guest_lock(globals())


def next_inactive_helper():
    import next_release
    next_release.inactive_helper(globals())


def next_realm_helper():
    import next_release
    from lab.gap_realms import realm_gap_cases_with_provider

    def verify(_lab, *, provider_ready):
        assert provider_ready
        next_release.realm_helper(globals())

    realm_gap_cases_with_provider(sys.modules[__name__], cases=verify)


def next_provider_after_groups():
    import next_release
    from lab.gap_realms import realm_gap_cases_with_provider

    def verify(_lab, *, provider_ready):
        assert provider_ready
        next_release.provider_after_groups(globals())

    realm_gap_cases_with_provider(sys.modules[__name__], cases=verify)


ISOLATED_CASES = frozenset({
    'midnight_pool_donation',
    'midnight_root_denial',
    'midnight_empty_properties',
    'midnight_prune_names',
    'boot_an_already_attached_cd',
    'complementary_guest_permissions',
    'creation_starts_a_container',
    'disk_copy_folder_helper',
    'disk_reassignment_paths',
    'fixed_disk_helpers',
    'missing_realm_accounts',
    'next_attached_boot_disk',
    'next_cloud_seed_cd',
    'next_current_template_config',
    'next_current_guest_state',
    'next_current_guest_lock',
    'next_inactive_helper',
    'next_managed_cloud_slots',
    'next_provider_after_groups',
    'next_realm_helper',
    'next_restore_pool_start',
    'next_restore_protection',
    'password_before_group_deletion',
    'restore_without_a_missing_cd',
    'settings_across_pools',
    'split_template_destinations',
})


ROOT = None  # a token of root@pam, only to look things up


def main():
    global ROOT
    print(node("pveversion -v | grep -E '^(pve-manager|pve-container|qemu-server|lxc-pve|proxmox-kernel.*:|libpve-(access-control|storage-perl|guest-common-perl)):'"))
    print(node("qm list; pct list; pvesm status; pvesm list nightly; pvesm list vault"))
    node("pveum group add admins; pveum group add staff; pveum acl modify / --groups admins --roles Administrator; "
         "pveum acl modify /vms/200 --groups staff --roles PVEAuditor")
    ROOT = token("root@pam", "all", 0)
    # The bridge as an installed node has it, so that the node lists it
    node("grep -q 'iface vmbr0' /etc/network/interfaces || printf '\\nauto vmbr0\\niface vmbr0 inet static\\n\\taddress 10.10.10.1/24\\n"
         "\\tbridge-ports none\\n\\tbridge-stp off\\n\\tbridge-fd 0\\n' >> /etc/network/interfaces")
    node("for i in 100 102; do qm start $i; done")
    print(node("for i in 200 201; do pct start $i || { cat /sys/module/apparmor/parameters/enabled; aa-status | head -5; "
               "systemctl --no-pager status lxcfs lab-bridge | head -30; ip -br a; pct start $i --debug 2>&1 | tail -50; dmesg | tail -15; }; done 2>&1"))
    same("guest 100 is up", agent_up(100), True)
    same("guest 102 is up", agent_up(102), True)
    only, part = sys.argv[1:], os.environ.get("PART")
    cases = (midnight_pool_donation, midnight_root_denial, midnight_empty_properties, midnight_prune_names, next_current_guest_lock, next_current_guest_state, next_provider_after_groups, next_managed_cloud_slots,
                 next_restore_protection, next_realm_helper,
                 next_inactive_helper, next_restore_pool_start,
                 next_cloud_seed_cd, next_attached_boot_disk, next_current_template_config,
                 missing_realm_accounts, disk_reassignment_paths, fixed_disk_helpers, disk_copy_folder_helper, settings_across_pools, split_template_destinations, creation_starts_a_container, restore_without_a_missing_cd, boot_an_already_attached_cd, complementary_guest_permissions, password_before_group_deletion,
                 withdrawn_change, back_to_a_snapshot, folder_and_memory, folder_with_a_new_guest, copy_opens_all, containers_open_disks, new_guest_opens_a_disk, monitor_keys, passing_on, groups_of_a_provider, permissions_of_the_gone, groups_that_a_token_does_not_see, example, auditor, user_manager, user_manager_seeing, helpdesk, permission_editor, roles_that_can_change, groups_that_change_their_role, groups_on_the_same_path, hotplug_switched_off,
                 terraform, terraform_guide, terraform_scoped, bpg_guide,
                 monitoring, tenant, customer_without_new_guests, backup_server, commvault, pool_and_group, vm_user, vm_admin, cloud_init_by_network, hidden_guest,
                 container_shell, backup_user, store_admin, entries_of_one, backups_of_the_same_time, pool_in_a_pool, backup_token, copier, renewer, container_cloner,
                 cloner, agent_switched_off, asleep, name_with_a_mark, other_cd, boot_menu, without_a_screen, deleted_guest, over_its_own_guest,
                 privileged_container, tpm_and_devices, editor_of_users, hidden_group,
                 mover, pool_by_name, groups_without_access, what_a_restore_deletes, start_with_a_restore, clone_needs_more,
                 start_command, own_cd, balancer, sent_elsewhere, token_of_root, network_of_the_old_pool, disk_of_another, disks_of_others, changes_in_a_row, monitor, folder_of_the_node, realm_of_others,
                 own_number, linux_accounts, template_back, own_entry, locked_guest, started_by_a_restore, older_settings_of_itself, own_disk_image, scheduled_backups, what_the_agent_allows, second_factor_of_another, realm_with_second_factor, long_trunk, waiting_drive, older_settings, hidden_pool_of_backups, replaced_devices, target_that_runs, later, snapshots,
                 known_name, settings_of_deleted_guests, cloud_drive, own_pool, lost_with_the_pool, only_in_the_backup, older_backup,
                 renamed_backup, member_with_less, not_propagated, unseen_pool, back_into_a_pool, names_of_pools,
                 drive_after_a_restore, switched_on_later,
                 kinds_of_disks, small_rules, odd_names, slow_storage, zones, templates, cpu_model,
                 second_factor, command_line, root, hidden_things)
    # Every machine takes the cases of one part, such as "2/6".
    at, parts = map(int, (part or "1/1").split("/"))
    for case in cases[len(cases) * (at - 1) // parts:len(cases) * at // parts]:
        if only and case.__name__ not in only:
            continue
        print(f"\n===== {case.__name__}", flush=True)
        began = time.time()
        try:
            case()
        except Exception:
            traceback.print_exc(file=sys.stdout)
            failed.append(case.__name__)
            # so that the next cases find the guest 101 as they expect it
            if case.__name__ not in ISOLATED_CASES:
                node("qm unlock 101; qm stop 101; qm set 101 --delete usb0,rng0,ide2,cpu; "
                     "qm set 101 --cpu qemu64 --net0 virtio,bridge=vmbr0", check=False)
        print(f"  ({int(time.time() - began)} seconds)")
    print(f"\n{len(failed)} wrong: {failed}")
    sys.exit(bool(failed))


main()
