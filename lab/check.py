"""Give test accounts typical rights on the test node, ask the tool what they can do,
and then do it. What the tool says must work, and what it does not say must be refused."""

import base64
import hashlib
import hmac
import json
import os
import re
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
import latchwend  # noqa: E402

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

    def __call__(self, method, path, **params):
        text = urllib.parse.urlencode({k.replace("_", "-"): v for k, v in params.items()})
        url = f"https://{HOST}:{PORT}/api2/json{path}"
        body = None
        if method in ("GET", "DELETE"):
            url += "?" + text if text else ""
        else:
            body = text.encode()
        ask = urllib.request.Request(url, body, self.head, method=method)
        try:
            with urllib.request.urlopen(ask, context=TLS, timeout=120) as answer:
                return answer.status, json.loads(answer.read())["data"]
        except urllib.error.HTTPError as error:
            return error.code, error.reason + " " + error.read().decode("utf-8", "replace")[:300]

    def task(self, method, path, seconds=900, **params):
        """Start a task and wait for it. Returns "OK" or what went wrong."""
        status, upid = self(method, path, **params)
        if status != 200:
            return f"{status} {upid}"
        end = time.time() + seconds
        while time.time() < end:
            status, now = self("GET", f"/nodes/pve/tasks/{urllib.parse.quote(upid, safe='')}/status")
            if status == 200 and now["status"] == "stopped":
                return now["exitstatus"]
            time.sleep(2)
        return "timeout"

    def shell(self, base, commands, seconds=60):
        """Open the text console and type commands. Returns everything it shows."""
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
            return got.decode("utf-8", "replace")

        shown = read(2)
        assert "101" in shown.split("\r\n")[0], shown[:300]
        send(f"{data['user']}:{data['ticket']}\n")
        shown = read(4)
        for text, wait in commands:
            send(f"0:{len(text.encode())}:{text}")
            shown += read(wait)
        raw.close()
        return shown


def look(user, secret):
    api = latchwend.Api(HOST, PORT, True)
    api.login(user, secret, None)
    report = latchwend.examine(api, user)
    text = latchwend.show(report)
    print(text)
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


def has(report, number, words):
    return any(words in how for how in ways(report, number))


def role(name, privileges):
    node(f"pveum role delete {name} 2>/dev/null; pveum role add {name} --privs '{privileges}'")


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
    return "Permissions.Modify" in ((client("GET", "/access/permissions", path="/")[1]) or {}).get("/", {})


def agent_up(number, seconds=900):
    end = time.time() + seconds
    while time.time() < end:
        if "OK" in node(f"qm agent {number} ping >/dev/null 2>&1 && echo OK", check=False):
            return True
        time.sleep(5)
    return False


# ------------------------------------------------------------------- the cases


def auditor():
    me = user("auditor", ("/", "PVEAuditor"))
    r, c = look(*me), Client(*me)
    same("auditor: no full control", (r["full_control"], r["groups_with_unknown_rights"]), ([], []))
    same("auditor: sees all guests", [g["id"] for g in r["guests"]], [100, 101, 102, 200, 201])
    same("auditor: no way into a guest", [g["ways"] for g in r["guests"]], [[]] * 5)
    same("auditor: no backup to delete", sum(b["deletable"] for b in r["backups"]), 0)
    same("auditor: really no exec", c("POST", "/nodes/pve/qemu/100/agent/exec", command="id")[0], 403)
    same("auditor: really no console", c("POST", "/nodes/pve/lxc/200/termproxy")[0], 403)
    same("auditor: really no group", c("PUT", "/access/users/auditor@pve", groups="admins")[0], 403)
    same("auditor: really no ACL", c("PUT", "/access/acl", path="/", users="auditor@pve", roles="Administrator")[0], 403)


def user_manager():
    me = user("usermgr", ("/access", "PVEUserAdmin"))
    r, c = look(*me), Client(*me)
    same("user manager: groups found", r["groups_with_unknown_rights"], ["admins", "staff"])
    same("user manager: not admin yet", admin_now(c), False)
    same("user manager: joins admins", c("PUT", "/access/users/usermgr@pve", groups="admins", append=1)[0], 200)
    same("user manager: is admin now", admin_now(c), True)


def user_manager_seeing():
    user("chief", ("/", "Administrator"))
    me = user("usermgr2", ("/access", "PVEUserAdmin"), ("/access", "PVEAuditor"))
    r, c = look(*me), Client(*me)
    how = [w["how"] for w in r["full_control"]]
    same("user manager 2: ways", how, [
        'add usermgr2@pve to the group "admins", which can do everything',
        "set a new password for chief@pve, who can do everything",
    ])
    status, _ = c("PUT", "/access/password", userid="chief@pve", password="taken-over", confirmation_password=me[1])
    same("user manager 2: sets the password", status, 200)
    same("user manager 2: logs in as chief", admin_now(Client("chief@pve", "taken-over")), True)
    for sep in (0, 1):
        rights = [("/access", "PVEUserAdmin"), ("/access", "PVEAuditor")] if sep else []
        t = token(me[0], f"sep{sep}", sep, *rights)
        r, c = look(*t), Client(*t)
        how = [w["how"] for w in r["full_control"]]
        if sep:
            same("token, separated: ways", how, ['create a new user in the group "admins", which can do everything'])
            same("token, separated: creates", c("POST", "/access/users", userid="made@pve", password="made-password", groups="admins")[0], 200)
            same("token, separated: new user is admin", admin_now(Client("made@pve", "made-password")), True)
            same("token, separated: joining does not help it", (c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], admin_now(c)), (200, False))
        else:
            same("token, full: ways", how, ['add usermgr2@pve to the group "admins", which can do everything'])
            same("token, full: joins", c("PUT", f"/access/users/{me[0]}", groups="admins", append=1)[0], 200)
            same("token, full: is admin now", admin_now(c), True)
            node(f"pveum user modify {me[0]} --groups ''")


def helpdesk():
    role("GroupOnly", "User.Modify")
    me = user("helpdesk", ("/access/groups/staff", "GroupOnly"), groups="staff")
    r, c = look(*me), Client(*me)
    same("helpdesk: only its group", (r["full_control"], r["groups_with_unknown_rights"]), ([], ["staff"]))
    same("helpdesk: really not admins", c("PUT", "/access/users/helpdesk@pve", groups="admins", append=1)[0], 403)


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
    same("vm admin: no agent in 101", (has(r, 101, "agent"), has(r, 101, "cloud-init")), (False, False))


def container_shell():
    role("CtOps", "VM.Audit VM.Console VM.Config.Options")
    me = user("ctops", ("/vms/200", "CtOps"))
    r, c = look(*me), Client(*me)
    same("container: root shell claimed", ways(r, 200), ["switch its console to a root shell"])
    base = "/nodes/pve/lxc/200"
    same("container: changes the console", c("PUT", base + "/config", cmode="shell")[0], 200)
    shown = c.shell(base, [("id; hostname\n", 5)])
    same("container: is root", "uid=0(root)" in shown and "web" in shown, True)
    r = look(*me)
    same("container: now an open shell", ways(r, 200), ["open its console, which is a root shell"])
    node("pct set 200 --delete cmode")
    role("CtLook", "VM.Audit VM.Console")
    me = user("ctlook", ("/vms/200", "CtLook"))
    r, c = look(*me), Client(*me)
    same("container: console alone claims nothing", ways(r, 200), [])
    shown = c.shell(base, [("\n", 5)])
    same("container: console alone asks for a login", "login:" in shown and "uid=0" not in shown, True)
    same("container: cmode refused", c("PUT", base + "/config", cmode="shell")[0], 403)


def backup_user():
    role("BackupOnly", "VM.Audit VM.Backup")
    me = user("backup", ("/vms", "BackupOnly"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    found = {b["storage"]: (b["seen"], b["deletable"], b["protected"]) for b in r["backups"]}
    same("backup: counts", found, {"local": (0, 0, 0), "nightly": (4, 4, 1), "vault": (1, 1, 0)})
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
    same("backup: the tool says so", "vault: can read the files inside 1 backups" in latchwend.show(r), True)

    me = user("backup2", ("/vms", "BackupOnly"))
    r = look(*me)
    same("backup without storage: nothing", sum(b["seen"] for b in r["backups"]), 0)
    me = user("backup3", ("/", "PVEAuditor"), ("/storage", "PVEDatastoreAdmin"))
    r, c = look(*me), Client(*me)
    files = [f["volid"] for f in (c("GET", "/nodes/pve/storage/nightly/content", content="backup")[1] or [])]
    print("  datastore admin sees", files)
    really = [c.task("DELETE", base + urllib.parse.quote(f, safe="")) for f in files[:1]]
    said = next(b for b in r["backups"] if b["storage"] == "nightly")
    same("datastore admin: as claimed", said["deletable"] > 0, really == ["OK"])


def copier():
    role("Copier", "VM.Audit VM.Backup")
    role("Maker", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.Network")
    me = user("copier", ("/vms", "Maker"), ("/vms/200", "Copier"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    same("copier: claims a copy of 200", ways(r, 200), ["back it up, restore it as a new guest and open that"])
    same("copier: backup", c.task("POST", "/nodes/pve/vzdump", vmid=200, storage="nightly", mode="stop"), "OK")
    files = c("GET", "/nodes/pve/storage/nightly/content", content="backup", vmid=200)[1]
    newest = max(files, key=lambda f: f["ctime"])["volid"]
    same("copier: restore", c.task("POST", "/nodes/pve/lxc", vmid=900, ostemplate=newest, restore=1, storage="disks",
                                    password="copied-password", net0="name=eth0", unique=1), "OK")
    same("copier: start", c.task("POST", "/nodes/pve/lxc/900/status/start"), "OK")
    time.sleep(20)
    shown = c.shell("/nodes/pve/lxc/900", [("\n", 4), ("root\n", 4), ("copied-password\n", 5), ("id\n", 4)])
    same("copier: is root in the copy", "uid=0(root)" in shown, True)
    if "uid=0(root)" not in shown:
        print(shown[-600:])
    node("pct stop 900; pct destroy 900")


def cloner():
    role("Cloner", "VM.Audit VM.Clone")
    role("Maker2", "VM.Audit VM.Allocate VM.PowerMgmt VM.Console VM.Config.CDROM VM.Config.Cloudinit VM.Config.Options")
    me = user("cloner", ("/vms", "Maker2"), ("/vms/100", "Cloner"), ("/storage", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    same("cloner without network right: no claim", ways(r, 100), [])
    same("cloner without network right: refused", c("POST", "/nodes/pve/qemu/100/clone", newid=901, full=1)[0], 403)
    node("pveum acl modify /sdn/zones/localnetwork/vmbr0 --users cloner@pve --roles PVESDNUser")
    r = look(*me)
    same("cloner: claims it", ways(r, 100), ["clone it and open the clone"])
    same("cloner: clones", c.task("POST", "/nodes/pve/qemu/100/clone", newid=901, full=1), "OK")
    same("cloner: sets a password", c("PUT", "/nodes/pve/qemu/901/config", cipassword="cloned-password")[0], 200)
    node("qm destroy 901")


def other_cd():
    role("Seat", "VM.Audit VM.Console VM.PowerMgmt VM.Config.CDROM")
    me = user("seat", ("/vms/101", "Seat"), ("/storage/local", "PVEDatastoreUser"))
    r, c = look(*me), Client(*me)
    same("other CD: claimed", ways(r, 101), ["start it from another CD and open its disk"])
    base = "/nodes/pve/qemu/101"
    c.task("POST", base + "/status/stop")
    same("other CD: puts it in", c("PUT", base + "/config", ide2="local:iso/alpine-virt.iso,media=cdrom")[0], 200)
    node("rm -f /root/serial.txt; which socat || apt-get install -qy socat >/dev/null")
    same("other CD: starts", c.task("POST", base + "/status/start"), "OK")
    subprocess.Popen(["bash", "lab/vm.sh", "run", "timeout 500 socat -u UNIX-CONNECT:/var/run/qemu-server/101.serial0 CREATE:/root/serial.txt"])
    for _ in range(20):
        c("PUT", base + "/sendkey", key="esc")
        time.sleep(0.5)
    picture = "(echo 'screendump /root/menu.ppm'; sleep 2) | qm monitor 101 >/dev/null 2>&1; base64 -w0 /root/menu.ppm"
    with open("work/out/menu.ppm", "wb") as file:
        file.write(base64.b64decode(node(picture, check=False) or ""))
    c("PUT", base + "/sendkey", key="2")
    shown, end = "", time.time() + 420
    while "login:" not in shown and time.time() < end:
        time.sleep(10)
        shown = node("cat /root/serial.txt 2>/dev/null | tr -d '\\0' | tail -c 3000", check=False)
    print(shown[-700:])
    same("other CD: the CD system runs", "localhost login:" in shown, True)
    me = user("seat2", ("/vms/101", "Seat"))
    r, c = look(*me), Client(*me)
    same("other CD without a CD: no claim", ways(r, 101), [])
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
    api = latchwend.Api(HOST, PORT, True)
    api.login(*me, code)
    same("second factor: works", latchwend.examine(api, me[0])["user"], me[0])
    try:
        latchwend.Api(HOST, PORT, True).login(*me, lambda: "000000")
        same("second factor: a wrong code", "accepted", "refused")
    except latchwend.Failure as error:
        same("second factor: a wrong code", str(error), f"{HOST} refused the login of codes@pve")


def command_line():
    def run(*args):
        done = subprocess.run([sys.executable, "latchwend.py", *args], capture_output=True, text=True, timeout=120)
        return done.returncode, done.stdout, done.stderr

    me = user("cli", ("/", "PVEAuditor"))
    code, out, err = run(HOST, "-u", me[0], "-p", me[1])
    print(err)
    true = node("openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -fingerprint -sha256").strip().split("=")[1]
    same("command: untrusted certificate stops it", (code, out, true in err), (1, "", True))
    same("command: works with -k", run(HOST, "-u", me[0], "-p", me[1], "-k")[0], 0)
    same("command: JSON", json.loads(run(f"https://{HOST}:{PORT}/", "-u", me[0], "-p", me[1], "-k", "--json")[1])["user"], me[0])
    same("command: wrong password", run(HOST, "-u", me[0], "-p", "wrong", "-k"), (1, "", f"latchwend: {HOST} refused the login of cli@pve\n"))
    same("command: wrong token", run(HOST, "-u", "cli@pve!no", "-p", "wrong", "-k"), (1, "", f"latchwend: {HOST} refused the login of cli@pve!no\n"))
    same("command: closed port", run(HOST, "-u", me[0], "-p", "x", "-P", "1")[0], 1)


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


def terraform():
    role("TerraformProv", TERRAFORM)
    me = user("terraform", ("/", "TerraformProv"))
    t = token(me[0], "provider", 0)
    r, c = look(*t), Client(*t)
    same("terraform: no full control", r["full_control"], [])
    same("terraform: really none", c("PUT", "/access/acl", path="/", users=me[0], roles="Administrator")[0], 403)
    same("terraform: sees all guests", [g["id"] for g in r["guests"]], [100, 101, 102, 200, 201])
    agrees("terraform", r, c)
    role("TerraformAll", TERRAFORM + " Permissions.Modify User.Modify Realm.AllocateUser")
    me = user("terraform2", ("/", "TerraformAll"))
    t = token(me[0], "provider", 1, ("/", "TerraformAll"))
    r, c = look(*t), Client(*t)
    same("terraform 2: full control", len(r["full_control"]), 1)
    same("terraform 2: gives itself all", c("PUT", "/access/acl", path="/", tokens=t[0], roles="Administrator")[0], 200)
    same("terraform 2: is admin", admin_now(c), True)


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


def main():
    print(node("pveversion; qm list; pct list; pvesm status; pvesm list nightly; pvesm list vault"))
    node("pveum group add admins; pveum group add staff; pveum acl modify / --groups admins --roles Administrator; "
         "pveum acl modify /vms/200 --groups staff --roles PVEAuditor")
    node("for i in 100 102; do qm start $i; done; for i in 200 201; do pct start $i; done")
    same("guest 100 is up", agent_up(100), True)
    same("guest 102 is up", agent_up(102), True)
    only = sys.argv[1:]
    for case in (auditor, user_manager, user_manager_seeing, helpdesk, permission_editor, terraform,
                 monitoring, pool_and_group, vm_user, vm_admin, container_shell, backup_user, backup_token,
                 copier, cloner, other_cd, second_factor, command_line, root):
        if only and case.__name__ not in only:
            continue
        print(f"\n===== {case.__name__}", flush=True)
        try:
            case()
        except Exception:
            traceback.print_exc(file=sys.stdout)
            failed.append(case.__name__)
    print(f"\n{len(failed)} wrong: {failed}")
    sys.exit(bool(failed))


main()
