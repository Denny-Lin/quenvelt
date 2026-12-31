"""Boot a real evaluation guest, then observe SYSTEM access and Windows authentication."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import time
import traceback

import winrm
from winrm.exceptions import InvalidCredentialsError

from extended_common import (ROOT, OuterNode, command, emit, load_lab, qga,
                             report_at, task)

POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def powershell(client, number, body, *, seconds=180):
    script = ("$ErrorActionPreference='Stop'; try { $v = & { " + body +
              " }; [Console]::WriteLine(('EX'+'TENDED_JSON:')+($v|ConvertTo-Json -Compress -Depth 8)) "
              "} catch { [Console]::Error.WriteLine($_.ToString()); exit 1 }\n")
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    output = qga(client, "pve", number, None, executable=POWERSHELL, seconds=seconds,
                 arguments=["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                 retry_status_timeout=True)
    values = [json.loads(line[len("EXTENDED_JSON:"):]) for line in output.splitlines()
              if line.startswith("EXTENDED_JSON:")]
    assert len(values) == 1, output[-3000:]
    return values[0]


def win_login(secret, body):
    session = winrm.Session("https://127.0.0.1:15986/wsman",
        auth=("Administrator", secret), transport="ssl", server_cert_validation="ignore",
        operation_timeout_sec=40, read_timeout_sec=50)
    value = session.run_ps(body)
    assert value.status_code == 0, value.std_err.decode("utf-8", "replace")[-1500:]
    return value.std_out.decode("utf-8-sig", "replace").strip()


def wait_pve(client, *, seconds=180):
    """SSH can accept a connection before the API has finished its startup."""
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        try:
            code, version = client("GET", "/version")
            status, rows = client("GET", "/cluster/resources", type="vm")
            if code == status == 200 and isinstance(version, dict) and isinstance(rows, list):
                return version
            last = f"version={code}, resources={status}"
        except OSError as error:
            last = type(error).__name__
        time.sleep(2)
    raise RuntimeError("PVE API did not finish startup: " + str(last))


def wait_windows(root, number, secret, *, seconds=10800, checkpoint=None):
    began = time.monotonic()
    last_log = began - 60
    screenshots = 0
    screenshot_times = (15, 120, 300, 600, 1200, 1800, 2700, 3600)
    last = None
    rejected_since = None
    while time.monotonic() - began < seconds:
        try:
            state = win_login(secret, "$problem=@('C:\\extended\\bootstrap-error.txt',"
                "'C:\\extended\\ready-error.txt')|Where-Object {Test-Path -LiteralPath $_}|Select-Object -First 1;"
                "if($problem){@{stage='failed';error=(Get-Content -LiteralPath $problem -Raw)}|ConvertTo-Json -Compress"
                "} elseif(Test-Path C:\\extended\\ready.json){Get-Content C:\\extended\\ready.json -Raw} else {"
                "@{stage='initializing';agent_install_log=[bool](Test-Path C:\\extended\\qemu-ga.msi.log);"
                "cloudbase_install_log=[bool](Test-Path C:\\extended\\cloudbase.msi.log);"
                "ready_script=[bool](Test-Path C:\\extended\\ready.ps1)}|ConvertTo-Json -Compress}")
        except InvalidCredentialsError as error:
            now = time.monotonic()
            if rejected_since is None:
                rejected_since = now
            last = type(error).__name__ + ": " + str(error)[:250]
            if now - rejected_since >= 300:
                raise RuntimeError("Windows WinRM rejected the configured local credential for five minutes") from error
        except Exception as error:
            rejected_since = None
            last = type(error).__name__ + ": " + str(error)[:250]
        else:
            rejected_since = None
            if state:
                parsed = json.loads(state)
                if parsed.get("stage") == "failed":
                    raise RuntimeError("Windows bootstrap failed: " + parsed.get("error", "unknown error"))
                if parsed.get("stage") == "ready":
                    status, _ = root("POST", f"/nodes/pve/qemu/{number}/agent/ping")
                    if status == 200:
                        return parsed
                    last = "WinRM ready marker present; guest-agent ping status=" + str(status)
                else:
                    last = "WinRM connected; bootstrap state=" + json.dumps(parsed, sort_keys=True)
            else:
                last = "WinRM connected; no bootstrap error or ready marker yet"
        if time.monotonic() - last_log > 60:
            emit("WINDOWS_BOOT_WAIT", dict(seconds=int(time.monotonic()-began), last=last))
            last_log = time.monotonic()
        if (checkpoint and screenshots < len(screenshot_times)
                and time.monotonic() - began >= screenshot_times[screenshots]):
            checkpoint(int(time.monotonic()-began), last=last)
            screenshots += 1
        time.sleep(10)
    raise RuntimeError("Windows did not finish its genuine boot/agent/authentication preflight: " + str(last))


def screenshot(node, number, *, failure=False):
    """Use only this job's QMP endpoint and this fixture's private destination."""
    script = r'''
import json,socket,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.connect('/var/run/qemu-server/NUMBER.qmp')
f=s.makefile('rwb',buffering=0)
json.loads(f.readline())
def ask(data):
    f.write((json.dumps(data)+'\n').encode())
    while True:
        r=json.loads(f.readline())
        if 'return' in r:return r
        if 'error' in r:raise RuntimeError(r)
ask({'execute':'qmp_capabilities'})
ask({'execute':'screendump','arguments':{'filename':'/var/tmp/extended-windows-screen.ppm'}})
'''.replace("NUMBER", str(number))
    node.run("python3 -c " + shlex.quote(script), timeout=30)
    args = ["ssh", "-i", str(node.key), "-p", str(node.ssh_port), "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "root@127.0.0.1",
            "cat /var/tmp/extended-windows-screen.ppm"]
    value = subprocess.run(args, capture_output=True, timeout=30, check=True)
    path = ROOT / "work/extended" / ("windows-failure-screen.ppm" if failure else "windows-screen.ppm")
    path.write_bytes(value.stdout)
    return path


def runtime_observation(root, number, result, secrets_in_use, phase):
    """Read bounded guest diagnostics without starting or repairing Cloudbase."""
    script = r"""
$service=Get-CimInstance Win32_Service -Filter "Name='cloudbase-init'"
$logs=@{}
foreach($p in @('C:\extended\cloudbase.log','C:\extended\bootstrap-error.txt',
               'C:\Program Files\Cloudbase Solutions\Cloudbase-Init\conf\cloudbase-init.conf',
               'C:\Program Files\Cloudbase Solutions\Cloudbase-Init\conf\cloudbase-init-unattend.conf',
               'C:\Program Files\Cloudbase Solutions\Cloudbase-Init\log\cloudbase-init.log')) {
    if(Test-Path -LiteralPath $p) { $logs[$p]=(Get-Content -LiteralPath $p -Tail 100 | Out-String) }
}
$events=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager'} -MaxEvents 40 -ErrorAction SilentlyContinue |
    Where-Object {$_.Message -match 'cloudbase'} | Select-Object -First 8 TimeCreated,Id,Message)
$volumes=@(Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID,VolumeName,DriveType)
$metadata=@(foreach($disk in $volumes) {
    if($disk.DriveType -eq 5 -and $disk.VolumeName -eq 'config-2') {
        $path=$disk.DeviceID+'\openstack\latest\meta_data.json'
        if(Test-Path -LiteralPath $path) {
            $m=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            @{drive=$disk.DeviceID;uuid=$m.uuid;has_admin_pass=[bool]$m.admin_pass}
        }
    }
})
@{service=($service | Select-Object Name,State,StartMode,StartName,PathName,ExitCode,ProcessId);
  volumes=$volumes;metadata_summary=$metadata;
  sysprep=(Get-ItemProperty 'HKLM:\SYSTEM\Setup\Status\SysprepStatus' -ErrorAction SilentlyContinue |
    Select-Object GeneralizationState,CleanupState);
  events=$events;logs=$logs}
"""
    try:
        value = powershell(root, number, script, seconds=120)
        entry = dict(phase=phase, observation=value)
    except Exception as error:
        entry = dict(phase=phase, error=str(error)[-2000:])
    encoded = json.dumps(entry, default=str)
    for value in secrets_in_use:
        encoded = encoded.replace(value, "[redacted]")
    entry = json.loads(encoded)
    result.setdefault("runtime_observations", []).append(entry)
    emit("WINDOWS_RUNTIME", entry)
    return entry


def graceful_shutdown(client, number):
    """Observe the PVE shutdown task without requiring a reply from a dying agent."""
    base = f"/nodes/pve/qemu/{number}"
    task(client, "POST", base + "/status/shutdown", seconds=660, timeout=600, forceStop=0)
    status, state = client("GET", base + "/status/current")
    assert status == 200 and state.get("status") == "stopped", (status, state)


def main():
    os.chdir(ROOT)
    lab = load_lab()
    number, nonce = 860400, secrets.token_hex(6)
    name = "extended-windows-" + nonce
    media = ROOT / "work/windows-media"
    credentials = json.loads((media / "credentials.json").read_text())
    initial = credentials["password"]
    secrets_in_use = [initial]
    result = dict(kind="real-windows-guest", source_sha256=hashlib.sha256(
        (ROOT / "quenvelt.py").read_bytes()).hexdigest(), checks=[], pending=[], complete=False)
    node = tunnel = None
    root_token = None
    made_vm = False
    identities, roles, grants = [], [], []

    def check(label, good, **details):
        row = dict(case=label, passed=bool(good), **details)
        result["checks"].append(row)
        emit("WINDOWS_CHECK", row)
        assert good, (label, details)

    def secret():
        value = "Changed-" + secrets.token_hex(18) + "!aA7"
        secrets_in_use.append(value)
        print("::add-mask::" + value, flush=True)
        return value

    def role(label, privileges):
        n = "Win" + nonce + label
        method = "PUT" if n in roles else "POST"
        status, value = root(method, "/access/roles/" + n if method == "PUT" else "/access/roles",
                             **({} if method == "PUT" else {"roleid": n}), privs=" ".join(privileges))
        assert status == 200, (status, value)
        if n not in roles:
            roles.append(n)
        return n

    def account(label, role_name):
        name_, pass_ = "win" + nonce + label + "@pve", secret()
        assert root("POST", "/access/users", userid=name_, password=pass_, comment=nonce)[0] == 200
        identities.append(name_)
        assert root("PUT", "/access/acl", path=f"/vms/{number}", users=name_, roles=role_name)[0] == 200
        grants.append((name_, role_name))
        return (name_, pass_), lab.Client(name_, pass_)

    def ways(identity):
        report = report_at(lab, identity, 8006)
        return [w for g in report["guests"] if g["id"] == number for w in g["ways"]]

    try:
        node = OuterNode("windows-pve", ROOT / "work/pve.qcow2", ROOT / "work/key", 2222, 8006,
                         memory=10240)
        node.args[node.args.index("-smp") + 1] = "4"
        command(["qemu-img", "resize", str(node.disk), "96G"])
        node.start()
        print(node.run("set -eu; test \"$(findmnt -n -o SOURCE /)\" = /dev/vda1; "
                       "test \"$(findmnt -n -o FSTYPE /)\" = ext4; "
                       "command -v growpart >/dev/null || apt-get -qy install cloud-guest-utils; "
                       "if growpart /dev/vda 1 > /tmp/extended-growpart.log 2>&1; then "
                       "cat /tmp/extended-growpart.log; else code=$?; cat /tmp/extended-growpart.log; "
                       "test \"$code\" -eq 1 && grep -q '^NOCHANGE:' /tmp/extended-growpart.log; fi; "
                       "resize2fs /dev/vda1; "
                       "test \"$(blockdev --getsize64 /dev/vda1)\" -gt 100000000000; df -h /").stdout, flush=True)
        lab.node = lambda command_, check=True: node.run(command_, check=check).stdout
        root_token = "windows" + nonce
        lab.ROOT = lab.token("root@pam", root_token, 0)
        secrets_in_use.append(lab.ROOT[1])
        print("::add-mask::" + lab.ROOT[1], flush=True)
        root = lab.Client(*lab.ROOT)
        result["pve_version"] = wait_pve(root)
        print(node.run("set -eu; ip -br a; test -d /sys/class/net/vmbr0; "
                       "sysctl -w net.ipv4.ip_forward=1; "
                       "iptables -t nat -A POSTROUTING -s 10.10.10.0/24 ! -d 10.10.10.0/24 -j MASQUERADE").stdout, flush=True)
        for filename in ("windows.iso", "setup.iso"):
            dest = f"/var/lib/vz/template/iso/{nonce}-{filename}"
            command(["scp", "-i", str(node.key), "-P", "2222", "-o", "StrictHostKeyChecking=no",
                     "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
                     str(media / filename), "root@127.0.0.1:" + dest], timeout=1200)
        rows = root("GET", "/cluster/resources", type="vm")[1]
        check("Windows fixture ID unused", number not in {int(r["vmid"]) for r in rows})
        nested_kvm = node.run("test -c /dev/kvm", check=False).returncode == 0
        result["nested_kvm_available"] = nested_kvm
        requested_cpu = os.environ.get("WINDOWS_GUEST_CPU", "host")
        assert requested_cpu in {"host", "x86-64-v2-AES"}, "unsupported fixture CPU model"
        disk_cache = os.environ.get("WINDOWS_GUEST_DISK_CACHE", "none")
        assert disk_cache in {"none", "writeback"}, "unsupported fixture disk cache"
        boot_minutes = int(os.environ.get("WINDOWS_BOOT_MINUTES", "180"))
        assert boot_minutes in {180, 240}, "unsupported fixture boot budget"
        result["requested_disk_cache"] = disk_cache
        result["boot_budget_minutes"] = boot_minutes
        guest_cpu = requested_cpu if nested_kvm else "qemu64"
        result["requested_guest_cpu"] = requested_cpu
        task(root, "POST", "/nodes/pve/qemu", vmid=number, name=name, description=nonce,
             ostype="win10", memory=4096, cores=2, sockets=1,
             kvm=int(nested_kvm), cpu=guest_cpu, agent=1,
             sata0=f"disks:64,format=qcow2,cache={disk_cache}", sata1=f"local:iso/{nonce}-setup.iso,media=cdrom",
             ide2=f"local:iso/{nonce}-windows.iso,media=cdrom", net0="e1000,bridge=vmbr0",
             boot="order=ide2;sata0")
        made_vm = True
        config_status, guest_config = root("GET", f"/nodes/pve/qemu/{number}/config")
        assert config_status == 200 and isinstance(guest_config, dict), (config_status, guest_config)
        recorded_cpu = str(guest_config.get("cpu", "")).split(",", 1)[0]
        check("Windows fixture CPU model applied", config_status == 200 and recorded_cpu in
              {guest_cpu, "cputype=" + guest_cpu}, observed_cpu=recorded_cpu)
        result["guest_cpu"] = guest_config["cpu"]
        disk = str(guest_config.get("sata0", ""))
        cache = re.search(r"(?:^|,)cache=([^,]+)", disk)
        actual_cache = cache.group(1) if cache else "none"
        check("Windows fixture disk cache applied", bool(disk) and actual_cache == disk_cache,
              observed_cache=actual_cache)
        result["disk_cache"] = actual_cache
        tunnel = subprocess.Popen(["ssh", "-N", "-i", str(node.key), "-p", "2222",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", "-o", "ExitOnForwardFailure=yes",
            "-L", "127.0.0.1:15986:10.10.10.240:5986", "root@127.0.0.1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        task(root, "POST", f"/nodes/pve/qemu/{number}/status/start")
        for _ in range(6):
            time.sleep(5)
            root("PUT", f"/nodes/pve/qemu/{number}/sendkey", key="ret")
        def boot_screen(elapsed, *, last=None):
            observed = None
            try:
                path = screenshot(node, number)
                observed = command(["tesseract", str(path), "stdout", "--psm", "6"],
                                   timeout=90, check=False).stdout[:5000]
                for value in secrets_in_use:
                    observed = observed.replace(value, "[redacted]")
                emit("WINDOWS_SCREEN", dict(seconds=elapsed, text=observed))
                metadata = ROOT / "work/extended/windows-checkpoint.json"
                connection = str(last) if last else None
                for value in secrets_in_use:
                    if connection:
                        connection = connection.replace(value, "[redacted]")
                metadata.write_text(json.dumps(dict(seconds=elapsed, text=observed,
                    last_preflight_observation=connection,
                    source_sha256=result["source_sha256"], pve_version=result["pve_version"],
                    nested_kvm=result["nested_kvm_available"], guest_cpu=result.get("guest_cpu"),
                    disk_cache=result.get("disk_cache"), boot_budget_minutes=boot_minutes,
                    phase="boot; no acceptance claim"), indent=2) + "\n")
                uploaded = command([os.environ.get("WINDOWS_CHECKPOINT_NODE", "node"), "lab/windows-action/upload.mjs",
                    f"windows-{os.environ['PVE']}-{nonce}-boot-{elapsed}", str(path), str(metadata)],
                    timeout=180, check=False)
                for line in uploaded.stdout.splitlines():
                    if line.startswith("WINDOWS_CHECKPOINT_ARTIFACT "):
                        print(line, flush=True)
                if uploaded.returncode:
                    emit("WINDOWS_CHECKPOINT_UNAVAILABLE", dict(exitcode=uploaded.returncode))
            except Exception as error:
                emit("WINDOWS_SCREEN", dict(seconds=elapsed, unavailable=type(error).__name__))
            if observed and re.search(r"operating system wasn.t found", observed, re.I):
                raise RuntimeError("Windows returned to its no-OS boot screen during setup")

        state = wait_windows(root, number, initial, seconds=60 * boot_minutes, checkpoint=boot_screen)
        result["windows_boot"] = state
        identity = powershell(root, number, "@{sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;os=(Get-CimInstance Win32_OperatingSystem).Caption;build=(Get-CimInstance Win32_OperatingSystem).BuildNumber}")
        check("real Windows Server and SYSTEM", identity["sid"] == "S-1-5-18"
              and "Windows Server" in identity["os"], observed=identity)
        marker = secrets.token_hex(32)
        marker_path = r"C:\Windows\Temp\extended-protected-marker.txt"
        powershell(root, number, "[IO.File]::WriteAllText('" + marker_path + "','" + marker + "'); 'written'")
        powershell(root, number, "$p='" + marker_path + "'; $a=Get-Acl $p; $a.SetAccessRuleProtection($true,$false); "
            "foreach($sid in @('S-1-5-18','S-1-5-32-544')) { $i=[Security.Principal.SecurityIdentifier]::new($sid); "
            "$r=[Security.AccessControl.FileSystemAccessRule]::new($i,'FullControl','Allow'); $a.AddAccessRule($r) }; Set-Acl $p $a; 'restricted'")
        ability = "VM.GuestAgent.Unrestricted" if lab.NINE else "VM.Monitor"
        agent_role = role("Agent", ["VM.Audit", ability])
        agent_id, actor = account("agent", agent_role)
        actual = powershell(actor, number, "@{sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;marker=[IO.File]::ReadAllText('" + marker_path + "')}")
        check("restricted account really executes as SYSTEM", actual["sid"] == "S-1-5-18")
        check("restricted account reads the real protected marker", actual["marker"] == marker)
        check("Windows agent route reported", any("with the guest agent" in w["how"] for w in ways(agent_id)))
        info_status, info = root("GET", f"/nodes/pve/qemu/{number}/agent/info")
        check("Windows agent capabilities observed", info_status == 200, info=info)

        changed = secret()
        check("agent password update accepted", actor("POST", f"/nodes/pve/qemu/{number}/agent/set-user-password",
              username="Administrator", password=changed)[0] == 200)
        probe = win_login(changed, "([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value")
        check("agent password really authenticates", probe.endswith("-500"), observed_sid=probe)
        role("Agent", ["VM.Audit"])
        check("missing Windows agent right really refused", actor("POST", f"/nodes/pve/qemu/{number}/agent/exec",
              command=POWERSHELL, input_data="whoami\n")[0] == 403)
        check("missing Windows agent right not reported", not any("with the guest agent" in w["how"] for w in ways(agent_id)))
        role("Agent", ["VM.Audit", ability])
        if lab.NINE:
            check_file_permissions(root, number, account, role, ways, powershell, check, result, marker_path, marker)
        else:
            result["file_scope"] = "PVE8 uses VM.Monitor; separate PVE9 file privileges do not exist"
        cloud_credentials(lab, root, number, account, role, ways, check, result, secret,
                          marker_path, marker, changed, secrets_in_use)
        result["complete"] = True
    except BaseException as error:
        result["error"] = str(error)
        traceback.print_exc()
        if node and made_vm:
            if result.get("windows_boot"):
                runtime_observation(root, number, result, secrets_in_use, "failure before cleanup")
            try:
                screenshot(node, number, failure=True)
            except Exception as shot_error:
                result["screenshot_error"] = str(shot_error)
            try:
                from windows_offline import setup_logs
                result["offline_setup"] = setup_logs(node, root, number, name, nonce, secrets_in_use)
            except Exception as setup_error:
                result["offline_setup_error"] = str(setup_error)
    finally:
        if node:
            try:
                if made_vm:
                    status, config = root("GET", f"/nodes/pve/qemu/{number}/config")
                    assert status == 200 and config.get("name") == name and config.get("description", "").strip() == nonce
                    status, current = root("GET", f"/nodes/pve/qemu/{number}/status/current")
                    if status == 200 and current.get("status") == "running":
                        task(root, "POST", f"/nodes/pve/qemu/{number}/status/stop")
                    task(root, "DELETE", f"/nodes/pve/qemu/{number}", purge=1)
                for user_, role_ in reversed(grants):
                    assert root("PUT", "/access/acl", path=f"/vms/{number}", users=user_, roles=role_, delete=1)[0] == 200
                for user_ in reversed(identities):
                    assert root("DELETE", "/access/users/" + user_)[0] == 200
                for role_ in reversed(roles):
                    assert not any(a["roleid"] == role_ for a in root("GET", "/access/acl")[1])
                    assert root("DELETE", "/access/roles/" + role_)[0] == 200
                result["fixture_cleanup"] = True
            except Exception as error:
                result["cleanup_error"] = str(error)
            if root_token:
                node.run("pveum user token remove root@pam " + root_token, check=False)
        if tunnel:
            tunnel.terminate()
            try:
                tunnel.wait(15)
            except subprocess.TimeoutExpired:
                tunnel.kill(); tunnel.wait()
        if node:
            try:
                node.stop()
                result["outer_cleanup"] = True
            except Exception as error:
                result["outer_cleanup_error"] = str(error)
        encoded = json.dumps(result, indent=2)
        for value in secrets_in_use:
            encoded = encoded.replace(value, "[redacted]")
        (ROOT / "work/extended/windows-result.json").write_text(encoded + "\n")
        emit("WINDOWS_RESULT", json.loads(encoded))
    assert result["complete"] and result.get("fixture_cleanup") and result.get("outer_cleanup"), "Windows validation incomplete"


def check_file_permissions(root, number, account, role, ways, powershell_, check, result, path, marker):
    # Do not enable a capability that the installed agent did not offer by default.
    _, info = root("GET", f"/nodes/pve/qemu/{number}/agent/info")
    info = info.get("result", info)
    enabled = {r["name"] for r in info.get("supported_commands", info.get("supported-commands", [])) if r.get("enabled")}
    if not {"guest-file-open", "guest-file-read", "guest-file-close"} <= enabled:
        result["file_scope"] = "Agent does not enable file read by default; no positive file-read claim signed"
        return
    file_role = role("Files", ["VM.Audit", "VM.GuestAgent.FileRead"])
    who, reader = account("files", file_role)
    status, response = reader("GET", f"/nodes/pve/qemu/{number}/agent/file-read", file=path)
    check("Windows file-read right really reads the marker", status == 200
          and marker in str(response), status=status)
    check("file-read-only cannot execute SYSTEM commands", reader("POST", f"/nodes/pve/qemu/{number}/agent/exec",
          command=POWERSHELL, input_data="whoami\n")[0] == 403)
    check("Windows file-read route reported", any("read any file" in w["how"] for w in ways(who)))
    role("Files", ["VM.Audit"])
    check("missing Windows file-read right refused", reader("GET", f"/nodes/pve/qemu/{number}/agent/file-read", file=path)[0] == 403)
    result["file_scope"] = "Real Windows file read and exec/missing-right negatives passed"


def cloud_credentials(lab, root, number, account, role, ways, check, result, secret,
                      marker_path, marker, previous, secrets_in_use):
    base = f"/nodes/pve/qemu/{number}"
    prepared = powershell(root, number, "Set-Service cloudbase-init -StartupType Automatic; "
        "Get-CimInstance Win32_Service -Filter \"Name='cloudbase-init'\" | Select-Object StartMode,StartName")
    check("Cloudbase fixture service is automatic", prepared["StartMode"] == "Auto", observed=prepared)
    runtime_observation(root, number, result, secrets_in_use, "before normal shutdown")
    graceful_shutdown(root, number)
    check("Cloudbase fixture normal shutdown completed", True)
    assert root("PUT", base + "/config", delete="ide2,sata1", boot="order=sata0")[0] == 200
    rights = ["VM.Audit", "VM.Config.Cloudinit", "VM.PowerMgmt"]
    cloud_role = role("Cloud", rights)
    identity, actor = account("cloud", cloud_role)
    cloud_way = lambda: [w for w in ways(identity) if "cloud-init" in w["how"]]
    check("missing Windows cloud drive is not silently assumed", not cloud_way())
    check("no CDROM privilege cannot attach the cloud drive", actor("PUT", base + "/config", ide2="disks:cloudinit")[0] == 403)
    role("Cloud", [*rights, "VM.Config.CDROM"])
    check("Windows cloud route keeps Cloudbase condition", any(
        "Cloudbase-Init" in w.get("only", "") for w in cloud_way()))
    check("restricted account attaches Windows cloud drive", actor("PUT", base + "/config",
          ide2="disks:cloudinit", citype="configdrive2")[0] == 200)
    for attempt in (1, 2):
        password = secret()
        check(f"cloud password {attempt} accepted by PVE", actor("PUT", base + "/config",
              ciuser="Administrator", cipassword=password)[0] == 200)
        check(f"cloud image {attempt} regeneration accepted", actor("PUT", base + "/cloudinit")[0] == 200)
        task(actor, "POST", base + "/status/start")
        began = time.monotonic()
        end = began + 1800
        next_observation = began + 180
        last_log = began - 60
        last = None
        while time.monotonic() < end:
            try:
                value = win_login(password, "@{sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;marker=[IO.File]::ReadAllText('" + marker_path + "')} | ConvertTo-Json -Compress")
                actual = json.loads(value)
                if actual["sid"].endswith("-500") and actual["marker"] == marker:
                    break
            except Exception as error:
                last = type(error).__name__
            if time.monotonic() - last_log >= 60:
                emit("WINDOWS_CLOUD_WAIT", dict(attempt=attempt,
                    seconds=int(time.monotonic()-began), last=last))
                last_log = time.monotonic()
            if time.monotonic() >= next_observation:
                runtime_observation(root, number, result, secrets_in_use,
                    f"cloud password {attempt} waiting {int(time.monotonic()-began)}s")
                next_observation = time.monotonic() + 300
            time.sleep(10)
        else:
            raise RuntimeError(f"Cloudbase password {attempt} never authenticated; last={last}")
        check(f"Cloudbase password {attempt} actually authenticates and reads marker", True)
        try:
            win_login(previous, "whoami")
        except InvalidCredentialsError:
            refused = True
        else:
            refused = False
        check(f"Cloudbase password {attempt} rejects the previous credential", refused)
        previous = password
        graceful_shutdown(actor, number)
        check(f"cloud password {attempt} normal shutdown completed", True)
    result["cloudbase_scope"] = "Initial Windows cloud password and subsequent password change both authenticated; old credentials refused; real protected marker read"


if __name__ == "__main__":
    main()
