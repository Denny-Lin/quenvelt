"""Disposable outer-node helpers for the additional operating-system and cluster labs."""
import ast
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time
import types

ROOT = Path(__file__).resolve().parents[1]
SOURCE_SHA256 = "533ce0bc5fc05d0f7801e4ab12c588338fdcc025f1ff6a9760b3359af29dba18"


def command(args, *, input=None, check=True, timeout=900):
    done = subprocess.run(args, input=input, text=True, capture_output=True, timeout=timeout)
    if check and done.returncode:
        raise RuntimeError(f"command failed: {args[0]}\n{done.stdout}\n{done.stderr}")
    return done


def emit(kind, value):
    print(kind + " " + json.dumps(value, sort_keys=True), flush=True)


def load_lab():
    # Cached base disks do not run vm.sh, which normally creates this directory.
    (ROOT / "work/out").mkdir(parents=True, exist_ok=True)
    path = ROOT / "lab/check.py"
    tree = ast.parse(path.read_text())
    last = tree.body[-1]
    assert isinstance(last, ast.Expr) and isinstance(last.value, ast.Call)
    assert isinstance(last.value.func, ast.Name) and last.value.func.id == "main"
    tree.body.pop()  # Definitions only; the single-node suite is not started here.
    module = types.ModuleType("extended_base_lab")
    module.__file__ = str(path)
    sys.modules[module.__name__] = module
    exec(compile(tree, str(path), "exec"), module.__dict__)
    actual = hashlib.sha256((ROOT / "quenvelt.py").read_bytes()).hexdigest()
    assert actual == SOURCE_SHA256, "the candidate source changed"
    emit("EXTENDED_SOURCE", dict(source_sha256=actual,
        commit=command(["git", "rev-parse", "HEAD"]).stdout.strip()))
    return module


class OuterNode:
    """One fresh overlay, one process handle and loopback-only management ports."""
    def __init__(self, name, base, key, ssh_port, api_port, *, memory=5120, tap=None, mac=None):
        if os.environ.get("GITHUB_ACTIONS") != "true":
            raise RuntimeError("outer nodes are restricted to disposable Actions runners")
        self.name, self.key = name, Path(key).resolve()
        self.ssh_port, self.api_port = ssh_port, api_port
        self.directory = ROOT / "work/extended" / name
        self.directory.mkdir(parents=True, exist_ok=False)
        self.disk = self.directory / "node.qcow2"
        self.process = None
        self.output = None
        self.key.chmod(0o600)
        command(["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b",
                 str(Path(base).resolve()), str(self.disk)])
        self.args = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2",
            "-m", str(memory), "-drive", f"file={self.disk},if=virtio,discard=unmap",
            "-netdev", f"user,id=management,hostfwd=tcp:127.0.0.1:{ssh_port}-:22,hostfwd=tcp:127.0.0.1:{api_port}-:8006",
            "-device", "virtio-net-pci,netdev=management", "-device", "virtio-rng-pci",
            "-display", "none", "-serial", f"file:{self.directory}/serial.log"]
        if tap:
            self.args += ["-netdev", f"tap,id=cluster,ifname={tap},script=no,downscript=no",
                          "-device", f"virtio-net-pci,netdev=cluster,mac={mac}"]

    def run(self, script, *, check=True, timeout=900, input=None):
        args = ["ssh", "-i", str(self.key), "-p", str(self.ssh_port),
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
                "root@127.0.0.1", script]
        return command(args, input=input, check=check, timeout=timeout)

    def start(self):
        self.output = (self.directory / "qemu.log").open("w")
        self.process = subprocess.Popen(self.args, stdout=self.output, stderr=subprocess.STDOUT)
        end = time.monotonic() + 360
        while time.monotonic() < end:
            if self.process.poll() is not None:
                raise RuntimeError((self.directory / "qemu.log").read_text())
            if self.run("true", check=False, timeout=10).returncode == 0:
                return
            time.sleep(3)
        raise RuntimeError(f"{self.name} did not start: " + (self.directory / "serial.log").read_text()[-5000:])

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.run("poweroff", check=False, timeout=15)
            try:
                self.process.wait(45)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(15)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
        if self.output is not None:
            self.output.close()


def task(client, method, path, *, seconds=1200, **params):
    status, upid = client(method, path, **params)
    assert status == 200 and isinstance(upid, str) and upid.startswith("UPID:"), (status, upid)
    from urllib.parse import quote
    endpoint = f"/nodes/{upid.split(':')[1]}/tasks/{quote(upid, safe='')}/status"
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        code, value = client("GET", endpoint)
        assert code == 200, (code, value)
        if value.get("status") == "stopped":
            assert value.get("exitstatus") == "OK", value
            return
        time.sleep(2)
    raise RuntimeError("task timed out: " + endpoint)


def qga(client, at, number, script, *, seconds=180, executable="/bin/sh", arguments=None,
        retry_status_timeout=False):
    base = f"/nodes/{at}/qemu/{number}/agent"
    params = dict(command=[executable, *arguments] if arguments is not None else executable)
    if script is not None:
        params["input_data"] = script
    status, value = client("POST", base + "/exec", **params)
    assert status == 200, (status, value)
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        status, result = client("GET", base + "/exec-status", pid=value["pid"])
        if (retry_status_timeout and status == 500 and "guest-exec-status" in str(result)
                and "got timeout" in str(result)):
            emit("AGENT_STATUS_WAIT", dict(node=at, vmid=number, pid=value["pid"],
                                           response=str(result)[:500]))
            time.sleep(2)
            continue
        assert status == 200, (status, result)
        if result.get("exited"):
            assert result.get("exitcode") == 0 and not result.get("out-truncated"), result
            return result.get("out-data", "")
        time.sleep(1)
    raise RuntimeError("guest command timed out")


def agent_ready(client, at, number, *, seconds=240):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if client("POST", f"/nodes/{at}/qemu/{number}/agent/ping")[0] == 200:
            return
        time.sleep(2)
    raise RuntimeError(f"guest agent not ready: {at}/{number}")


def report_at(lab, identity, port):
    api = lab.quenvelt.Api("127.0.0.1", port, True)
    api.login(*identity, None)
    return lab.quenvelt.examine(api, identity[0])
