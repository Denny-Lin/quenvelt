"""A private OpenLDAP server for the disposable PVE node's password-confirmation tests."""
import contextlib
from pathlib import Path
import re
import resource
import socket
import subprocess
import tempfile
import time


@contextlib.contextmanager
def profile_access(folder, tag, *, profile=Path("/etc/apparmor.d/usr.sbin.slapd"),
                   local=Path("/etc/apparmor.d/local/usr.sbin.slapd")):
    """Allow just this private fixture directory and restore the local policy afterwards."""
    if not profile.exists():
        yield
        return
    assert "local/usr.sbin.slapd" in profile.read_text(), "LDAP profile has no local include"
    assert not local.is_symlink(), "LDAP local profile must not be a symlink"
    marker = "# owned-ldap-" + tag
    name = str(folder.resolve()).replace("\\", "\\\\").replace('"', '\\"')
    block = f'\n{marker}\n  "{name}/" r,\n  "{name}/**" rwk,\n# end-{marker}\n'
    existed = local.exists()
    add = ("import pathlib,sys; p=pathlib.Path(sys.argv[1]); "
           "s=p.read_text() if p.exists() else ''; "
           "assert sys.argv[2] not in s; p.write_text(s+sys.argv[2])")
    remove = ("import pathlib,sys; p=pathlib.Path(sys.argv[1]); s=p.read_text(); "
              "assert s.count(sys.argv[2])==1; s=s.replace(sys.argv[2],''); "
              "p.write_text(s) if sys.argv[3]=='1' or s else p.unlink()")
    subprocess.run(["sudo", "python3", "-c", add, str(local), block], check=True,
                   capture_output=True, text=True, timeout=20)
    try:
        subprocess.run(["sudo", "apparmor_parser", "-r", str(profile)], check=True,
                       capture_output=True, text=True, timeout=30)
        yield
    finally:
        subprocess.run(["sudo", "python3", "-c", remove, str(local), block, str(int(existed))],
                       check=True, capture_output=True, text=True, timeout=20)
        subprocess.run(["sudo", "apparmor_parser", "-r", str(profile)], check=True,
                       capture_output=True, text=True, timeout=30)
        assert marker not in (local.read_text() if local.exists() else "")


@contextlib.contextmanager
def provider(tag, password):
    if not re.fullmatch(r"nx[0-9a-f]{10}", tag):
        raise ValueError("an owned fixture tag is required")
    if not re.fullmatch(r"ldap-[0-9a-f]{32}", password):
        raise ValueError("an independent fixture password is required")
    port = 3902
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", port))
    with tempfile.TemporaryDirectory(prefix="nxldap-") as name:
        folder = Path(name)
        database = folder / "database"
        database.mkdir(mode=0o700)
        suffix = f"dc={tag},dc=lab"
        config, ldif = folder / "slapd.conf", folder / "users.ldif"
        config.write_text(
            "include /etc/ldap/schema/core.schema\n"
            "include /etc/ldap/schema/cosine.schema\n"
            "include /etc/ldap/schema/inetorgperson.schema\n"
            f"pidfile {folder / 'slapd.pid'}\nargsfile {folder / 'slapd.args'}\n"
            "modulepath /usr/lib/ldap\nmoduleload back_mdb\nthreads 2\n"
            f"database mdb\nsuffix \"{suffix}\"\n"
            f"rootdn \"cn=admin,{suffix}\"\nrootpw \"{password}\"\n"
            f"directory {database}\n"
            "access to attrs=userPassword by self write by anonymous auth by * none\n"
            "access to * by * read\n"
        )
        ldif.write_text(
            f"dn: {suffix}\nobjectClass: top\nobjectClass: dcObject\n"
            f"objectClass: organization\ndc: {tag}\no: Private test directory\n\n"
            f"dn: uid=helper,{suffix}\nobjectClass: top\nobjectClass: inetOrgPerson\n"
            f"cn: helper\nsn: helper\nuid: helper\nuserPassword: {password}\n"
        )
        credentials = folder / "password"
        credentials.write_text(password)
        subprocess.run(["/usr/sbin/slapadd", "-f", str(config), "-l", str(ldif)],
                       check=True, capture_output=True, text=True, timeout=30)
        with contextlib.ExitStack() as policies, (folder / "server.log").open("w+") as log:
            policies.enter_context(profile_access(folder, tag))
            process = subprocess.Popen(["/usr/sbin/slapd", "-f", str(config), "-h",
                                        f"ldap://127.0.0.1:{port}", "-d", "1"],
                                       stdout=log, stderr=subprocess.STDOUT,
                                       preexec_fn=lambda: resource.setrlimit(
                                           resource.RLIMIT_NOFILE, (1024, 1024)))
            try:
                for _ in range(80):
                    if process.poll() is not None:
                        log.seek(0)
                        raise AssertionError(f"owned LDAP process exited {process.returncode}: "
                                             + log.read()[-1500:])
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=1):
                            break
                    except OSError:
                        time.sleep(0.25)
                else:
                    raise AssertionError("owned LDAP server did not start")
                args = ["ldapwhoami", "-x", "-H", f"ldap://127.0.0.1:{port}",
                        "-D", f"uid=helper,{suffix}", "-y", str(credentials)]
                valid = subprocess.run(args, check=True, capture_output=True, text=True, timeout=20)
                assert valid.stdout.strip().lower() == f"dn:uid=helper,{suffix}", valid.stdout
                credentials.write_text("incorrect-owned-fixture-password")
                invalid = subprocess.run(args, capture_output=True, text=True, timeout=20)
                assert invalid.returncode == 49, (invalid.returncode, invalid.stderr)
                credentials.write_text(password)
                # QEMU's user-network gateway forwards connections to the host loopback.
                lifetime = {"stopped": False, "closed": False}
                yield (dict(server1="10.0.2.2", port=port, base_dn=suffix, user_attr="uid",
                            mode="ldap"), lifetime)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=10)
                assert process.poll() is not None, "owned LDAP process is still running"
                with socket.socket() as released:
                    released.settimeout(1)
                    closed = released.connect_ex(("127.0.0.1", port)) != 0
                    assert closed, "LDAP port still listens"
                if "lifetime" in locals():
                    lifetime.update(stopped=process.poll() is not None, closed=closed)
