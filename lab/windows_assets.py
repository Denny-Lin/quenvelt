"""Official evaluation media and a one-run unattended Windows fixture; no disk publication."""
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import xml.etree.ElementTree as E

from extended_common import ROOT, command

MEDIA = {
    "windows.iso": "https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&country=US&culture=en-us",
    "virtio.iso": "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso",
    "cloudbase.msi": "https://www.cloudbase.it/downloads/CloudbaseInitSetup_Stable_x64.msi",
}


def download(name, url, folder):
    path = folder / name
    command(["curl", "--fail", "--location", "--retry", "3", "--max-time", "1800",
             "--output", str(path), url], timeout=1900)
    with path.open("rb") as f:
        first = f.read(2 * 1024 * 1024)
    if name.endswith(".iso"):
        assert path.stat().st_size > 100 * 1024 * 1024
        assert b"CD001" in first or b"NSR02" in first or b"NSR03" in first, "not an optical image"
    else:
        assert first.startswith(bytes.fromhex("d0cf11e0a1b11ae1")), "not an MSI installer"
    digest = hashlib.file_digest(path.open("rb"), "sha256").hexdigest()
    return dict(url=url, sha256=digest, bytes=path.stat().st_size)


def answer_file(secret):
    ns = "urn:schemas-microsoft-com:unattend"
    wcm = "http://schemas.microsoft.com/WMIConfig/2002/State"
    E.register_namespace("", ns)
    E.register_namespace("wcm", wcm)
    root = E.Element("{" + ns + "}unattend")
    settings_by_pass = {}

    def node(parent, name, text=None, /, **attrs):
        n = E.SubElement(parent, "{" + ns + "}" + name, attrs)
        n.text = text
        return n

    def component(pass_name, name):
        if pass_name not in settings_by_pass:
            settings_by_pass[pass_name] = node(root, "settings", **{"pass": pass_name})
        settings = settings_by_pass[pass_name]
        return node(settings, "component", name=name, processorArchitecture="amd64",
                    publicKeyToken="31bf3856ad364e35", language="neutral", versionScope="nonSxS")

    locale = component("windowsPE", "Microsoft-Windows-International-Core-WinPE")
    ui = node(locale, "SetupUILanguage")
    node(ui, "UILanguage", "en-US")
    for name in ("InputLocale", "SystemLocale", "UILanguage", "UserLocale"):
        node(locale, name, "en-US")
    setup = component("windowsPE", "Microsoft-Windows-Setup")
    disks = node(setup, "DiskConfiguration")
    disk = node(disks, "Disk", **{"{" + wcm + "}action": "add"})
    node(disk, "DiskID", "0")
    node(disk, "WillWipeDisk", "true")
    parts = node(disk, "CreatePartitions")
    for order, size in ((1, "550"), (2, None)):
        p = node(parts, "CreatePartition", **{"{" + wcm + "}action": "add"})
        node(p, "Order", str(order)); node(p, "Type", "Primary")
        node(p, "Size", size) if size else node(p, "Extend", "true")
    mods = node(disk, "ModifyPartitions")
    for number in (1, 2):
        p = node(mods, "ModifyPartition", **{"{" + wcm + "}action": "add"})
        node(p, "Order", str(number)); node(p, "PartitionID", str(number))
        node(p, "Format", "NTFS")
        node(p, "Label", "System" if number == 1 else "Windows")
        node(p, "Active", "true") if number == 1 else node(p, "Letter", "C")
    node(disks, "WillShowUI", "OnError")
    image = node(node(setup, "ImageInstall"), "OSImage")
    metadata = node(node(image, "InstallFrom"), "MetaData", **{"{" + wcm + "}action": "add"})
    node(metadata, "Key", "/IMAGE/INDEX"); node(metadata, "Value", "1")
    destination = node(image, "InstallTo")
    node(destination, "DiskID", "0"); node(destination, "PartitionID", "2")
    user = node(setup, "UserData")
    node(user, "AcceptEula", "true"); node(user, "FullName", "Lab"); node(user, "Organization", "quenvelt")
    shell = component("specialize", "Microsoft-Windows-Shell-Setup")
    node(shell, "ComputerName", "qxwin"); node(shell, "TimeZone", "UTC")
    shell = component("oobeSystem", "Microsoft-Windows-Shell-Setup")
    accounts = node(node(shell, "UserAccounts"), "AdministratorPassword")
    node(accounts, "Value", secret); node(accounts, "PlainText", "true")
    login = node(shell, "AutoLogon")
    p = node(login, "Password"); node(p, "Value", secret); node(p, "PlainText", "true")
    node(login, "Username", "Administrator"); node(login, "Enabled", "true"); node(login, "LogonCount", "1")
    oobe = node(shell, "OOBE")
    for name in ("HideEULAPage", "HideOEMRegistrationScreen", "HideOnlineAccountScreens", "HideWirelessSetupInOOBE"):
        node(oobe, name, "true")
    node(oobe, "ProtectYourPC", "3")
    cmd = node(node(shell, "FirstLogonCommands"), "SynchronousCommand", **{"{" + wcm + "}action": "add"})
    node(cmd, "Order", "1")
    node(cmd, "Description", "Prepare disposable validation services")
    node(cmd, "CommandLine", r'cmd.exe /c for %d in (D E F G H I J K L) do @if exist %d:\extended-setup.ps1 powershell.exe -NoProfile -ExecutionPolicy Bypass -File %d:\extended-setup.ps1')
    return E.tostring(root, encoding="utf-8", xml_declaration=True)


def main():
    folder = ROOT / "work/windows-media"
    folder.mkdir(parents=True, exist_ok=False)
    manifests = {}
    # Reject an HTML access-denial page before spending time installing Windows.
    for name in ("virtio.iso", "cloudbase.msi", "windows.iso"):
        manifests[name] = download(name, MEDIA[name], folder)
    payload = folder / "payload"
    payload.mkdir()
    command(["xorriso", "-osirrox", "on", "-indev", str(folder / "virtio.iso"),
             "-extract", "/guest-agent/qemu-ga-x86_64.msi", str(payload / "qemu-ga.msi")])
    command(["xorriso", "-osirrox", "on", "-indev", str(folder / "virtio.iso"),
             "-extract", "/vioserial", str(payload / "vioserial")])
    (payload / "cloudbase.msi").write_bytes((folder / "cloudbase.msi").read_bytes())
    (payload / "extended-setup.ps1").write_bytes((ROOT / "lab/windows_setup.ps1").read_bytes())
    secret = "Lab-" + secrets.token_hex(18) + "!aA7"
    print("::add-mask::" + secret, flush=True)
    private = folder / "credentials.json"
    private.write_text(json.dumps(dict(username="Administrator", password=secret)))
    private.chmod(0o600)
    (payload / "Autounattend.xml").write_bytes(answer_file(secret))
    command(["xorriso", "-as", "mkisofs", "-quiet", "-J", "-R", "-V", "EXTENDED_SETUP",
             "-o", str(folder / "setup.iso"), str(payload)])
    output = ROOT / "work/extended/media-provenance.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifests, indent=2) + "\n")


if __name__ == "__main__":
    main()
