"""Shows what is new in the packages of Proxmox VE since the versions in packages.json.

It ends with an error if there is anything new, and names what mentions permissions once more at the
end. Then compare all changes with the rules in quenvelt.py, correct them, and put the new versions
into packages.json.
"""

import gzip
import json
import pathlib
import re
import sys
import urllib.error
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from quenvelt import order  # noqa: E402

PACKAGES = "http://download.proxmox.com/debian/pve/dists/"
CHANGES = "https://git.proxmox.com/?p={}.git;a=blob_plain;f=debian/changelog;hb={}"
SOURCES = {
    "libpve-access-control": "pve-access-control",
    "libpve-guest-common-perl": "pve-guest-common",
    "libpve-network-perl": "pve-network",
    "libpve-storage-perl": "pve-storage",
}
OLDER = {"buster", "bullseye", "jessie", "stretch", "wheezy"}
WORDS = re.compile(
    r"privilege|permission|\bpriv|\bacl|\brights?\b|\brole|\btoken|\brealm|openid"
    r"|root@pam|root.only|\b(Sys|VM|Datastore|Mapping|SDN|Pool|User|Group|Realm)\.[A-Z]",
    re.IGNORECASE,
)


def read(url):
    with urllib.request.urlopen(url, timeout=60) as answer:
        return answer.read()


def newest(suite):
    """The newest version of every package in a suite of Debian."""
    url = f"{PACKAGES}{suite}/pve-no-subscription/binary-amd64/Packages.gz"
    found = {}
    for part in gzip.decompress(read(url)).decode().split("\n\n"):
        name = re.search(r"^Package: (.+)$", part, re.MULTILINE)
        version = re.search(r"^Version: (.+)$", part, re.MULTILINE)
        if name and version:
            found.setdefault(name[1], []).append(version[1])
    return {name: max(versions, key=order) for name, versions in found.items()}


def changes(package, suite, since):
    """The entries of the changelog after this version, the newest first."""
    source = SOURCES.get(package, package)
    try:
        text = read(CHANGES.format(source, f"stable-{suite}"))
    except urllib.error.HTTPError as error:  # the newest suite has no branch of its own
        if error.code != 404:
            raise
        text = read(CHANGES.format(source, "HEAD"))
    for entry in re.split(r"^(?=\S+ \(.+?\) )", text.decode(errors="replace"), flags=re.MULTILINE):
        version = re.match(r"\S+ \((.+?)\) ", entry)
        if version and order(version[1]) > order(since):
            yield entry.strip()


def main():
    known = json.loads((HERE / "packages.json").read_text())
    important, count = [], 0
    for suite in sorted(set(re.findall(r'href="([a-z]+)/"', read(PACKAGES).decode()))):
        if suite not in known and suite not in OLDER:
            important.append(f"There are packages for {suite}, maybe a new Proxmox VE")
    for suite, versions in known.items():
        there = newest(suite)
        for package, since in versions.items():
            now = there.get(package)
            if now is None:
                important.append(f"{package} is no longer in {suite}")
            elif order(now) > order(since):
                count += 1
                print(f"\n== {package} in {suite}: {since} -> {now}")
                entries = list(changes(package, suite, since))
                if not entries:
                    important.append(f"{package} {now} in {suite}: no changelog found")
                for entry in entries:
                    print(f"\n{entry}")
                    points = re.split(r"\n\s*\n|\n(?=  \* )", entry)
                    important += [
                        f"{package} in {suite}: {' '.join(point.split())}"
                        for point in points
                        if WORDS.search(point)
                    ]
    print(f"\n{count} packages are newer than in packages.json")
    if important:
        print("\nLook at these first:")
        print("\n".join(f"- {line}" for line in important))
    return 1 if count or important else 0


if __name__ == "__main__":
    sys.exit(main())
