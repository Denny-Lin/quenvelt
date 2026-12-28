"""Offline coverage for disk ownership reassignment, including denied and uncertain states."""
import unittest

import quenvelt
from test_quenvelt import Fake, guest


class DiskReassignment(unittest.TestCase):
    def examine(self, kind="qemu", version="9.3.1", source=None, target=None,
                status="stopped", target_status="running", target_node="one", store="dir",
                remove=None, add=None, answers=None, volume=None, slot=None):
        right = ("VM.Monitor" if version.startswith("8") else quenvelt.AGENT + "Unrestricted")
        right = right if kind == "qemu" else "VM.Console"
        mine = {"/vms/100": ["VM.Audit", "VM.Config.Disk"],
                "/vms/101": ["VM.Audit", "VM.Config.Disk", right],
                "/storage/disks": ["Datastore.AllocateSpace"]}
        for path, rights in (add or {}).items():
            mine.setdefault(path, []).extend(rights)
        if remove:
            path, right = remove
            mine[path].remove(right)
        slot = slot or ("scsi0" if kind == "qemu" else "mp0")
        volume = volume or f"disks:100/vm-100-disk-0.{'qcow2' if kind == 'qemu' else 'raw'}"
        if kind == "qemu":
            a = {"agent": 0, "ostype": "win11", slot: volume}
            b = {"agent": 1, "ostype": "l26", "scsi0": "private:101/vm-101-disk-0.raw"}
        else:
            a = {"cmode": "console", "ostype": "debian", "unprivileged": 1,
                 "rootfs": "private:subvol-100-disk-0",
                 slot: volume + (",mp=/data" if slot.startswith("mp") else "")}
            b = {"cmode": "shell", "ostype": "debian", "unprivileged": 1,
                 "rootfs": "private:subvol-101-disk-0"}
        a.update(source or {})
        b.update(target or {})
        replies = {"/version": {"version": version},
                   "/cluster/resources": [guest(100, kind, status=status),
                                          guest(101, kind, status=target_status, node=target_node)],
                   f"/nodes/one/{kind}/100/config": a,
                   f"/nodes/{target_node}/{kind}/101/config": b,
                   "/nodes/one/storage": [{"storage": "disks", "type": store,
                                           "content": "images,rootdir"}],
                   "/cluster/replication": [], **(answers or {})}
        self.fake = Fake(mine, answers=replies)
        self.report = quenvelt.examine(self.fake, "bob@pve")
        return [way for g in self.report["guests"] if g["id"] == 100
                for way in g["ways"] if "reassign its disk" in way["how"]]

    def test_allocate_space_without_storage_audit_or_clone(self):
        for kind in ("qemu", "lxc"):
            for version in ("8.4.1", "9.3.1"):
                with self.subTest(kind=kind, version=version):
                    found = self.examine(kind, version)
                    self.assertEqual(len(found), 1)
                    self.assertTrue(found[0]["reads"])
                    self.assertIn("removing the disk from this guest", found[0]["how"])
                    self.assertNotIn("Datastore.Audit", str(found))
                    self.assertNotIn("VM.Clone", str(found))
                    self.assertFalse(self.report["full_control"])

    def test_all_three_reassignment_permissions_are_required(self):
        for kind in ("qemu", "lxc"):
            for path, right in (("/vms/100", "VM.Config.Disk"), ("/vms/101", "VM.Config.Disk"),
                                ("/storage/disks", "Datastore.AllocateSpace")):
                with self.subTest(kind=kind, path=path):
                    self.assertFalse(self.examine(kind, remove=(path, right)))

    def test_helper_must_be_accessible(self):
        self.assertFalse(self.examine(remove=("/vms/101", quenvelt.AGENT + "Unrestricted")))
        self.assertFalse(self.examine("lxc", remove=("/vms/101", "VM.Console")))

    def test_same_node_is_required_even_for_shared_storage(self):
        self.assertFalse(self.examine(target_node="two", answers={
            "/nodes": [{"node": n, "status": "online"} for n in ("one", "two")],
            "/nodes/two/storage": [{"storage": "disks", "type": "dir",
                                   "content": "images", "shared": 1}],
            "/nodes/one/storage": [{"storage": "disks", "type": "dir",
                                   "content": "images", "shared": 1}]}))

    def test_source_templates_cannot_be_reassigned(self):
        for kind in ("qemu", "lxc"):
            self.assertFalse(self.examine(kind, source={"template": 1}))

    def test_source_running_requires_stop_or_condition(self):
        for kind in ("qemu", "lxc"):
            self.assertIn("once somebody stops it", self.examine(kind, status="running")[0]["only"])
            found = self.examine(kind, status="running", add={"/vms/100": ["VM.PowerMgmt"]})[0]
            self.assertIn("stop it", found["how"])
            self.assertTrue(found["reads"])

    def test_unused_source_can_remain_running(self):
        for kind in ("qemu", "lxc"):
            found = self.examine(kind, status="running", slot="unused0")[0]
            self.assertNotIn("stops it", found.get("only", ""))
            if kind == "lxc":
                self.assertIn("as unused0, attach it there as mp0", found["how"])

    def test_lxc_rootfs_is_not_a_reassignment_source(self):
        self.assertFalse(self.examine("lxc", slot="rootfs"))

    def test_lxc_moves_to_unused_before_attaching_at_another_mount(self):
        found = self.examine("lxc", target={"mp0": "private:subvol-101-disk-1,mp=/data"})[0]
        self.assertIn("as unused0, attach it there as mp1 at a free mount path", found["how"])

    def test_protection_differs_between_8_and_9_and_between_guests(self):
        for kind in ("qemu", "lxc"):
            self.assertTrue(self.examine(kind, "8.4.1", source={"protection": 1}))
            self.assertFalse(self.examine(kind, source={"protection": 1}))
        self.assertTrue(self.examine(target={"protection": 1}))
        for version in ("8.4.1", "9.3.1"):
            self.assertFalse(self.examine("lxc", version, target={"protection": 1}))

    def test_old_version_9_protection_rule_is_conditional_if_package_unread(self):
        for kind, package in (("qemu", "qemu-server"), ("lxc", "pve-container")):
            found = self.examine(kind, "9.1.0", source={"protection": 1})[0]
            self.assertIn(package + " older than", found["only"])

    def test_package_boundary_for_source_protection(self):
        for kind, package, old, new in (("qemu", "qemu-server", "9.2.13", "9.2.14"),
                                        ("lxc", "pve-container", "6.1.15", "6.1.16")):
            for installed, expected in ((old, True), (new, False)):
                with self.subTest(kind=kind, installed=installed):
                    found = self.examine(kind, "9.1.0", source={"protection": 1},
                        add={"/nodes/one": ["Sys.Audit"]}, answers={
                            "/nodes/one/apt/versions": [
                                {"Package": package, "OldVersion": installed}]})
                    self.assertEqual(bool(found), expected)

    def test_locks_are_retained_as_conditions(self):
        for kind in ("qemu", "lxc"):
            found = self.examine(kind, source={"lock": "backup"}, target={"lock": "migrate"})[0]
            self.assertIn("locked", found["only"])

    def test_snapshot_reference_blocks_but_unread_snapshot_is_conditional(self):
        for kind in ("qemu", "lxc"):
            path = f"/nodes/one/{kind}/100/snapshot"
            slot, ext = ("scsi0", "qcow2") if kind == "qemu" else ("mp0", "raw")
            answers = {path: [{"name": "old", "snaptime": 1}], path + "/old/config": {
                slot: f"disks:100/vm-100-disk-0.{ext}"}}
            self.assertFalse(self.examine(kind, answers=answers))
            answers[path + "/old/config"] = quenvelt.Refused(403, "Permission check failed")
            self.assertIn("unread snapshot", self.examine(kind, answers=answers)[0]["only"])
            self.assertIn("unread snapshot", self.examine(kind, answers={
                path: quenvelt.Refused(403, "Permission check failed")})[0]["only"])

    def test_snapshot_beyond_read_limit_cannot_be_assumed_clear(self):
        path = "/nodes/one/qemu/100/snapshot"
        answers = {path: [{"name": f"s{i}", "snaptime": i} for i in range(20)]}
        answers.update({path + f"/s{i}/config": {} for i in range(20)})
        self.assertIn("unread snapshot", self.examine(answers=answers)[0]["only"])

    def test_current_duplicate_and_unknown_path_alias(self):
        self.assertFalse(self.examine(source={"scsi2": "disks:100/vm-100-disk-0.qcow2"}))
        self.assertIn("another path",
                      self.examine(source={"scsi2": "/mnt/disks/same.raw"})[0]["only"])
        self.assertIn("another path",
                      self.examine(source={"scsi2": "alias:100/other.qcow2"})[0]["only"])

    def test_rename_storage_features(self):
        cases = [("dir", "disks:100/vm-100-disk-0.raw", True),
                 ("nfs", "disks:100/vm-100-disk-0.qcow2", True),
                 ("cifs", "disks:100/vm-100-disk-0.vmdk", True),
                 ("lvmthin", "disks:vm-100-disk-0", True),
                 ("lvm", "disks:vm-100-disk-0", True),
                 ("rbd", "disks:vm-100-disk-0", True),
                 ("zfs", "disks:vm-100-disk-0", False),
                 ("iscsi", "disks:0.0.0.scsi-3600", False),
                 ("dir", "disks:100/base-100-disk-0.raw", False)]
        for store, volume, allowed in cases:
            with self.subTest(store=store, volume=volume):
                self.assertEqual(bool(self.examine(store=store, volume=volume)), allowed)
        for store in ("dir", "btrfs"):
            self.assertFalse(self.examine(
                "lxc", store=store, volume="disks:100/vm-100-disk-0.subvol"))
        self.assertTrue(self.examine("lxc", store="zfspool", volume="disks:subvol-100-disk-0"))
        self.assertIn("storage supports reassigning", self.examine(store="custom")[0]["only"])

    def test_replicated_target_and_unknown_replication(self):
        self.assertFalse(self.examine(answers={"/cluster/replication": [{"guest": 101}]}))
        self.assertTrue(self.examine(store="zfspool", volume="disks:vm-100-disk-0",
                                    answers={"/cluster/replication": [{"guest": 101}]}))
        self.assertIn("not replicated", self.examine(answers={
            "/cluster/replication": quenvelt.Refused(403, "Permission check failed")})[0]["only"])

    def test_no_free_target_slot(self):
        self.assertFalse(self.examine(
            target={f"scsi{i}": f"private:101/vm-101-disk-{i}.raw" for i in range(31)}))
        self.assertFalse(self.examine(
            "lxc", target={f"unused{i}": f"private:subvol-101-disk-{i+1}" for i in range(256)}))

    def test_target_with_unknown_config_is_not_assumed_unprotected_or_roomy(self):
        # With only Console, an unread destination config does not establish a root shell.
        self.assertFalse(self.examine("lxc", answers={
            "/nodes/one/lxc/101/config": quenvelt.Refused(403, "hidden")}))

    def test_pending_source_disk_cannot_be_assumed_to_survive_stop(self):
        found = self.examine(status="running", add={"/vms/100": ["VM.PowerMgmt"]}, answers={
            "/nodes/one/qemu/100/pending": [{"key": "scsi0",
                                             "value": "disks:100/vm-100-disk-0.qcow2",
                                             "pending": "disks:100/vm-100-disk-2.qcow2"}]})[0]
        self.assertIn("still in this disk slot after stopping", found["only"])

    def test_reset_helper_needs_a_real_start_to_see_a_pending_disk(self):
        """A cached CD can survive reset while its missing file blocks a new process."""
        for hotplug in (0, "disk"):
            with self.subTest(hotplug=hotplug):
                found = self.examine(
                    target={"agent": 0, "ostype": "win11", "hotplug": hotplug,
                            "ide2": "cds:iso/recovery.iso,media=cdrom"},
                    remove=("/vms/101", quenvelt.AGENT + "Unrestricted"),
                    add={"/vms/101": ["VM.Console", "VM.PowerMgmt"],
                         "/storage/cds": ["Datastore.Audit"]}, answers={
                        "/nodes/one/storage": [
                            {"storage": "disks", "type": "dir", "content": "images,rootdir"},
                            {"storage": "cds", "type": "dir", "content": "iso"}],
                        "/nodes/one/storage/cds/content?iso": [],
                        "/nodes/one/qemu/101/pending": [{
                            "key": "ide2", "value": "cds:iso/recovery.iso,media=cdrom",
                            "pending": "none,media=cdrom"}],
                    })[0]
                self.assertTrue(found["reads"])
                if hotplug:
                    self.assertNotIn("restart that guest", found["how"])
                else:
                    self.assertIn("restart that guest", found["how"])
                    self.assertIn("recovery.iso", found["only"])
                    self.assertIn("can fully restart", found["only"])

    def test_no_return_path_or_original_guest_control_is_inferred(self):
        found = self.examine(add={"/vms/100": ["VM.PowerMgmt"]})[0]
        self.assertTrue(found["reads"])
        self.assertNotIn("copy", found)
        self.assertNotIn("machine", found)
        self.assertNotIn("then", found)
        self.assertFalse(self.report["full_control"])


if __name__ == "__main__":
    unittest.main()
