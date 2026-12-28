"""Execute the real lab routing helpers against recording clients, without a node."""
import ast
import copy
import json
import os
from pathlib import Path
import shlex
from types import SimpleNamespace
import unittest


SOURCE = Path(os.environ.get("GAP_CASE_SOURCE", Path(__file__).parent))


def helpers(filename, parent, names, namespace):
    """Load just the requested real closures; never invoke a live case or its setup."""
    tree = ast.parse((SOURCE / filename).read_text())
    outer = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == parent)
    for name in names:
        found = [n for n in ast.walk(outer) if isinstance(n, ast.FunctionDef) and n.name == name]
        if len(found) != 1:
            raise AssertionError((filename, name, len(found)))
        unit = ast.Module(body=[copy.deepcopy(found[0])], type_ignores=[])
        exec(compile(unit, filename, "exec"), namespace)
    return namespace


class RecordingClient:
    def __init__(self):
        self.requests = []

    def __call__(self, method, endpoint, /, **params):
        self.requests.append((method, endpoint, params))
        return 200, {params.get("path", "/"): {"VM.Audit": 1}}

    def task(self, method, endpoint, /, **params):
        self.requests.append((method, endpoint, params))
        return "OK"


class AclArgumentRouting(unittest.TestCase):
    def cli(self, filename, outer, names, **values):
        commands = []

        def node(command):
            commands.append(shlex.split(command))
            return "{}"

        env = {"lab": SimpleNamespace(node=node), "shlex": shlex, "json": json, **values}
        names = (["node"] if filename == "gap_disk_helpers.py" else []) + names
        return helpers(filename, outer, names, env), commands

    def test_realm_acl_grant_and_cleanup_keep_endpoint_and_acl_path(self):
        env, commands = self.cli("gap_realms.py", "realm_gap_cases", ["root", "grant"], undo=[])
        env["grant"]("/access/realm", "Realms", owner="fixture@pve")
        kind, endpoint, params = env["undo"].pop()
        self.assertEqual((kind, endpoint), ("acl", "/access/acl"))
        env["root"]("set", endpoint, **params)
        for args in commands:
            self.assertEqual(args[:3], ["pvesh", "set", "/access/acl"])
            self.assertEqual(args[args.index("--path") + 1], "/access/realm")
        self.assertNotIn("--delete", commands[0])
        self.assertEqual(commands[1][commands[1].index("--delete") + 1], "1")

    def test_realm_ldap_option_names_stay_underscored(self):
        env, commands = self.cli("gap_realms.py", "realm_gap_cases", ["root"])
        env["root"]("create", "/access/domains", base_dn="dc=lab", user_attr="uid")
        self.assertIn("--base_dn", commands[0])
        self.assertIn("--user_attr", commands[0])
        self.assertNotIn("--base-dn", commands[0])

    def test_realm_create_can_forward_a_resource_path(self):
        env, commands = self.cli("gap_realms.py", "realm_gap_cases", ["root", "create"], undo=[])
        env["create"]("/storage", cleanup_path="/storage/fixture", path="/srv/fixture")
        self.assertEqual(commands[0][:3], ["pvesh", "create", "/storage"])
        self.assertEqual(commands[0][-2:], ["--path", "/srv/fixture"])

    def test_disk_acl_grant_and_delete_use_the_actual_helper(self):
        env, commands = self.cli("gap_disk_helpers.py", "disk_helper_gap_cases",
                                 ["root", "grant"], actor="fixture@pve", acls=[])
        env["grant"]("/vms/835102", "Make")
        self.assertEqual(env["acls"], [("/vms/835102", "Make")])
        env["grant"]("/vms/835102", "Make", delete=True)
        self.assertEqual(env["acls"], [])
        for args in commands:
            self.assertEqual(args[:3], ["pvesh", "set", "/access/acl"])
            self.assertEqual(args[args.index("--path") + 1], "/vms/835102")

    def test_disk_permissions_query_keeps_acl_path(self):
        env, commands = self.cli("gap_disk_helpers.py", "disk_helper_gap_cases", ["root", "data"])
        self.assertEqual(env["data"]("/access/permissions", path="/vms/835102"), {})
        args = commands[0]
        self.assertEqual(args[:3], ["pvesh", "get", "/access/permissions"])
        self.assertEqual(args[args.index("--path") + 1], "/vms/835102")

    def test_disk_create_can_forward_storage_path(self):
        env, commands = self.cli("gap_disk_helpers.py", "disk_helper_gap_cases",
                                 ["root", "create"], objects=[])
        env["create"]("/storage", "/storage/fixture", path="/srv/fixture")
        self.assertEqual(env["objects"], ["/storage/fixture"])
        self.assertEqual(commands[0][:3], ["pvesh", "create", "/storage"])
        self.assertEqual(commands[0][-2:], ["--path", "/srv/fixture"])

    def pool(self):
        client = RecordingClient()
        env = helpers("gap_pool_settings.py", "pool_setting_stages", ["call", "task", "grant"],
                      {"root": client, "actor": "fixture@pve", "acls": []})
        return env, client

    def test_pool_acl_grant_and_cleanup_preserve_acl_path(self):
        env, client = self.pool()
        env["grant"]("/pool/old", "Source")
        path, role = env["acls"].pop()
        env["call"](client, "PUT", "/access/acl", path=path, roles=role,
                    users="fixture@pve", delete=1)
        self.assertEqual([r[:2] for r in client.requests], [("PUT", "/access/acl")] * 2)
        self.assertEqual([r[2]["path"] for r in client.requests], ["/pool/old"] * 2)
        self.assertEqual(client.requests[1][2]["delete"], 1)

    def test_pool_permissions_query_keeps_path(self):
        env, client = self.pool()
        result = env["call"](client, "GET", "/access/permissions", path="/vms/1986")
        self.assertEqual(result, {"/vms/1986": {"VM.Audit": 1}})
        self.assertEqual(client.requests[0][:2], ("GET", "/access/permissions"))

    def test_pool_task_can_forward_an_api_path_parameter(self):
        env, client = self.pool()
        env["task"](client, "POST", "/fixture/task", path="/srv/fixture")
        self.assertEqual(client.requests[0], ("POST", "/fixture/task", {"path": "/srv/fixture"}))


if __name__ == "__main__":
    unittest.main()
