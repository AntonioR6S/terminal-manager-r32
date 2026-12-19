"""Offline tests for bootstrap code, with all system effects mocked."""
import importlib.util
import hashlib
import io
import json
from pathlib import Path
import shlex
import subprocess
import sys
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cli = load("tmr32")
builder = load("build_deb")


class DistributionTests(unittest.TestCase):
    def test_preflight_actual_module_import(self):
        # Execute the real entrypoint with isolated module resolution, no user PYTHONPATH.
        r=subprocess.run([sys.executable,'-E','-s','-B',str(HERE/'prepare.py'),'--help'],capture_output=True,timeout=10)
        self.assertEqual(r.returncode,0,r.stderr.decode());self.assertIn(b'--preflight-only',r.stdout)

    def test_package_selection(self):
        self.assertEqual(builder.destination("distribution/tmr32.py"), "usr/bin/tmr32")
        self.assertEqual(builder.destination("portable/mcp-frontend"),
                         "usr/lib/terminal-manager-r32/portable/mcp-frontend")
        for path in ("backups/private.zip", "portable/test_lifecycle.py",
                     "portable/credentials.json", "docs/raw.log",
                     "../src/broker.py", "src/private.pem"):
            self.assertIsNone(builder.destination(path))
        self.assertNotIn("postinst", builder.CONTROL)
        self.assertIn("Version: 3.2~rc2-7\n", builder.CONTROL)
        self.assertEqual(builder.destination("distribution/setup_wizard.py"), "usr/bin/tmr32-setup")
        self.assertEqual(builder.destination("distribution/terminal-manager-r32.desktop"),
                         "usr/share/applications/terminal-manager-r32.desktop")
        self.assertEqual(builder.destination("distribution/client_access.py"),
                         "usr/lib/terminal-manager-r32/distribution/client_access.py")
        for source, name in (("LICENSE", "LICENSE"),
                             ("debian/copyright", "copyright"),
                             ("THIRD_PARTY_NOTICES.md", "THIRD_PARTY_NOTICES.md"),
                             ("SECURITY.md", "SECURITY.md")):
            self.assertEqual(builder.destination(source),
                             "usr/share/doc/terminal-manager-r32/" + name)

    def test_license_text_and_copyright(self):
        root = HERE.parent
        license_bytes = (root / "LICENSE").read_bytes()
        self.assertEqual(hashlib.sha256(license_bytes).hexdigest(),
                         "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986")
        copyright_bytes = (root / "debian/copyright").read_bytes()
        self.assertIn(b"GPL-3.0-only", copyright_bytes)
        self.assertIn(b"AntonioR6S", copyright_bytes)
        self.assertTrue(copyright_bytes.endswith(license_bytes))

    def test_client_commands_match_exact_sudoers_and_ssh(self):
        docs = (HERE / "CLIENTS.md").read_text(encoding="utf-8")
        local = docs.split("```sh\n", 1)[1].splitlines()[0]
        sudoers = docs.split("```sudoers\n", 1)[1].splitlines()[0]
        ssh = docs.split("```text\n", 1)[1].splitlines()[0]
        self.assertEqual(shlex.split(local), ["/usr/bin/sudo", "-n", "-u", "tmr32diag", "--",
            "/usr/bin/setpriv", "--no-new-privs", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
            "LC_ALL=C.UTF-8", "/usr/bin/python3", "-I", "-B", cli.FRONT])
        self.assertEqual(shlex.split(sudoers.split("NOSETENV: ", 1)[1]), shlex.split(local)[5:])
        self.assertTrue(ssh.startswith(f'restrict,command="exec {local}" ssh-ed25519 '))

    def test_reference_host_denied(self):
        with patch.object(cli.os, "getuid", return_value=0), \
             patch.object(cli.os, "geteuid", return_value=0), \
             patch.object(cli.os.path, "lexists", return_value=True):
            with self.assertRaisesRegex(ValueError, "REFERENCE_HOST_CONFLICT"):
                cli.require_root()

    def test_nonroot_admin_denied(self):
        with patch.object(cli.os, "getuid", return_value=1000), \
             patch.object(cli.os, "geteuid", return_value=1000):
            with self.assertRaisesRegex(ValueError, "LOCAL_ADMIN_REQUIRED"):
                cli.require_root()

    def test_report_fixed_readonly_calls(self):
        seen = []

        def fake_run(argv, **kwargs):
            self.assertEqual(argv, ["/usr/sbin/runuser", "-u", "tmr32diag", "--",
                                    "/usr/bin/setpriv", "--no-new-privs", cli.PY, "-I", "-B", cli.FRONT])
            self.assertEqual(kwargs["env"], cli.ENV)
            self.assertEqual(kwargs["cwd"], "/")
            requests = [json.loads(x) for x in kwargs["input"].splitlines()]
            self.assertEqual(requests[0]["method"], "initialize")
            self.assertEqual(requests[1]["method"], "notifications/initialized")
            replies = [{"jsonrpc": "2.0", "id": 1,
                        "result": {"protocolVersion": "2024-11-05"}}]
            for req in requests[2:]:
                self.assertEqual(req["method"], "tools/call")
                seen.append(req["params"]["name"])
                replies.append({"jsonrpc": "2.0", "id": req["id"], "result": {
                    "isError": False, "content": [{"text": '{"sample":1}'}]}})
            return subprocess.CompletedProcess(argv, 0,
                ("\n".join(json.dumps(x) for x in replies) + "\n").encode(), b"")

        with patch.object(cli, "require_root"), \
             patch.object(cli.Path, "is_file", return_value=True), \
             patch.object(cli.subprocess, "run", side_effect=fake_run), \
             redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.observations(True), 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["state"], "OBSERVATIONS_RETURNED")
        self.assertFalse(data["health_certified"])
        self.assertEqual(len(seen), 23)
        self.assertNotIn("maintenance_apply", seen)
        self.assertNotIn("maintenance_preview", seen)
        self.assertNotIn("performance_sample", seen)
        self.assertNotIn("delegated_recipe_install", seen)

    def test_report_missing_reply_not_pass(self):
        response = b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05"}}\n'
        with patch.object(cli, "require_root"), \
             patch.object(cli.Path, "is_file", return_value=True), \
             patch.object(cli.subprocess, "run", return_value=subprocess.CompletedProcess([],0,response,b"")), \
             redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.observations(False), 1)
        self.assertEqual(json.loads(out.getvalue())["state"], "OBSERVATIONS_PARTIAL")


if __name__ == "__main__":
    unittest.main()
