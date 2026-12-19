"""Offline delta tests; no actual sudo, syscalls outside temporary fixtures, or runtime changes."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


wizard = load("setup_wizard")
access = load("client_access")


class FakeRunner:
    def __init__(self, fail=None):
        self.calls = []
        self.fail = fail

    def preflight(self, name, uid):
        self.calls.append(("preflight", name, uid))
        if self.fail == "preflight":
            raise wizard.Hold("FAILED")
        return {"operator": {"name": name, "uid": uid}}

    def fresh(self):
        self.calls.append(("fresh",))
        if self.fail == "fresh":
            raise wizard.Hold("EXISTING")

    def admin(self, action, name=None, slot=None):
        self.calls.append((action, name, slot))
        if self.fail == action:
            raise wizard.Hold("FAILED")

    def probe(self):
        self.calls.append(("probe",))
        return 23


def session(runner, answers):
    output = []
    it = iter(answers)
    return wizard.Wizard(runner, "operator", 1000, ask=lambda _: next(it),
                         say=output.append, slot_factory=lambda: "setup-fixture"), output


class WizardTests(unittest.TestCase):
    def test_fixed_argv(self):
        self.assertEqual(wizard.admin_args("prepare", "operator", "slot"),
                         ["/usr/bin/sudo", "--", "/usr/bin/tmr32", "prepare",
                          "slot", "--operator", "operator"])
        self.assertEqual(wizard.admin_args("client-enable"),
                         ["/usr/bin/sudo", "--", "/usr/bin/tmr32", "client-access", "enable"])
        self.assertEqual(wizard.admin_args("policy-revoke"),
                         ["/usr/bin/sudo", "--", "/usr/bin/tmr32", "configure", "revoke"])
        for args in [("shell", None, None), ("prepare", "foo;id", "slot"),
                     ("install", None, "../x"), ("uninstall", None, "--apply")]:
            with self.assertRaises(wizard.Hold):
                wizard.admin_args(*args)

    def test_fresh_install_sequence(self):
        r = FakeRunner()
        w, o = session(r, ["y", "s"])
        self.assertTrue(w.install())
        self.assertEqual([x[0] for x in r.calls],
                         ["preflight", "fresh", "prepare", "plan", "install", "policy-status", "status"])
        self.assertIn("setup-fixture", o[-1])

    def test_cancel_before_prepare(self):
        r = FakeRunner()
        w, _ = session(r, [""])
        self.assertFalse(w.install())
        self.assertEqual([x[0] for x in r.calls], ["preflight", "fresh"])

    def test_cancel_after_plan(self):
        r = FakeRunner()
        w, o = session(r, ["y", "n"])
        self.assertFalse(w.install())
        self.assertEqual([x[0] for x in r.calls], ["preflight", "fresh", "prepare", "plan"])
        self.assertIn("retained", o[-1])

    def test_preflight_existing_plan_and_install_failure_stop(self):
        for action in ("preflight", "fresh", "prepare", "plan", "install"):
            with self.subTest(action=action):
                r = FakeRunner(action)
                w, _ = session(r, ["y", "y"])
                with self.assertRaises(wizard.Hold):
                    w.install()
                self.assertEqual(r.calls[-1][0], action)
                self.assertNotIn("status", [x[0] for x in r.calls])

    def test_lifecycle_and_onboarding_consent(self):
        r = FakeRunner()
        w, _ = session(r, ["n", "yes", "yes", "yes"])
        self.assertFalse(w.lifecycle("uninstall", "old"))
        self.assertTrue(w.lifecycle("uninstall", "old"))
        self.assertTrue(w.lifecycle("reinstall", "old"))
        self.assertTrue(w.onboard())
        self.assertEqual([x[0] for x in r.calls], ["client-revoke", "uninstall", "reinstall",
                          "policy-status", "status", "client-plan", "client-enable", "probe"])

    def test_revocation_failure_stops_uninstall(self):
        r = FakeRunner("client-revoke")
        w, _ = session(r, ["yes"])
        with self.assertRaises(wizard.Hold):
            w.lifecycle("uninstall", "old")
        self.assertEqual([x[0] for x in r.calls], ["client-revoke"])

    def test_preflight_schema(self):
        good = {"schema": "tmr32-portable-preflight-v1", "distribution_rc2_ready": True,
                "preflight_ready": True, "systemd": True, "architecture": "x86_64",
                "installation_authorized": False, "operator": {"name": "operator", "uid": 1000},
                "required": {k: True for k in ("python3", "systemctl", "openssl", "apt-get", "dpkg-query")}}
        self.assertEqual(wizard.validate_preflight(good, "operator", 1000), good)
        for k, v in (("architecture", "aarch64"), ("systemd", False),
                     ("installation_authorized", True), ("operator", {"name": "root", "uid": 0}),
                     ("required", {"sudo": False})):
            with self.assertRaises(wizard.Hold):
                wizard.validate_preflight({**good, k: v}, "operator", 1000)
        with self.assertRaises(wizard.Hold):
            wizard.json_strict(b'{"x":1,"x":2}')
        with self.assertRaises(wizard.Hold):
            wizard.json_strict(b'{"x":NaN}')

    def test_probe_contract_and_only_read_calls(self):
        req = [json.loads(x) for x in wizard.probe_payload().splitlines()]
        self.assertEqual([r["method"] for r in req],
                         ["initialize", "notifications/initialized", "tools/list", "tools/call"])
        self.assertEqual(req[-1]["params"]["name"], "portable_status")
        status = {"fixed_tools": 23, "arbitrary_commands": False}
        replies = [
            {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": n} for n in wizard.FIXED]}},
            {"jsonrpc": "2.0", "id": 3, "result": {"isError": False, "content":
             [{"type": "text", "text": json.dumps(status)}]}}]
        encode = lambda x: b"\n".join(json.dumps(i).encode() for i in x)
        self.assertEqual(wizard.validate_probe(encode(replies)), 23)
        with self.assertRaises(wizard.Hold):
            wizard.validate_probe(encode(replies[:-1]))
        replies[-1]["result"]["isError"] = True
        with self.assertRaises(wizard.Hold):
            wizard.validate_probe(encode(replies))

    def test_template_matches_reviewed_launcher(self):
        import shlex
        docs = (HERE / "CLIENTS.md").read_text(encoding="utf-8")
        command = docs.split("```sh\n", 1)[1].splitlines()[0]
        self.assertEqual(wizard.MCP, shlex.split(command))
        t = wizard.template()["mcpServers"]["terminal-manager-r32"]
        self.assertEqual([t["command"], *t["args"]], wizard.MCP)
        rule = access.rule_bytes("operator").decode().split("NOSETENV: ", 1)[1]
        self.assertEqual(shlex.split(rule), wizard.MCP[5:])


class ManagedRuleTests(unittest.TestCase):
    def test_exact_rule_and_injection_rejected(self):
        self.assertEqual(access.parse_rule(access.rule_bytes("operator")), "operator")
        for bad in ("%sudo", "root\nALL", "foo:bar", "a b", "foo*", "a" * 33):
            with self.assertRaises(ValueError):
                access.rule_bytes(bad)
        with self.assertRaises(ValueError):
            access.parse_rule(b"operator ALL=(ALL) NOPASSWD: ALL\n")

    def test_exclusive_publication_and_idempotence(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "managed"
            calls = []
            validator = lambda path=None: calls.append(path)
            raw = access.rule_bytes("operator")
            self.assertTrue(access.enable_rule(p, raw, validator, os.getuid()))
            self.assertEqual(len(calls), 3)
            self.assertFalse(access.enable_rule(p, raw, validator, os.getuid()))
            with self.assertRaises(ValueError):
                access.enable_rule(p, access.rule_bytes("other"), validator, os.getuid())
            self.assertEqual(p.read_bytes(), raw)
            self.assertEqual(list(Path(tmp).iterdir()), [p])
            raw, inode = access.read_rule(p, os.getuid())
            access.remove_exact(p, raw, inode, os.getuid())
            self.assertFalse(p.exists())

    def test_global_validation_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "managed"
            calls = []
            def validator(path=None):
                calls.append(path)
                if len(calls) == 3:
                    raise ValueError("fixture global check")
            with self.assertRaisesRegex(ValueError, "fixture global check"):
                access.enable_rule(p, access.rule_bytes("operator"), validator, os.getuid())
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_refuse_symlink_and_unmanaged_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "managed"
            target = Path(tmp) / "unrelated"
            target.write_bytes(b"untouched")
            p.symlink_to(target)
            with self.assertRaises(OSError):
                access.enable_rule(p, access.rule_bytes("operator"), lambda *_: None, os.getuid())
            self.assertEqual(target.read_bytes(), b"untouched")
            p.unlink()
            p.write_bytes(b"unmanaged")
            p.chmod(0o440)
            with self.assertRaises(ValueError):
                access.enable_rule(p, access.rule_bytes("operator"), lambda *_: None, os.getuid())
            self.assertEqual(p.read_bytes(), b"unmanaged")


if __name__ == "__main__":
    unittest.main()
