#!/usr/bin/python3 -I
"""Nonprivileged terminal wizard for the authenticated RC2-7 bootstrap."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

CLI = "/usr/bin/tmr32"
SUDO = "/usr/bin/sudo"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8",
       "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"}
MCP = [SUDO, "-n", "-u", "tmr32diag", "--", "/usr/bin/setpriv",
       "--no-new-privs", "/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
       "LC_ALL=C.UTF-8", "/usr/bin/python3", "-I", "-B",
       "/opt/tmr32-portable/frontend.py"]
FIXED = frozenset(("system_resources", "system_info", "diagnostic_hardware",
    "hardware_health", "diagnostic_processes", "performance_diagnostics",
    "network_extended_diagnostics", "diagnostic_services", "system_errors",
    "host_counters", "portable_status", "performance_history", "performance_sample",
    "maintenance_capabilities", "maintenance_preview", "maintenance_apply",
    "maintenance_status", "maintenance_diagnostics", "delegated_recipe_capabilities",
    "delegated_recipe_list", "delegated_recipe_install", "delegated_recipe_remove",
    "delegated_recipe_run"))
SLOT = re.compile(r"[a-z][a-z0-9-]{0,31}\Z")
USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
LIMIT = 2 * 1024 * 1024


class Hold(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def json_strict(raw):
    need(type(raw) is bytes and 0 < len(raw) <= LIMIT, "RESPONSE_SIZE")
    def pairs(xs):
        d = {}
        for k, v in xs:
            need(k not in d, "DUPLICATE_JSON_KEY")
            d[k] = v
        return d
    def constant(_):
        raise Hold("NONFINITE_JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def validate_preflight(result, name, uid):
    need(type(result) is dict and result.get("schema") == "tmr32-portable-preflight-v1",
         "PREFLIGHT_SCHEMA")
    need(result.get("distribution_rc2_ready") is True and result.get("preflight_ready") is True
         and result.get("systemd") is True and result.get("architecture") == "x86_64",
         "PREFLIGHT_NOT_READY")
    need(result.get("installation_authorized") is False,
         "PREFLIGHT_NOT_CONSENT")
    op = result.get("operator")
    need(type(op) is dict and type(op.get("uid")) is int and op.get("uid") == uid != 0
         and op.get("name") == name, "PREFLIGHT_OPERATOR_MISMATCH")
    required = result.get("required")
    need(type(required) is dict and set(required) == {"python3", "systemctl", "openssl", "apt-get", "dpkg-query"} and all(v is True for v in required.values()),
         "PREFLIGHT_DEPENDENCIES")
    return result


def admin_args(action, name=None, slot=None):
    if action == "prepare":
        need(type(name) is str and USER.fullmatch(name) and type(slot) is str
             and SLOT.fullmatch(slot), "INVALID_OPERATOR_OR_SLOT")
        tail = [action, slot, "--operator", name]
    elif action in ("plan", "install", "uninstall", "reinstall"):
        need(type(slot) is str and SLOT.fullmatch(slot), "INVALID_SLOT")
        tail = [action, slot]
    elif action in ("status", "report"):
        tail = [action]
    elif action in ("policy-status", "policy-revoke"):
        tail = ["configure", action.removeprefix("policy-")]
    elif action in ("client-plan", "client-enable", "client-revoke"):
        tail = ["client-access", action.removeprefix("client-")]
    else:
        raise Hold("UNLISTED_ACTION")
    return [SUDO, "--", CLI, *tail]


def template():
    return {"mcpServers": {"terminal-manager-r32": {"command": MCP[0], "args": MCP[1:]}}}


def probe_payload():
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                    "clientInfo": {"name": "tmr32-setup", "version": "0.1.0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "portable_status", "arguments": {}}}]
    return b"".join((json.dumps(q) + "\n").encode() for q in requests)


def validate_probe(raw):
    need(type(raw) is bytes and len(raw) <= LIMIT, "MCP_RESPONSE_LIMIT")
    replies = {}
    for line in raw.splitlines():
        obj = json_strict(line)
        need(type(obj) is dict and obj.get("jsonrpc") == "2.0", "MCP_FORMAT")
        if "id" not in obj:
            continue
        i = obj["id"]
        need(type(i) is int and i in (1, 2, 3) and i not in replies and
             "error" not in obj and type(obj.get("result")) is dict, "MCP_REPLY")
        replies[i] = obj["result"]
    need(set(replies) == {1, 2, 3} and replies[1].get("protocolVersion") == "2024-11-05",
         "MCP_INITIALIZATION")
    tools = replies[2].get("tools")
    need(type(tools) is list and 23 <= len(tools) <= 55, "MCP_CATALOG_SIZE")
    need(all(type(t) is dict and type(t.get("name")) is str for t in tools), "MCP_CATALOG")
    names = {t["name"] for t in tools}
    need(len(names) == len(tools) and FIXED <= names, "MCP_FIXED_CATALOG")
    result = replies[3]
    need(result.get("isError") is False, "MCP_STATUS_ERROR")
    c = result.get("content")
    need(type(c) is list and len(c) == 1 and type(c[0]) is dict and
         c[0].get("type") == "text" and type(c[0].get("text")) is str, "MCP_STATUS_FORMAT")
    status = json_strict(c[0]["text"].encode())
    need(type(status) is dict and status.get("fixed_tools") == 23
         and status.get("arbitrary_commands") is False, "MCP_STATUS_CONTRACT")
    return len(names)


class Runner:
    """Fixed argv only; live sudo/TTY consent stays in the trusted admin CLI."""
    def preflight(self, name, uid):
        p = subprocess.run([CLI, "preflight"], capture_output=True, env=ENV, cwd="/",
                           timeout=30, check=False)
        need(p.returncode == 0, "PREFLIGHT_FAILED")
        return validate_preflight(json_strict(p.stdout), name, uid)

    def fresh(self):
        import pwd
        paths = ("/opt/tmr32-portable", "/opt/terminal-manager-r32",
                 "/etc/tmr32-a5-maintenance", "/var/lib/tmr32-delegated")
        need(not any(os.path.lexists(p) for p in paths), "EXISTING_OR_RETAINED_RUNTIME")
        try:
            pwd.getpwnam("tmr32diag")
        except KeyError:
            return
        raise Hold("EXISTING_RUNTIME_ACCOUNT")

    def admin(self, action, name=None, slot=None):
        p = subprocess.run(admin_args(action, name, slot), env=ENV, cwd="/", check=False)
        need(p.returncode == 0, "ADMIN_STEP_FAILED:" + action)

    def probe(self):
        p = subprocess.run(MCP, input=probe_payload(), capture_output=True, env=ENV,
                           cwd="/", timeout=90, check=False)
        need(p.returncode == 0, "MCP_LAUNCH_FAILED")
        return validate_probe(p.stdout)


class Wizard:
    def __init__(self, runner, name, uid, ask=input, say=print, slot_factory=None):
        need(type(name) is str and USER.fullmatch(name) and type(uid) is int and uid > 0,
             "NONROOT_OPERATOR")
        self.runner, self.name, self.uid = runner, name, uid
        self.ask, self.say = ask, say
        self.slot_factory = slot_factory or (lambda: "setup-" + uuid.uuid4().hex[:12])

    def yes(self, prompt):
        return self.ask(prompt + " [y/s/N]: ").strip().lower() in ("y", "yes", "s", "si", "sì")

    def check(self):
        result = self.runner.preflight(self.name, self.uid)
        self.say("Compatibility preflight passed. This is not installation consent.")
        return result

    def install(self):
        self.check()
        self.runner.fresh()
        slot = self.slot_factory()
        need(type(slot) is str and SLOT.fullmatch(slot), "INVALID_NEW_SLOT")
        self.say("New signed stage: " + slot)
        if not self.yes("Prepare a new local stage? No remote access or maintenance delegation"):
            return False
        self.runner.admin("prepare", self.name, slot)
        self.runner.admin("plan", slot=slot)
        if not self.yes("Continue to the administrator's digest-bound install confirmation?"):
            self.say("Stage retained; no runtime installation requested. Slot: " + slot)
            return False
        self.runner.admin("install", slot=slot)
        self.runner.admin("policy-status")
        self.runner.admin("status")
        self.say("Install and local status commands completed. Keep this slot: " + slot)
        return True

    def lifecycle(self, operation, slot):
        need(operation in ("uninstall", "reinstall") and type(slot) is str and
             SLOT.fullmatch(slot), "INVALID_LIFECYCLE")
        self.say("Slot: " + slot + ". Runtime state is retained; no data purge is offered.")
        if not self.yes("Continue to the administrator's digest-bound " + operation + " confirmation?"):
            return False
        if operation == "uninstall":
            self.runner.admin("client-revoke")
        self.runner.admin(operation, slot=slot)
        if operation == "reinstall":
            self.runner.admin("policy-status")
            self.runner.admin("status")
        self.say(operation + " command completed; existing policy/recovery rules still apply.")
        return True

    def onboard(self):
        self.runner.admin("client-plan")
        if not self.yes("Continue to administrator approval of the exact local MCP launcher rule?"):
            return False
        self.runner.admin("client-enable")
        n = self.runner.probe()
        self.say("Local stdio probe verified the 23 fixed tools (" + str(n) +
                 " total). This does not certify external AI clients or other sudo rules.")
        self.say("Import or merge this template in a supported local stdio client:")
        self.say(json.dumps(template(), indent=2))
        return True


def menu(w):
    w.say("Terminal Manager R3.2 — guided local setup (pre-release)")
    w.say("Use only after authenticating the publisher and installing the bootstrap.")
    w.say("Use on a disposable laboratory host. Optional transport and maintenance remain off by default.")
    while True:
        w.say("\n1 Compatibilità / Compatibility check\n2 Installa / Install local core\n"
              "3 Stato / Local status\n4 Report completo / Full local report\n"
              "5 Collega IA / Set up local MCP client\n6 Revoca manutenzione / Revoke maintenance\n"
              "7 Revoca accesso client / Revoke managed client access\n"
              "8 Disinstalla / Uninstall runtime (state retained)\n"
              "9 Reinstalla / Reinstall retained runtime\n0 Esci / Exit")
        option = w.ask("Choose: ").strip()
        if option == "0":
            return
        if option == "1":
            w.check()
        elif option == "2":
            w.install()
        elif option in ("3", "4"):
            if w.yes("Run the local read-only report through the administrator CLI?"):
                w.runner.admin("status" if option == "3" else "report")
        elif option == "5":
            w.onboard()
        elif option in ("6", "7"):
            if w.yes("Request local revocation? Existing in-flight effects and sessions may remain"):
                w.runner.admin("policy-revoke" if option == "6" else "client-revoke")
        elif option in ("8", "9"):
            w.lifecycle("uninstall" if option == "8" else "reinstall",
                        w.ask("Existing signed stage slot: ").strip())
        else:
            w.say("Unknown option; no action performed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Only run the non-root preflight")
    args = parser.parse_args()
    need(os.getuid() == os.geteuid() != 0, "NONROOT_OPERATOR_REQUIRED")
    import pwd
    user = pwd.getpwuid(os.getuid())
    wizard = Wizard(Runner(), user.pw_name, user.pw_uid)
    if args.check:
        wizard.check()
        return
    need(sys.stdin.isatty() and sys.stdout.isatty(), "INTERACTIVE_TERMINAL_REQUIRED")
    menu(wizard)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError,
            KeyboardInterrupt, EOFError) as exc:
        sys.exit("SETUP_HOLD: " + str(exc) + ". Review local state before retrying; no automatic recovery.")
