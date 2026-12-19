#!/usr/bin/python3 -I
"""Local administration of the Distribution RC2 candidate, not an MCP tool."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path("/usr/lib/terminal-manager-r32")
PY = "/usr/bin/python3"
FRONT = "/opt/tmr32-portable/frontend.py"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
       "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"}
STATUS = ("portable_status", "system_resources", "diagnostic_services",
          "maintenance_capabilities", "delegated_recipe_list")
REPORT = STATUS + ("system_info", "diagnostic_hardware", "hardware_health",
                   "diagnostic_processes", "performance_diagnostics",
                   "network_extended_diagnostics", "system_errors",
                   "host_counters", "delegated_recipe_capabilities",
                   "performance_history")
DOMAINS = ("vm_service", "vm_health", "packages", "monitor",
           "chrome_recovery", "smart_summary", "journal_summary",
           "chrome_readiness")


def run_script(relative, *args):
    script = ROOT / relative
    # Ignore caller PYTHONPATH/user site; script imports are from the installed
    # root-owned package. This is a full local-admin interface, not delegated sudo.
    return subprocess.run([PY, "-E", "-s", "-B", str(script), *map(str, args)],
                          env=ENV, cwd="/", check=False).returncode


def require_root():
    if os.getuid() != 0 or os.geteuid() != 0:
        raise ValueError("LOCAL_ADMIN_REQUIRED")
    if os.path.lexists("/opt/terminal-manager-r32"):
        raise ValueError("REFERENCE_HOST_CONFLICT")


def observations(full):
    require_root()
    if not Path(FRONT).is_file():
        raise ValueError("PORTABLE_RUNTIME_NOT_INSTALLED")
    specs = [(n, {"hours": 168} if n == "performance_history" else {})
             for n in (REPORT if full else STATUS)]
    if full:
        specs += [("maintenance_diagnostics", {"domain": d}) for d in DOMAINS]
    requests = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                            "clientInfo": {"name": "tmr32-local-report", "version": "0.1.0"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"}]
    expected = {}
    for i, (name, args) in enumerate(specs, 2):
        expected[i] = name + (":" + args["domain"] if "domain" in args else "")
        requests.append({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                         "params": {"name": name, "arguments": args}})
    wire = b"".join((json.dumps(x) + "\n").encode() for x in requests)
    p = subprocess.run(["/usr/sbin/runuser", "-u", "tmr32diag", "--",
                        "/usr/bin/setpriv", "--no-new-privs",
                        PY, "-I", "-B", FRONT], input=wire, capture_output=True,
                       env=ENV, cwd="/", timeout=180, check=False)
    if p.returncode != 0 or len(p.stdout) > 2 * 1024 * 1024:
        raise ValueError("MCP_PROCESS_FAILED_OR_OVERSIZED")
    replies = {}
    for row in p.stdout.splitlines():
        obj = json.loads(row)
        if type(obj) is not dict or obj.get("jsonrpc") != "2.0":
            raise ValueError("MCP_RESPONSE_FORMAT")
        if "id" not in obj:
            continue
        i = obj["id"]
        if type(i) is not int or i in replies or i not in (1, *expected):
            raise ValueError("MCP_RESPONSE_ID")
        replies[i] = obj
    init = replies.get(1, {}).get("result", {})
    if init.get("protocolVersion") != "2024-11-05":
        raise ValueError("MCP_INITIALIZATION_FAILED")
    results, errors = {}, {}
    for i, label in expected.items():
        try:
            result = replies[i]["result"]
            if result.get("isError") is not False:
                raise ValueError("TOOL_ERROR")
            results[label] = json.loads(result["content"][0]["text"])
        except (KeyError, IndexError, TypeError, ValueError):
            errors[label] = "MISSING_OR_INVALID_TOOL_RESPONSE"
    print(json.dumps({"state": "OBSERVATIONS_PARTIAL" if errors else "OBSERVATIONS_RETURNED",
                      "read_only": True, "health_certified": False,
                      "results": results, "errors": errors}, indent=2, sort_keys=True))
    return 1 if errors else 0


def main():
    p = argparse.ArgumentParser(description=__doc__)
    s = p.add_subparsers(dest="action", required=True)
    s.add_parser("preflight")
    for action in ("prepare", "plan", "install", "uninstall", "reinstall"):
        q = s.add_parser(action)
        q.add_argument("slot")
        if action == "prepare": q.add_argument("--operator", required=True)
    for action in ("update", "rollback"):
        q = s.add_parser(action)
        q.add_argument("slot")
        q.add_argument("target")
        q.add_argument("--apply", action="store_true")
    q = s.add_parser("rotate-grant")
    q.add_argument("slot")
    q.add_argument("target")
    q = s.add_parser("abort-rotation")
    q.add_argument("slot")
    q.add_argument("target")
    q = s.add_parser("ack-unknown")
    q.add_argument("nonce")
    q = s.add_parser("grant")
    q.add_argument("nonce")
    q = s.add_parser("approve")
    q.add_argument("nonce")
    q = s.add_parser("ack-failure")
    q.add_argument("nonce")
    s.add_parser("archive")
    s.add_parser("status")
    s.add_parser("report")
    s.add_parser("clients")
    q = s.add_parser("client-access")
    q.add_argument("operation", choices=("plan", "enable", "revoke"))
    q = s.add_parser("configure")
    q.add_argument("policy", choices=("status", "enable", "revoke"))
    for flag in ("allow-upgrade", "allow-recipes", "local-confirmation"):
        q.add_argument("--" + flag, action="store_true")
    a = p.parse_args()
    if a.action == "preflight":
        if os.geteuid() == 0:
            raise ValueError("PREFLIGHT_AS_OPERATOR")
        return run_script("distribution/prepare.py", "--preflight-only")
    if a.action == "clients":
        print("/usr/share/doc/terminal-manager-r32/CLIENTS.md")
        return 0
    require_root()
    if a.action == "client-access":
        return run_script("distribution/client_access.py", a.operation)
    if a.action in ("status", "report"):
        return observations(a.action == "report")
    if a.action in ("prepare", "plan", "install", "uninstall", "reinstall", "update", "rollback", "rotate-grant", "abort-rotation"):
        args = [a.action, a.slot]
        if a.action == "prepare": args += ["--operator", a.operator]
        if a.action in ("update", "rollback", "rotate-grant", "abort-rotation"):
            args += ["--target", a.target]
            if getattr(a,"apply",False): args += ["--apply"]
        return run_script("distribution/secure_stage.py", *args)
    if a.action == "grant":
        return run_script("distribution/secure_stage.py", "grant", a.nonce)
    if a.action == "configure" and a.policy == "revoke":
        if a.allow_upgrade or a.allow_recipes or a.local_confirmation:
            raise ValueError("ENABLE_FLAGS_ONLY")
        # Emergency revocation needs only trusted bootstrap code and protected policy paths.
        return run_script("distribution/runtime/local_policy.py", "revoke")
    if a.action in ("approve", "ack-failure", "ack-unknown", "archive", "configure"):
        if run_script("distribution/secure_stage.py", "verify-installed") != 0:
            raise ValueError("RC2_RUNTIME_VERIFICATION_REQUIRED")
    if a.action == "approve":
        if not Path(FRONT).is_file(): raise ValueError("PORTABLE_RUNTIME_NOT_INSTALLED")
        return subprocess.run([PY,"-I","-B","/opt/tmr32-g112a6-fix2/operator_approval.py",a.nonce],env=ENV,cwd="/",check=False).returncode
    if a.action in ("ack-failure", "ack-unknown", "archive"):
        if not Path(FRONT).is_file(): raise ValueError("PORTABLE_RUNTIME_NOT_INSTALLED")
        args=[a.action]+(["--nonce",a.nonce] if a.action in ("ack-failure", "ack-unknown") else [])
        return subprocess.run([PY,"-I","-B","/opt/tmr32-g112a6-fix2/local_policy.py",*args],env=ENV,cwd="/",check=False).returncode
    if a.action == "configure":
        if not Path(FRONT).is_file():
            raise ValueError("PORTABLE_RUNTIME_NOT_INSTALLED")
        flags = ["--" + k.replace("_", "-")
                 for k in ("allow_upgrade", "allow_recipes", "local_confirmation")
                 if getattr(a, k)]
        if flags and a.policy != "enable":
            raise ValueError("ENABLE_FLAGS_ONLY")
        return subprocess.run([PY, "-I", "-B",
                               "/opt/tmr32-g112a6-fix2/local_policy.py", a.policy, *flags],
                              env=ENV, cwd="/", check=False).returncode
    raise ValueError("UNKNOWN_ACTION")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit("TMR32_HOLD: " + str(exc))
