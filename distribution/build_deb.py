#!/usr/bin/python3
"""Build a candidate bootstrap .deb from a committed Git tree, without root/network."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXPLICIT = {
    'distribution/tmr32.py': 'usr/bin/tmr32',
    'distribution/setup_wizard.py': 'usr/bin/tmr32-setup',
    'distribution/terminal-manager-r32.desktop': 'usr/share/applications/terminal-manager-r32.desktop',
    'distribution/SETUP.md': 'usr/share/doc/terminal-manager-r32/SETUP.md',
    'distribution/README.md': 'usr/share/doc/terminal-manager-r32/README.md',
    'distribution/CLIENTS.md': 'usr/share/doc/terminal-manager-r32/CLIENTS.md',
    'distribution/SECURITY_REVIEW.md': 'usr/share/doc/terminal-manager-r32/SECURITY_REVIEW.md',
    'LICENSE': 'usr/share/doc/terminal-manager-r32/LICENSE',
    'debian/copyright': 'usr/share/doc/terminal-manager-r32/copyright',
    'THIRD_PARTY_NOTICES.md': 'usr/share/doc/terminal-manager-r32/THIRD_PARTY_NOTICES.md',
    'SECURITY.md': 'usr/share/doc/terminal-manager-r32/SECURITY.md',
}
RUNTIME_SOURCES = frozenset(('distribution/client_access.py', 'distribution/prepare.py', 'distribution/runtime/broker.py', 'distribution/runtime/diagnostic_contract.py', 'distribution/runtime/gui_client.py', 'distribution/runtime/local_policy.py', 'distribution/secure_stage.py', 'modern/frontend.py', 'portable/configure_transport.py', 'portable/lifecycle.py', 'portable/mcp-frontend', 'portable/providers/diagnostic_services.py', 'portable/providers/services_safe.py', 'portable/providers/system_errors.py', 'portable/provision.py', 'portable/retire.py', 'portable/tmr32-a6-gui.service', 'portable/tmr32-a6-gui.socket', 'portable/tmr32-portable-history.service', 'portable/tmr32-portable-history.timer', 'portable/tmr32-portable.service', 'portable/transport.py', 'providers/diagnostic_hardware.py', 'providers/diagnostic_processes.py', 'providers/hardware_health.py', 'providers/hardware_safe.py', 'providers/network_extended_diagnostics.py', 'providers/performance_diagnostics.py', 'providers/performance_safe.py', 'providers/system_info.py', 'providers/system_resources.py', 'recipe/registry.py', 'src/chrome_contract.py', 'src/gui_agent.py', 'src/host_profile.py', 'src/maintenance_grant.py', 'src/maintenance_policy.py', 'src/mcp_adapter.py', 'src/migration_actions.py', 'src/operator_approval.py', 'src/portable_preflight.py', 'src/profile_builder.py', 'src/profile_contract.py', 'src/smart_summary.py', 'src/standing_policy.py', 'units/tmr32-a5-maintenance.service', 'units/tmr32-a5-maintenance.socket'))
CONTROL = """Package: terminal-manager-r32
Version: 3.2~rc2-7
Section: admin
Priority: optional
Architecture: amd64
Maintainer: Terminal Manager project
Depends: python3 (>= 3.12), python3-cryptography, openssl, systemd, apt, passwd, util-linux, sudo
Description: Terminal Manager R3.2 candidate local bootstrap tooling
 Installs local management tools only. Runtime deployment, signed local
 staging, optional transport and delegation require separate operator actions.
 Open-source pre-release candidate; not a stable or authenticated release.
"""


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def destination(name):
    if name in EXPLICIT:
        return EXPLICIT[name]
    if name not in RUNTIME_SOURCES:
        return None
    return "usr/lib/terminal-manager-r32/" + name



def build(ref, output):
    commit = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("UNEXPECTED_COMMIT")
    output = output.resolve()
    if output.suffix != ".deb" or output.exists():
        raise ValueError("NEW_DEB_OUTPUT_REQUIRED")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="tmr32-deb-") as tmp:
        tmp = Path(tmp)
        stage = tmp / "package"
        stage.mkdir(mode=0o755)
        included = set()
        sums = {}
        for record in git("ls-tree", "-r", "-z", commit).split(b"\0"):
            if not record:
                continue
            meta, name = record.split(b"\t", 1)
            mode, kind, oid = meta.decode().split()
            name = name.decode("utf-8")
            dest = destination(name)
            if dest is None:
                continue
            if kind != "blob" or mode not in ("100644", "100755"):
                raise ValueError("NONREGULAR_SOURCE:" + name)
            raw = git("cat-file", "blob", oid)
            path = stage / dest
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as f:
                f.write(raw)
                path.chmod(0o755 if dest in ("usr/bin/tmr32", "usr/bin/tmr32-setup") or name.endswith("/mcp-frontend") else 0o644)
            included.add(name)
            sums[dest] = hashlib.sha256(raw).hexdigest()
        required = set(EXPLICIT) | RUNTIME_SOURCES
        if not required <= included:
            raise ValueError("MISSING_SOURCE:" + ",".join(sorted(required - included)))
        meta = stage / "usr/share/doc/terminal-manager-r32"
        (meta / "SOURCE_COMMIT").write_text(commit + "\n")
        (meta / "PAYLOAD_SHA256SUMS").write_text("".join(
            digest + "  " + name + "\n" for name, digest in sorted(sums.items())))
        control = stage / "DEBIAN"
        control.mkdir(mode=0o755)
        (control / "control").write_text(CONTROL)
        epoch = int(git("show", "-s", "--format=%ct", commit).decode().strip())
        for p in [stage, *stage.rglob("*")]:
            if p.is_dir():
                p.chmod(0o755)
            os.utime(p, (epoch, epoch))
        env = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch))
        artifact = tmp / "candidate.deb"
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(stage), str(artifact)],
                       env=env, check=True)
        with artifact.open("rb") as src, output.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    print("SOURCE_COMMIT=" + commit)
    print("PACKAGE_SHA256=" + hashlib.sha256(output.read_bytes()).hexdigest())
    print("PACKAGE_SCOPE=OPEN_SOURCE_PRE_RELEASE_CANDIDATE_NOT_RELEASE_SIGNED")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    p.add_argument("--ref", default="HEAD")
    args = p.parse_args()
    if os.geteuid() == 0:
        p.exit(2, "BUILD_AS_NONROOT\n")
    try:
        build(args.ref, args.output)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        p.exit(1, "BUILD_HOLD: " + str(exc) + "\n")
