#!/usr/bin/python3
"""Unprivileged read-only compatibility preflight for Distribution RC2."""
import argparse
import json
import os
import platform
import pwd
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "portable"))
sys.path.insert(0, str(ROOT / "src"))
from portable_preflight import profile, supported_os, unit_loaded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?")
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args()
    if args.preflight_only == (args.directory is not None):
        parser.error("select either a new directory or --preflight-only")
    if os.getuid() != os.geteuid() or os.getuid() == 0:
        raise ValueError("NONROOT_OPERATOR_REQUIRED")
    release = platform.freedesktop_os_release()
    supported = supported_os(release) and (release.get("ID") != "ubuntu"
                    or release.get("VERSION_ID") == "26.04")
    supported = supported and platform.machine() == "x86_64"
    preflight = profile(
        release=release, machine=platform.machine(),
        systemd=Path("/run/systemd/system").is_dir(),
        user=pwd.getpwuid(os.getuid()), which=shutil.which,
        unit_loaded=unit_loaded,
    )
    preflight["distribution_rc2_ready"] = bool(supported and preflight["preflight_ready"])
    preflight["scope"] = "candidate_core_null_optional_profile"
    if args.preflight_only:
        print(json.dumps(preflight, indent=2, sort_keys=True))
        return 0 if preflight["distribution_rc2_ready"] else 2
    raise ValueError("USE_ROOT_TMR32_PREPARE")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        sys.exit("DISTRIBUTION_PREFLIGHT_HOLD: " + str(exc))
