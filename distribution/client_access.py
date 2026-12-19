#!/usr/bin/python3
"""Root-only, TTY-approved management of one exact local MCP sudoers rule."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

RULE = Path("/etc/sudoers.d/tmr32-product-client")
HEADER = b"# Terminal Manager R3.2 managed local MCP rule\n"
USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
COMMAND = (b" ALL=(tmr32diag) NOPASSWD: NOSETENV: "
           b"/usr/bin/setpriv --no-new-privs /usr/bin/env -i "
           b"PATH\\=/usr/bin\\:/bin LC_ALL\\=C.UTF-8 /usr/bin/python3 "
           b"-I -B /opt/tmr32-portable/frontend.py\n")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
LIMIT = 4096


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def rule_bytes(name):
    need(type(name) is str and USER.fullmatch(name) is not None, "CLIENT_ACCOUNT_SCOPE")
    return HEADER + name.encode("ascii") + COMMAND


def parse_rule(raw):
    need(type(raw) is bytes and raw.startswith(HEADER) and raw.endswith(COMMAND),
         "UNMANAGED_CLIENT_RULE")
    name = raw[len(HEADER):-len(COMMAND)].decode("ascii")
    need(raw == rule_bytes(name), "UNMANAGED_CLIENT_RULE")
    return name


def read_rule(path, owner=0):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        s = os.fstat(stream.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == owner and
             (owner != 0 or s.st_gid == 0) and stat.S_IMODE(s.st_mode) == 0o440 and s.st_nlink == 1 and
             0 < s.st_size <= LIMIT, "CLIENT_RULE_METADATA")
        raw = stream.read(LIMIT + 1)
        need(len(raw) == s.st_size, "CLIENT_RULE_SIZE")
        parse_rule(raw)
        return raw, (s.st_dev, s.st_ino)


def validate(path=None):
    cmd = ["/usr/sbin/visudo", "-c"]
    if path is not None:
        cmd += ["-f", str(path)]
    result = subprocess.run(cmd, stdin=subprocess.DEVNULL, env=ENV, cwd="/",
                            timeout=20, check=False)
    need(result.returncode == 0, "SUDOERS_VALIDATION_FAILED")


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remove_exact(path, raw, identity, owner=0):
    need(read_rule(path, owner) == (raw, identity), "CLIENT_RULE_CHANGED")
    path.unlink()
    sync_dir(path.parent)


def enable_rule(path, raw, validator=validate, owner=0):
    # All callers must establish a root-owned, non-writable ancestry first.
    parse_rule(raw)
    old = read_rule(path, owner)
    if old is not None:
        need(old[0] == raw, "CLIENT_RULE_OTHER_ACCOUNT")
        validator()
        return False
    validator()
    fd, filename = tempfile.mkstemp(prefix=".tmr32-client-", dir=path.parent)
    staged = Path(filename)
    identity = None
    try:
        with os.fdopen(fd, "wb") as stream:
            if owner == 0:
                os.fchown(stream.fileno(), 0, 0)
            os.fchmod(stream.fileno(), 0o440)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            s = os.fstat(stream.fileno())
            need(s.st_uid == owner, "CLIENT_RULE_OWNER")
            identity = (s.st_dev, s.st_ino)
        validator(staged)
        # Exclusive publication: never replace an existing policy file.
        os.link(staged, path, follow_symlinks=False)
        try:
            staged.unlink()
            sync_dir(path.parent)
            need(read_rule(path, owner) == (raw, identity), "CLIENT_RULE_CHANGED")
            validator()
        except BaseException:
            # Also handle interruptions between link and unlink (nlink=2).
            # Remove only the inode we exclusively published, never another rule.
            s = path.lstat()
            need(stat.S_ISREG(s.st_mode) and s.st_uid == owner and
                 (s.st_dev, s.st_ino) == identity, "CLIENT_RULE_CHANGED")
            path.unlink()
            sync_dir(path.parent)
            raise
        return True
    finally:
        if staged.exists():
            staged.unlink()


def confirm(phrase):
    need(sys.stdin.isatty() and sys.stdout.isatty(), "LOCAL_TTY_REQUIRED")
    need(input("Type " + phrase + ": ") == phrase, "CANCELLED")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("plan", "enable", "revoke"))
    args = parser.parse_args()
    need(os.getuid() == os.geteuid() == 0, "LOCAL_ADMIN_REQUIRED")
    os.umask(0o077)
    # Import installed, root-controlled stage code, not user Python paths.
    import secure_stage as stage
    stage.p.safe_parent(RULE)
    old = read_rule(RULE)
    if args.operation == "revoke":
        if old is None:
            print("CLIENT_ACCESS_RULE=ABSENT")
            return
        print("Removing only the managed rule for: " + parse_rule(old[0]))
        confirm("REVOKE CLIENT " + hashlib.sha256(old[0]).hexdigest())
        remove_exact(RULE, *old)
        validate()
        print("CLIENT_ACCESS_RULE=REMOVED; other sudo rules and live clients are unchanged")
        return
    import pwd
    with stage.custody():
        need(not os.path.lexists(stage.VAULT / "rotation-pending"), "ROTATION_PENDING")
        sk, gk = stage.keys(stage.VAULT)
        with stage.lifecycle.local_lock():
            _, _, settings, digest = stage.installed_stage(stage.VAULT, sk, gk)
            op = settings["operator"]
            account = pwd.getpwnam(op["name"])
            need(account.pw_uid == op["uid"] != 0 and account.pw_gid == op["gid"]
                 and account.pw_dir == op["home"], "CLIENT_ACCOUNT_CHANGED")
            raw = rule_bytes(op["name"])
            need(old is None or old[0] == raw, "CLIENT_RULE_OTHER_ACCOUNT")
            print("Verified installed stage: " + digest)
            print(raw.decode("ascii"), end="")
            print("This rule grants only the exact MCP launcher. Other sudo rules are not changed.")
            print("CLIENT_ACCESS_RULE=" + ("ABSENT" if old is None else "ALREADY_PRESENT"))
            if args.operation == "enable":
                confirm("ENABLE CLIENT " + digest)
                enable_rule(RULE, raw)
                print("CLIENT_ACCESS_RULE=INSTALLED; effective access still needs a client probe")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError, KeyboardInterrupt, EOFError) as exc:
        sys.exit("CLIENT_ACCESS_HOLD: " + str(exc))
