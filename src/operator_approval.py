#!/usr/bin/python3
"""Local, root-controlled consent for prepared fixed operations (candidate).
No MCP operation writes approvals. Existing signed grants remain supported.
"""
import argparse
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import time
from pathlib import Path

STATE = Path('/var/lib/tmr32-a5-maintenance')
ENABLE = Path('/etc/tmr32-a5-maintenance/allow-local-confirmation')
DB = STATE / 'jobs.sqlite'
NONCE = re.compile(r'[0-9a-f]{64}\Z')
# Deliberately separate from routine standing authorization. Fixed targets only.
ACTIONS = frozenset({'ha_service_restart', 'ha_service_start', 'ha_service_stop',
    'host_reboot', 'package_install_ncdu', 'package_remove_ncdu',
    'backup_security_policy', 'restore_security_policy', 'ubuntu_upgrade',
    'monitor_collect_start', 'chrome_navigate_home', 'chrome_navigate_luci',
    'chrome_reload_dashboard', 'chrome_open_dashboard', 'chrome_v2_open_home',
    'chrome_v2_open_luci'})


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(plan):
    return json.dumps(plan, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode()


def ensure_schema(db):
    db.execute('CREATE TABLE IF NOT EXISTS operator_approvals ('
               'nonce TEXT PRIMARY KEY, boot_id TEXT NOT NULL, plan_sha256 TEXT NOT NULL, '
               'approved_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)')


def prune_orphans(db):
    # Only expired/discarded previews are removed; all executed jobs and approvals survive.
    db.execute("DELETE FROM operator_approvals WHERE nonce NOT IN (SELECT nonce FROM jobs)")


def snapshot(db, nonce, now):
    require(type(nonce) is str and NONCE.fullmatch(nonce), 'INVALID_NONCE')
    row = db.execute('SELECT created,plan,state FROM jobs WHERE nonce=?', (nonce,)).fetchone()
    require(row is not None, 'UNKNOWN_JOB')
    created, raw, state = row
    require(state == 'prepared' and created <= now <= created + 300, 'STALE_OR_USED')
    plan = json.loads(raw)
    require(plan.get('action') in ACTIONS and plan.get('applicable') is True, 'NOT_APPROVABLE')
    return created, plan, hashlib.sha256(canonical(plan)).hexdigest()


def record(db, nonce, boot, expected_hash, now):
    """Called exclusively by root CLI after operator consent; recheck under DB lock."""
    db.execute('BEGIN IMMEDIATE')
    try:
        created, plan, digest = snapshot(db, nonce, now)
        require(digest == expected_hash, 'PLAN_CHANGED')
        db.execute('INSERT INTO operator_approvals VALUES (?,?,?,?,?)',
                   (nonce, boot, digest, now, created + 300))
        db.execute('COMMIT')
    except BaseException:
        db.execute('ROLLBACK')
        raise


def authorized(db, nonce, boot, digest, now, created):
    row = db.execute('SELECT boot_id,plan_sha256,approved_at,expires_at '
                     'FROM operator_approvals WHERE nonce=?', (nonce,)).fetchone()
    return bool(row and row[0] == boot and row[1] == digest and
                created <= row[2] <= now <= row[3] == created + 300)


def enabled(read_secure):
    try:
        return read_secure(ENABLE, 0o600) == b'enabled\n'
    except (OSError, ValueError):
        return False


def root_path(path, mode, directory=False):
    for p in path.parents:
        s = p.lstat()
        require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
                'UNSAFE_ANCESTRY')
    s = path.lstat()
    require((stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
            and s.st_uid == 0 and stat.S_IMODE(s.st_mode) == mode
            and (directory or s.st_nlink == 1), 'UNSAFE_LOCAL_FILE')


def local_enabled():
    for path in (ENABLE, ENABLE.with_name('allow-low-risk')):
        root_path(path, 0o600)
        require(path.read_bytes() == b'enabled\n', 'LOCAL_DELEGATION_DISABLED')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('nonce')
    a = p.parse_args()
    require(os.getuid() == os.geteuid() == 0 and sys.flags.isolated
            and sys.flags.dont_write_bytecode and sys.stdin.isatty()
            and sys.stdout.isatty(), 'LOCAL_ROOT_TTY_REQUIRED')
    local_enabled()
    root_path(STATE, 0o700, True)
    root_path(DB, 0o600)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    db = sqlite3.connect(f'file:{DB}?mode=rw', uri=True, isolation_level=None, timeout=5)
    try:
        db.execute('PRAGMA synchronous=FULL')
        _, plan, digest = snapshot(db, a.nonce, int(time.time()))
        print(json.dumps(plan, indent=2, ensure_ascii=True))
        expected = 'AUTORIZZA ' + plan['action']
        require(input(f'Digita {expected}: ') == expected, 'CANCELLED')
        local_enabled()
        record(db, a.nonce, boot, digest, int(time.time()))
        print('LOCAL_APPROVAL=RECORDED')
    finally:
        db.close()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, sqlite3.Error) as exc:
        sys.exit(f'HOLD: {exc}')
