"""Read-only, strictly redacted extended network diagnostics."""
import json
import os
from pathlib import Path
import subprocess

_STATES = frozenset(('active', 'inactive', 'failed', 'activating', 'deactivating'))
_SUBSTATES = frozenset(('running', 'dead', 'exited', 'failed', 'start', 'stop', 'auto-restart'))

def _resolver_service():
    fallback = {'available': False, 'active': 'unavailable', 'substate': 'unavailable'}
    try:
        p = subprocess.run(
            ['/usr/bin/systemctl', 'show', 'systemd-resolved.service',
             '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '--no-pager'],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if p.returncode != 0:
            return fallback
        pairs = dict(line.split('=', 1) for line in p.stdout.splitlines()
                     if '=' in line)
        active = pairs.get('ActiveState', 'unavailable')
        substate = pairs.get('SubState', 'unavailable')
        return {
            'available': pairs.get('LoadState') == 'loaded',
            'active': active if active in _STATES else 'unavailable',
            'substate': substate if substate in _SUBSTATES else 'unavailable',
        }
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return fallback


def _resolver_config():
    try:
        path = Path('/etc/resolv.conf')
        if path.stat().st_size > 65536:
            return {'query_available': False, 'dns_servers_declared': None}
        contents = path.read_text(encoding='utf-8', errors='replace')
        declared = any(
            len(parts) >= 2 and parts[0] == 'nameserver'
            for line in contents.splitlines()
            if (parts := line.strip().split()) and not line.lstrip().startswith('#')
        )
        return {'query_available': True, 'dns_servers_declared': declared}
    except (OSError, UnicodeError):
        return {'query_available': False, 'dns_servers_declared': None}


def _physical_interface_up():
    try:
        for path in Path('/sys/class/net').iterdir():
            if (path / 'device').exists() and (path / 'operstate').read_text().strip() == 'up':
                return True
        return False
    except OSError:
        return None


def _default_ipv4_route():
    try:
        for line in Path('/proc/net/route').read_text(encoding='ascii').splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 4 and fields[1] == '00000000' and int(fields[3], 16) & 1:
                return True
        return False
    except (OSError, ValueError):
        return None


def _listeners():
    try:
        listening = set()
        for filename in ('/proc/net/tcp', '/proc/net/tcp6'):
            for line in Path(filename).read_text(encoding='ascii').splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4 and parts[3] == '0A':
                    listening.add(int(parts[1].rsplit(':', 1)[1], 16))
        return {'query_available': True, 'ssh_22_listening': 22 in listening,
                'rdp_3389_listening': 3389 in listening}
    except (OSError, ValueError, IndexError):
        return {'query_available': False, 'ssh_22_listening': None,
                'rdp_3389_listening': None}


def collect():
    return {
        'ok': True,
        'read_only': True,
        'dns': {
            'service': _resolver_service(),
            'resolver': _resolver_config(),
            'resolution_tested': False,
        },
        'local_network': {
            'physical_interface_up': _physical_interface_up(),
            'ipv4_default_route': _default_ipv4_route(),
        },
        'remote_access': _listeners(),
        'internet_connectivity_tested': False,
        'remote_reachability_tested': False,
        'notes': [
            'No IP, MAC, hostname, domain or resolver contents returned',
            'Only local passive observations; no active connectivity checks',
            'Listening ports do not guarantee remote access or process identity',
        ],
    }
