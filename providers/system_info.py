"""Redacted system metadata: intentionally excludes hostname."""
import sys
from hardware_safe import architecture, kernel_release, logical_cpus


def collect():
    return {
        'read_only': True,
        'os_family': 'Linux',
        'architecture': architecture(),
        'kernel_release': kernel_release(),
        'python_version': '.'.join(map(str, sys.version_info[:3])),
        'logical_cpus': logical_cpus(),
        'notice': 'Hostname, usernames, host identifiers and addresses excluded',
    }
