"""Bounded system performance snapshot. No raw processes or user identities."""
from performance_safe import collect_sample


def collect():
    data = collect_sample()
    return {'read_only':True, **data,
            'notice':'CPU aggregate across cores; category CPU per core; PID/cmdline/user excluded'}
